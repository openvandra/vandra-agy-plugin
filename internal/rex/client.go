// Package rex implements a Superlogical Rex terminal backend for
// vandra-agy-plugin, allowing Vandra AGY sessions to run inside Rex Server
// panes so they can be viewed and taken over natively from Rex Mac/iOS apps.
package rex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
)

const (
	labelPrefix = "vandra-agy:"
	cmdTimeout  = 15 * time.Second
)

// Options configures a Rex backend client.
type Options struct {
	Binary  string // path to rex binary (auto-discovered if empty)
	Server  string // optional --server target (REX_SERVER)
	Session string // optional shared Rex session label/ID (REX_VANDRA_SESSION)
	PutDir  string // optional parent directory for private terminal-put staging dirs
}

type blockMeta struct {
	sessionID        string
	dedicatedSession bool
	labels           map[string]string
	argv             []string
	cwd              string
	cols             int
	rows             int
}

// Client drives Superlogical Rex through the `rex` CLI and JSON/event streams.
type Client struct {
	opts Options

	mu      sync.Mutex
	bin     string
	putRoot string
	putDirs map[string][]string        // blockID -> created private put staging dirs
	meta    map[string]*blockMeta      // blockID -> metadata
	leaders map[string][]*AttachStream // blockID -> ordered non-observe viewers; index 0 is leader
	viewers map[string][]*AttachStream // blockID -> all attached viewers (leaders + observers)
}

// NewClient constructs a Rex backend client.
func NewClient(opts Options) *Client {
	if opts.Server == "" {
		opts.Server = os.Getenv("REX_SERVER")
	}
	if opts.Session == "" {
		opts.Session = os.Getenv("REX_VANDRA_SESSION")
	}
	return &Client{
		opts:    opts,
		putDirs: make(map[string][]string),
		meta:    make(map[string]*blockMeta),
		leaders: make(map[string][]*AttachStream),
		viewers: make(map[string][]*AttachStream),
	}
}

// FindBinary locates the `rex` CLI executable.
func FindBinary(explicit string) string {
	candidates := []string{explicit, os.Getenv("REX_BIN")}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "bin", "rex"))
	}
	candidates = append(candidates,
		"/opt/homebrew/bin/rex",
		"/usr/local/bin/rex",
		"/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex",
	)
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("rex"); err == nil {
		return p
	}
	return ""
}

func (c *Client) resolveBin() (string, error) {
	c.mu.Lock()
	if c.bin != "" {
		b := c.bin
		c.mu.Unlock()
		return b, nil
	}
	c.mu.Unlock()
	b := FindBinary(c.opts.Binary)
	if b == "" {
		return "", errors.New("rex CLI not found; install Rex or set REX_BIN / --rex-bin")
	}
	c.mu.Lock()
	c.bin = b
	c.mu.Unlock()
	return b, nil
}

func (c *Client) baseArgs(args ...string) []string {
	var out []string
	if c.opts.Server != "" {
		out = append(out, "--server", c.opts.Server)
	}
	return append(out, args...)
}

func (c *Client) execRex(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	bin, err := c.resolveBin()
	if err != nil {
		return nil, err
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, cmdTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(runCtx, bin, c.baseArgs(args...)...)
	// Keep Rex blocks on the local Vandra Node host where cwd, isolated account
	// homes, transcripts, and the MCP Unix socket live.
	if os.Getenv("REX_HOST") != "" {
		env := os.Environ()
		filtered := make([]string, 0, len(env))
		for _, kv := range env {
			if strings.HasPrefix(kv, "REX_HOST=") {
				continue
			}
			filtered = append(filtered, kv)
		}
		cmd.Env = filtered
	}
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return nil, fmt.Errorf("rex %s: %w (%s)", strings.Join(args[:min(2, len(args))], " "), err, msg)
		}
		return nil, fmt.Errorf("rex %s: %w", strings.Join(args[:min(2, len(args))], " "), err)
	}
	return stdout.Bytes(), nil
}

var labelEscaper = strings.NewReplacer("%", "%25", ":", "%3A")

// encodeLabel encodes Vandra session/agent/account labels (and whether the
// terminal was launched with --dangerously-skip-permissions) into a Rex session
// or block label so sessions can be rediscovered safely after plugin restarts.
// Components percent-escape '%' and ':' so colons round-trip reversibly.
func encodeLabel(labels map[string]string, bypass bool) string {
	sid := labels["vandra_session"]
	if sid == "" {
		sid = "session"
	}
	encSID := labelEscaper.Replace(sid)
	encAcct := labelEscaper.Replace(labels["vandra_account"])
	if bypass {
		return labelPrefix + encSID + ":" + encAcct + ":bypass"
	}
	if encAcct != "" {
		return labelPrefix + encSID + ":" + encAcct
	}
	return labelPrefix + encSID
}

// decodeLabel reconstructs Vandra labels and launch bypass state from a Rex
// session or block label.
func decodeLabel(label string) (labels map[string]string, bypass bool, ok bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(label), labelPrefix)
	if !ok || rest == "" {
		return nil, false, false
	}
	parts := strings.Split(rest, ":")
	if parts[0] == "" {
		return nil, false, false
	}
	sid, err := url.PathUnescape(parts[0])
	if err != nil || sid == "" {
		return nil, false, false
	}
	var acct string
	if len(parts) >= 2 && parts[1] != "" {
		if a, err := url.PathUnescape(parts[1]); err == nil {
			acct = a
		} else {
			acct = parts[1]
		}
	}
	if len(parts) >= 3 && parts[2] == "bypass" {
		bypass = true
	}
	return map[string]string{
		"vandra_agent":   "agy",
		"vandra_session": sid,
		"vandra_account": acct,
	}, bypass, true
}

func isDefaultUnlabeledBlock(label string) bool {
	t := strings.TrimSpace(label)
	return t == "" || strings.EqualFold(t, "shell")
}

// Run starts agy in a new Rex session (or shared Rex session block) and returns
// a herdr.Terminal descriptor addressed by the Rex block ID.
func (c *Client) Run(ctx context.Context, opts herdr.RunOptions) (herdr.Terminal, error) {
	if len(opts.Argv) == 0 {
		return herdr.Terminal{}, errors.New("rex: empty argv")
	}
	bypass := slices.Contains(opts.Argv, "--dangerously-skip-permissions")
	label := encodeLabel(opts.Labels, bypass)
	var args []string
	dedicated := c.opts.Session == ""
	if dedicated {
		args = append(args, "new", label)
	} else {
		args = append(args, "run", "-s", c.opts.Session, "--label", label, "--focus=false")
	}
	if opts.Cwd != "" {
		args = append(args, "--cwd", opts.Cwd)
	}
	args = append(args, "--shell=none")
	if len(opts.Env) > 0 {
		keys := make([]string, 0, len(opts.Env))
		for k := range opts.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "--env", k+"="+opts.Env[k])
		}
	}
	args = append(args, "--json", "--")
	args = append(args, opts.Argv...)

	out, err := c.execRex(ctx, nil, args...)
	if err != nil {
		return herdr.Terminal{}, err
	}
	sessionID, blockID, pid := parseCreateJSON(out)
	if sessionID == "" && !dedicated {
		sessionID = c.opts.Session
	}
	if blockID == "" && sessionID != "" {
		// Resolve the created block: in a brand-new dedicated session accept
		// the sole initial block; in a shared session require an exact label match.
		bOut, bErr := c.execRex(ctx, nil, "block", "ls", "-s", sessionID, "--short=false", "--json")
		if bErr != nil {
			if dedicated {
				_, _ = c.execRex(ctx, nil, "kill", sessionID)
			}
			return herdr.Terminal{}, fmt.Errorf("rex resolve initial block for session %s: %w", sessionID, bErr)
		}
		blocks, pErr := parseBlocksJSON(bOut)
		if pErr != nil {
			if dedicated {
				_, _ = c.execRex(ctx, nil, "kill", sessionID)
			}
			return herdr.Terminal{}, fmt.Errorf("rex resolve initial block for session %s: %w", sessionID, pErr)
		}
		if dedicated && len(blocks) == 1 {
			blockID = blocks[0].blockID()
			if pid == 0 {
				pid = blocks[0].PID
			}
		} else {
			for i := len(blocks) - 1; i >= 0; i-- {
				if blocks[i].Label == label {
					blockID = blocks[i].blockID()
					if pid == 0 {
						pid = blocks[i].PID
					}
					break
				}
			}
		}
	}
	if blockID == "" {
		if dedicated && sessionID != "" {
			_, _ = c.execRex(ctx, nil, "kill", sessionID)
		}
		return herdr.Terminal{}, fmt.Errorf("rex: could not determine created block ID from output: %s", strings.TrimSpace(string(out)))
	}

	if dedicated && sessionID != "" {
		// Label the initial block as well as the session so block inspect/ls carry Vandra labels.
		_, _ = c.execRex(ctx, nil, "block", "rename", "-s", sessionID, blockID, label)
	}

	cols, rows := opts.Cols, opts.Rows
	if cols > 0 && rows > 0 {
		var cell *[2]int
		if opts.Display != nil {
			cell = opts.Display.Cell
		}
		_ = c.resizeBlock(ctx, blockID, cols, rows, cell)
	} else {
		cols, rows = 120, 40
	}

	var fg *herdr.Foreground
	if pid == 0 {
		if proc, err := c.fetchProcess(ctx, blockID); err == nil {
			if proc.Child != nil {
				pid = proc.Child.PID
			}
			if proc.Foreground != nil && proc.Foreground.PID > 0 {
				fg = &herdr.Foreground{
					PID:  proc.Foreground.PID,
					Name: proc.Foreground.Name,
					Cwd:  proc.Foreground.Cwd,
				}
			}
		}
	}

	labelsCopy := make(map[string]string, len(opts.Labels))
	for k, v := range opts.Labels {
		labelsCopy[k] = v
	}
	c.mu.Lock()
	c.meta[blockID] = &blockMeta{
		sessionID:        sessionID,
		dedicatedSession: dedicated,
		labels:           labelsCopy,
		argv:             append([]string(nil), opts.Argv...),
		cwd:              opts.Cwd,
		cols:             cols,
		rows:             rows,
	}
	c.mu.Unlock()

	return herdr.Terminal{
		Address:    blockID,
		Name:       label,
		Argv:       append([]string(nil), opts.Argv...),
		Cwd:        opts.Cwd,
		State:      "live",
		PID:        pid,
		Cols:       cols,
		Rows:       rows,
		Labels:     labelsCopy,
		Foreground: fg,
	}, nil
}

type rexSession struct {
	SessionID string `json:"session_id"`
	ID        string `json:"id"`
	Label     string `json:"label"`
}

func (s rexSession) id() string {
	if s.SessionID != "" {
		return s.SessionID
	}
	return s.ID
}

func parseSessionsJSON(out []byte) ([]rexSession, error) {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var list []rexSession
	if err := json.Unmarshal(trimmed, &list); err == nil {
		return list, nil
	}
	var wrap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &wrap); err == nil {
		if raw, ok := wrap["sessions"]; ok {
			var sessions []rexSession
			if err := json.Unmarshal(raw, &sessions); err != nil {
				return nil, fmt.Errorf("rex sessions JSON decode: %w", err)
			}
			return sessions, nil
		}
	}
	snippet := string(trimmed)
	if len(snippet) > 120 {
		snippet = snippet[:120] + "…"
	}
	return nil, fmt.Errorf("rex sessions JSON: unexpected payload %q", snippet)
}

// List returns live Rex blocks matching the requested Vandra labels.
// Real Rex requires `-s SESSION` with `rex block ls --json`, so when no shared
// session is configured we enumerate sessions via `rex ls --json` first.
func (c *Client) List(ctx context.Context, all bool, labels map[string]string) ([]herdr.Terminal, error) {
	var rawBlocks []rexBlock
	if c.opts.Session != "" {
		out, err := c.execRex(ctx, nil, "block", "ls", "-s", c.opts.Session, "--short=false", "--json")
		if err != nil {
			return nil, err
		}
		blocks, err := parseBlocksJSON(out)
		if err != nil {
			return nil, err
		}
		for i := range blocks {
			if blocks[i].SessionID == "" {
				blocks[i].SessionID = c.opts.Session
			}
		}
		rawBlocks = blocks
	} else {
		sOut, err := c.execRex(ctx, nil, "ls", "--json")
		if err != nil {
			return nil, err
		}
		sessions, err := parseSessionsJSON(sOut)
		if err != nil {
			return nil, err
		}
		for _, sess := range sessions {
			sid := sess.id()
			if sid == "" {
				continue
			}
			bOut, bErr := c.execRex(ctx, nil, "block", "ls", "-s", sid, "--short=false", "--json")
			if bErr != nil {
				if isRexNotFound(bErr) {
					continue
				}
				return nil, bErr
			}
			blocks, pErr := parseBlocksJSON(bOut)
			if pErr != nil {
				return nil, pErr
			}
			hasLabeledBlock := false
			for _, blk := range blocks {
				if _, _, ok := decodeLabel(blk.Label); ok {
					hasLabeledBlock = true
					break
				}
			}
			for i := range blocks {
				if blocks[i].SessionID == "" {
					blocks[i].SessionID = sid
				}
				// Only inherit the session label for the owned AGY block, never
				// for extra user-added panes inside a dedicated Rex session.
				_, _, blockOwned := decodeLabel(blocks[i].Label)
				soleInitial := !hasLabeledBlock && len(blocks) == 1 && isDefaultUnlabeledBlock(blocks[i].Label)
				if blocks[i].SessionLabel == "" && (blockOwned || soleInitial) {
					blocks[i].SessionLabel = sess.Label
				}
			}
			rawBlocks = append(rawBlocks, blocks...)
		}
	}

	var terms []herdr.Terminal
	for _, b := range rawBlocks {
		c.rememberDiscoveredBlock(b)
		t := c.blockToTerminal(b)
		if !labelsMatch(t.Labels, labels) {
			continue
		}
		c.enrichTerminal(ctx, &t)
		if !all && t.State != "live" {
			continue
		}
		terms = append(terms, t)
	}
	return terms, nil
}

func (c *Client) hasKnownSession(sessionID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.meta {
		if m.sessionID == sessionID {
			return true
		}
	}
	return false
}

func (c *Client) rememberDiscoveredBlock(b rexBlock) {
	addr := b.blockID()
	if addr == "" || b.SessionID == "" {
		return
	}
	_, _, blockOwned := decodeLabel(b.Label)
	_, _, sessionOwned := decodeLabel(b.SessionLabel)
	if !blockOwned && !(isDefaultUnlabeledBlock(b.Label) && sessionOwned) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if m, ok := c.meta[addr]; ok {
		if m.sessionID == "" {
			m.sessionID = b.SessionID
		}
		return
	}
	c.meta[addr] = &blockMeta{
		sessionID:        b.SessionID,
		dedicatedSession: sessionOwned && c.opts.Session == "",
	}
}

func isRexNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "rex cli not found") {
		return false
	}
	return strings.Contains(msg, "block target") ||
		strings.Contains(msg, "no such block") ||
		strings.Contains(msg, "block not found") ||
		strings.Contains(msg, "session_not_found") ||
		strings.Contains(msg, "session target")
}

// Get inspects a single Rex block and enriches it with live process, OSC 7501
// program_status, size, and title via Rex block methods.
func (c *Client) Get(ctx context.Context, terminal string) (herdr.Terminal, error) {
	out, err := c.execRex(ctx, nil, "block", "inspect", terminal, "--json")
	if err != nil {
		if isRexNotFound(err) {
			return herdr.Terminal{Address: terminal, State: "finished"}, nil
		}
		// Fall back to list scan in case inspect failed transiently.
		list, lerr := c.List(ctx, true, nil)
		if lerr != nil {
			return herdr.Terminal{}, fmt.Errorf("rex block inspect: %w; list fallback: %v", err, lerr)
		}
		for _, t := range list {
			if t.Address == terminal {
				return t, nil
			}
		}
		return herdr.Terminal{Address: terminal, State: "finished"}, nil
	}
	b, err := parseInspectJSON(out, terminal)
	if err != nil {
		return herdr.Terminal{}, err
	}
	c.rememberDiscoveredBlock(b)
	t := c.blockToTerminal(b)
	c.enrichTerminal(ctx, &t)
	return t, nil
}

func parseInspectJSON(out []byte, fallbackID string) (rexBlock, error) {
	trimmed := bytes.TrimSpace(out)
	var wrap struct {
		SessionID    string    `json:"session_id"`
		SessionLabel string    `json:"session_label"`
		Block        *rexBlock `json:"block"`
	}
	if err := json.Unmarshal(trimmed, &wrap); err == nil && wrap.Block != nil {
		b := *wrap.Block
		if b.SessionID == "" {
			b.SessionID = wrap.SessionID
		}
		if b.SessionLabel == "" {
			b.SessionLabel = wrap.SessionLabel
		}
		if b.ID == "" && b.BlockID == "" {
			b.BlockID = fallbackID
		}
		return b, nil
	}
	var b rexBlock
	if err := json.Unmarshal(trimmed, &b); err != nil {
		return rexBlock{}, fmt.Errorf("rex block inspect decode: %w", err)
	}
	if b.ID == "" && b.BlockID == "" {
		b.BlockID = fallbackID
	}
	return b, nil
}

type rexProcessResp struct {
	LastExit *struct {
		ExitCode int32  `json:"exit_code"`
		Error    string `json:"error"`
	} `json:"last_exit"`
	Child *struct {
		PID   int    `json:"pid"`
		Name  string `json:"name"`
		Path  string `json:"path"`
		Argv0 string `json:"argv0"`
		Cwd   string `json:"cwd"`
	} `json:"child"`
	Foreground *struct {
		PID  int    `json:"pid"`
		Name string `json:"name"`
		Cwd  string `json:"cwd"`
	} `json:"foreground"`
}

func (c *Client) fetchProcess(ctx context.Context, blockID string) (*rexProcessResp, error) {
	out, err := c.execRex(ctx, nil, "block", "call", "-b", blockID, "process")
	if err != nil {
		return nil, err
	}
	var resp rexProcessResp
	if err := json.Unmarshal(bytes.TrimSpace(out), &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

type rexProgramStatusResp struct {
	Records []rexProgramStatus `json:"records"`
}

func (c *Client) fetchProgramStatus(ctx context.Context, blockID string) (*herdr.Status, error) {
	out, err := c.execRex(ctx, nil, "block", "call", "-b", blockID, "program_status")
	if err != nil {
		return nil, err
	}
	var resp rexProgramStatusResp
	if err := json.Unmarshal(bytes.TrimSpace(out), &resp); err != nil {
		return nil, err
	}
	if len(resp.Records) == 0 {
		return nil, nil
	}
	// Prefer the most recently updated record (or the last record if timestamps match).
	best := resp.Records[len(resp.Records)-1]
	for _, r := range resp.Records {
		if r.UpdatedAt > best.UpdatedAt {
			best = r
		}
	}
	if best.State == "" {
		return nil, nil
	}
	msg := best.Msg
	if msg == "" {
		msg = best.Message
	}
	app := best.App
	if app == "" {
		app = best.EffectiveApp
	}
	return &herdr.Status{
		State: best.State,
		Kind:  best.Kind,
		App:   app,
		Title: best.Title,
		Msg:   msg,
	}, nil
}

func (c *Client) fetchSize(ctx context.Context, blockID string) (cols, rows int, err error) {
	out, err := c.execRex(ctx, nil, "block", "call", "-b", blockID, "size")
	if err != nil {
		return 0, 0, err
	}
	var resp struct {
		Columns int `json:"columns"`
		Cols    int `json:"cols"`
		Rows    int `json:"rows"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &resp); err != nil {
		return 0, 0, err
	}
	cols = resp.Columns
	if cols == 0 {
		cols = resp.Cols
	}
	return cols, resp.Rows, nil
}

func (c *Client) fetchTitle(ctx context.Context, blockID string) (string, error) {
	out, err := c.execRex(ctx, nil, "block", "call", "-b", blockID, "title")
	if err != nil {
		return "", err
	}
	var resp struct {
		Title string `json:"title"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &resp); err != nil {
		return "", err
	}
	return resp.Title, nil
}

// enrichTerminal fills PID, foreground process, exit state, OSC 7501 status,
// dimensions, and title from live Rex block methods in parallel.
func (c *Client) enrichTerminal(ctx context.Context, t *herdr.Terminal) {
	if t.Address == "" || t.State != "live" {
		return
	}
	var (
		wg     sync.WaitGroup
		proc   *rexProcessResp
		status *herdr.Status
		cols   int
		rows   int
		title  string
	)
	wg.Add(4)
	go func() {
		defer wg.Done()
		proc, _ = c.fetchProcess(ctx, t.Address)
	}()
	go func() {
		defer wg.Done()
		status, _ = c.fetchProgramStatus(ctx, t.Address)
	}()
	go func() {
		defer wg.Done()
		cols, rows, _ = c.fetchSize(ctx, t.Address)
	}()
	go func() {
		defer wg.Done()
		title, _ = c.fetchTitle(ctx, t.Address)
	}()
	wg.Wait()

	if proc != nil {
		if proc.Child != nil {
			if proc.Child.PID > 0 {
				t.PID = proc.Child.PID
			}
			if t.Cwd == "" && proc.Child.Cwd != "" {
				t.Cwd = proc.Child.Cwd
			}
		}
		if proc.Foreground != nil && proc.Foreground.PID > 0 {
			t.Foreground = &herdr.Foreground{
				PID:  proc.Foreground.PID,
				Name: proc.Foreground.Name,
				Cwd:  proc.Foreground.Cwd,
			}
		}
		if proc.LastExit != nil {
			code := proc.LastExit.ExitCode
			t.State = "finished"
			t.ExitCode = &code
			t.Reason = "exited"
		}
	}
	if status != nil {
		t.Status = status
	}
	if cols > 0 && rows > 0 {
		t.Cols = cols
		t.Rows = rows
	}
	if title != "" {
		t.Title = title
	}
}

func (c *Client) resizeBlock(ctx context.Context, blockID string, cols, rows int, cell *[2]int) error {
	payload := map[string]any{
		"columns": cols,
		"rows":    rows,
	}
	if cell != nil && cell[0] > 0 && cell[1] > 0 {
		payload["cell_width_px"] = cell[0]
		payload["cell_height_px"] = cell[1]
	}
	raw, _ := json.Marshal(payload)
	_, err := c.execRex(ctx, nil, "block", "call", "-b", blockID, "resize", string(raw))
	return err
}

// Read captures the visible plain-text screen of a Rex terminal block.
func (c *Client) Read(ctx context.Context, terminal string, _ int) (string, error) {
	out, err := c.execRex(ctx, nil, "capture", "-b", terminal, "--format=text", "--trim")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// Send writes text into a Rex block via `rex send` (bracketed-paste wrapped
// when multiline) and submits with `rex send-key enter`. If the block is
// currently blocked on a permission/question dialog (OSC 7501 state=blocked),
// Send rejects the request with a blocked RPCError so prompts/steers cannot
// accidentally answer an approval prompt; use SendForce to bypass that guard.
func (c *Client) Send(ctx context.Context, terminal, text string) error {
	st, err := c.fetchProgramStatus(ctx, terminal)
	if err != nil {
		return fmt.Errorf("rex check blocked status: %w", err)
	}
	if st != nil && st.State == "blocked" {
		kind := st.Kind
		if kind == "" {
			kind = "blocked"
		}
		return &herdr.RPCError{
			Kind:    "blocked",
			Message: fmt.Sprintf("%s is blocked (%s)", terminal, kind),
		}
	}
	return c.sendUnconditional(ctx, terminal, text)
}

// SendForce submits text into a Rex block regardless of blocked status.
func (c *Client) SendForce(ctx context.Context, terminal, text string) error {
	return c.sendUnconditional(ctx, terminal, text)
}

func (c *Client) sendUnconditional(ctx context.Context, terminal, text string) error {
	if text != "" {
		payload := []byte(text)
		if strings.ContainsAny(text, "\r\n") {
			payload = append([]byte("\x1b[200~"), payload...)
			payload = append(payload, []byte("\x1b[201~")...)
		}
		if _, err := c.execRex(ctx, payload, "send", "-b", terminal); err != nil {
			return err
		}
	}
	return c.Keys(ctx, terminal, "enter")
}

// Keys presses named keys using `rex send-key`.
func (c *Client) Keys(ctx context.Context, terminal string, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	args := make([]string, 0, 3+len(keys))
	args = append(args, "send-key", "-b", terminal)
	for _, k := range keys {
		args = append(args, mapRexKey(k))
	}
	_, err := c.execRex(ctx, nil, args...)
	return err
}

// Interrupt sends Esc to cancel AGY's current turn.
func (c *Client) Interrupt(ctx context.Context, terminal string, _ float64) error {
	return c.Keys(ctx, terminal, "esc")
}

// Kill closes the Rex block, and kills its dedicated Rex session only when no
// other blocks (e.g. user-added panes) exist in that session. Metadata and
// staged Put files are retained if Rex fails to close a live block so
// attachments remain accessible and callers can retry cleanly.
func (c *Client) Kill(ctx context.Context, terminal string) error {
	c.mu.Lock()
	var dedicated bool
	var sessionID string
	if m := c.meta[terminal]; m != nil {
		dedicated = m.dedicatedSession
		sessionID = m.sessionID
	}
	c.mu.Unlock()

	killWholeSession := false
	if dedicated && sessionID != "" {
		// Only kill the dedicated session when our block is the sole remaining block.
		if bOut, bErr := c.execRex(ctx, nil, "block", "ls", "-s", sessionID, "--short=false", "--json"); bErr == nil {
			if blocks, pErr := parseBlocksJSON(bOut); pErr == nil {
				otherBlocks := 0
				for _, b := range blocks {
					if b.blockID() != terminal {
						otherBlocks++
					}
				}
				killWholeSession = otherBlocks == 0
			}
		}
	}

	var err error
	if killWholeSession {
		_, err = c.execRex(ctx, nil, "kill", sessionID)
	} else {
		_, err = c.execRex(ctx, nil, "block", "close", terminal)
	}
	if err != nil && !isRexNotFound(err) {
		return err
	}

	c.mu.Lock()
	delete(c.meta, terminal)
	staged := c.putDirs[terminal]
	delete(c.putDirs, terminal)
	c.mu.Unlock()

	for _, dir := range staged {
		_ = os.RemoveAll(dir)
	}
	c.cleanupPersistedPutDirs(terminal)
	return nil
}

// blockStagePrefix returns an unambiguous fixed-length directory prefix for a
// terminal block ID so sibling IDs (such as "blk-1" and "blk-1-2") never collide.
func blockStagePrefix(terminal string) string {
	sum := sha256.Sum256([]byte(terminal))
	return "b-" + hex.EncodeToString(sum[:8]) + "-"
}

func (c *Client) cleanupPersistedPutDirs(terminal string) {
	rootDir, err := c.existingPutRoot()
	if err != nil || rootDir == "" {
		return
	}
	prefix := blockStagePrefix(terminal)
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			_ = os.RemoveAll(filepath.Join(rootDir, e.Name()))
		}
	}
}

func (c *Client) existingPutRoot() (string, error) {
	c.mu.Lock()
	if c.putRoot != "" {
		root := c.putRoot
		c.mu.Unlock()
		return root, nil
	}
	configured := c.opts.PutDir
	c.mu.Unlock()
	if configured != "" {
		return configured, nil
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		return filepath.Join(cacheDir, "vandra-agy-rex-puts"), nil
	}
	return "", nil
}

func (c *Client) ensurePutRoot() (string, error) {
	c.mu.Lock()
	if c.putRoot != "" {
		root := c.putRoot
		c.mu.Unlock()
		return root, nil
	}
	configured := c.opts.PutDir
	c.mu.Unlock()

	var root string
	var err error
	var isRandomTemp bool
	if configured != "" {
		if err = os.MkdirAll(configured, 0o700); err != nil {
			return "", err
		}
		root = configured
	} else if cacheDir, cerr := os.UserCacheDir(); cerr == nil && cacheDir != "" {
		// Private per-user cache dir (not world-writable /tmp) persists across
		// plugin restarts so Kill can rediscover and clean up staged files.
		root = filepath.Join(cacheDir, "vandra-agy-rex-puts")
		if err = os.MkdirAll(root, 0o700); err != nil {
			return "", err
		}
	} else {
		isRandomTemp = true
		root, err = os.MkdirTemp("", "vandra-agy-rex-put-*")
		if err != nil {
			return "", err
		}
	}

	c.mu.Lock()
	if c.putRoot == "" {
		c.putRoot = root
	} else if isRandomTemp {
		_ = os.RemoveAll(root)
		root = c.putRoot
	}
	c.mu.Unlock()
	return root, nil
}

// Put writes a pasted file into an unpredictable private staging directory
// using os.OpenRoot + O_EXCL to avoid symlink traversal or collisions.
func (c *Client) Put(_ context.Context, terminal, name string, data []byte) (string, error) {
	if len(data) > herdr.MaxPutBytes {
		return "", fmt.Errorf("file exceeds %d bytes limit", herdr.MaxPutBytes)
	}
	base := filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	if base == "" || base == "." || base == ".." {
		return "", errors.New("rex: invalid filename")
	}
	rootDir, err := c.ensurePutRoot()
	if err != nil {
		return "", err
	}
	subDir, err := os.MkdirTemp(rootDir, blockStagePrefix(terminal)+"*")
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(subDir)
	if err != nil {
		_ = os.RemoveAll(subDir)
		return "", err
	}
	defer func() { _ = root.Close() }()

	f, err := root.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		_ = os.RemoveAll(subDir)
		return "", err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.RemoveAll(subDir)
		return "", writeErr
	}
	if closeErr != nil {
		_ = os.RemoveAll(subDir)
		return "", closeErr
	}

	c.mu.Lock()
	c.putDirs[terminal] = append(c.putDirs[terminal], subDir)
	c.mu.Unlock()
	return filepath.Join(subDir, base), nil
}

func mapRexKey(k string) string {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "return", "enter":
		return "enter"
	case "escape", "esc":
		return "esc"
	case "space", " ":
		return "space"
	default:
		return k
	}
}

func sanitizeDirToken(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
	}
	if sb.Len() == 0 {
		return "block"
	}
	return sb.String()
}

func labelsMatch(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

type rexProgramStatus struct {
	State        string `json:"state"`
	Kind         string `json:"kind"`
	App          string `json:"app"`
	EffectiveApp string `json:"effective_app"`
	Title        string `json:"title"`
	Msg          string `json:"msg"`
	Message      string `json:"message"`
	UpdatedAt    string `json:"updated_at"`
}

type rexBlock struct {
	ID            string            `json:"id"`
	BlockID       string            `json:"block_id"`
	SessionID     string            `json:"session_id"`
	Label         string            `json:"label"`
	SessionLabel  string            `json:"session_label"`
	Title         string            `json:"title"`
	State         string            `json:"state"`
	Exited        bool              `json:"exited"`
	ExitCode      *int32            `json:"exit_code"`
	PID           int               `json:"pid"`
	Cols          int               `json:"cols"`
	Rows          int               `json:"rows"`
	Cwd           string            `json:"cwd"`
	Argv          []string          `json:"argv"`
	ProgramStatus *rexProgramStatus `json:"program_status"`
	Status        *rexProgramStatus `json:"status"`
}

func (b rexBlock) blockID() string {
	if b.BlockID != "" {
		return b.BlockID
	}
	return b.ID
}

func (c *Client) blockToTerminal(b rexBlock) herdr.Terminal {
	addr := b.blockID()

	// Snapshot cached blockMeta fields while holding c.mu to avoid racing with Resize.
	var (
		hasMeta    bool
		metaLabels map[string]string
		metaArgv   []string
		metaCwd    string
		metaCols   int
		metaRows   int
	)
	c.mu.Lock()
	if m := c.meta[addr]; m != nil {
		hasMeta = true
		if len(m.labels) > 0 {
			metaLabels = make(map[string]string, len(m.labels))
			for k, v := range m.labels {
				metaLabels[k] = v
			}
		}
		metaArgv = append([]string(nil), m.argv...)
		metaCwd = m.cwd
		metaCols = m.cols
		metaRows = m.rows
	}
	c.mu.Unlock()

	labels := map[string]string{}
	var labelBypass bool
	if decoded, bypass, ok := decodeLabel(b.Label); ok {
		labels = decoded
		labelBypass = bypass
	} else if isDefaultUnlabeledBlock(b.Label) {
		if decoded, bypass, ok := decodeLabel(b.SessionLabel); ok {
			labels = decoded
			labelBypass = bypass
		}
	}
	for k, v := range metaLabels {
		labels[k] = v
	}

	state := "live"
	if b.Exited || strings.EqualFold(b.State, "exited") || strings.EqualFold(b.State, "closed") || strings.EqualFold(b.State, "finished") {
		state = "finished"
	}
	var st *herdr.Status
	ps := b.ProgramStatus
	if ps == nil {
		ps = b.Status
	}
	if ps != nil && ps.State != "" {
		msg := ps.Msg
		if msg == "" {
			msg = ps.Message
		}
		st = &herdr.Status{
			State: ps.State,
			Kind:  ps.Kind,
			App:   ps.App,
			Title: ps.Title,
			Msg:   msg,
		}
	}
	argv := b.Argv
	cwd := b.Cwd
	cols, rows := b.Cols, b.Rows
	if hasMeta {
		if len(argv) == 0 {
			argv = metaArgv
		}
		if cwd == "" {
			cwd = metaCwd
		}
		if cols <= 0 {
			cols = metaCols
		}
		if rows <= 0 {
			rows = metaRows
		}
	}
	if len(argv) == 0 && labelBypass {
		argv = []string{"agy", "--dangerously-skip-permissions"}
	}
	return herdr.Terminal{
		Address:  addr,
		Name:     b.Label,
		Argv:     argv,
		Cwd:      cwd,
		State:    state,
		PID:      b.PID,
		Cols:     cols,
		Rows:     rows,
		Title:    b.Title,
		Labels:   labels,
		ExitCode: b.ExitCode,
		Status:   st,
	}
}

func parseCreateJSON(out []byte) (sessionID, blockID string, pid int) {
	trimmed := bytes.TrimSpace(out)
	var obj struct {
		ID             string   `json:"id"`
		SessionID      string   `json:"session_id"`
		BlockID        string   `json:"block_id"`
		BlockIDs       []string `json:"block_ids"`
		PID            int      `json:"pid"`
		InitialWindows []struct {
			WindowID string   `json:"window_id"`
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
		Session *struct {
			ID string `json:"id"`
		} `json:"session"`
		Block *struct {
			ID  string `json:"id"`
			PID int    `json:"pid"`
		} `json:"block"`
		Blocks []struct {
			ID  string `json:"id"`
			PID int    `json:"pid"`
		} `json:"blocks"`
	}
	if json.Unmarshal(trimmed, &obj) != nil {
		// Fallback for plain single-line ID output.
		line := strings.TrimSpace(string(trimmed))
		if line != "" && !strings.ContainsAny(line, " \t\n") {
			return line, "", 0
		}
		return "", "", 0
	}
	sessionID = obj.SessionID
	if sessionID == "" && obj.Session != nil {
		sessionID = obj.Session.ID
	}
	blockID = obj.BlockID
	pid = obj.PID
	if blockID == "" && len(obj.BlockIDs) > 0 {
		blockID = obj.BlockIDs[0]
	}
	if blockID == "" {
		for _, w := range obj.InitialWindows {
			if len(w.BlockIDs) > 0 {
				blockID = w.BlockIDs[0]
				break
			}
		}
	}
	if blockID == "" && obj.Block != nil {
		blockID = obj.Block.ID
		if pid == 0 {
			pid = obj.Block.PID
		}
	}
	if blockID == "" && len(obj.Blocks) > 0 {
		blockID = obj.Blocks[0].ID
		if pid == 0 {
			pid = obj.Blocks[0].PID
		}
	}
	// When `rex new --json` returns only `{id: "<sessionID>"}` without block_id.
	if sessionID == "" && blockID == "" {
		sessionID = obj.ID
	} else if blockID == "" && obj.ID != "" && obj.ID != sessionID {
		blockID = obj.ID
	}
	return sessionID, blockID, pid
}

func parseBlocksJSON(out []byte) ([]rexBlock, error) {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var list []rexBlock
	if err := json.Unmarshal(trimmed, &list); err == nil {
		return list, nil
	}
	var wrap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &wrap); err == nil {
		if raw, ok := wrap["blocks"]; ok {
			var blocks []rexBlock
			if err := json.Unmarshal(raw, &blocks); err != nil {
				return nil, fmt.Errorf("rex blocks JSON decode: %w", err)
			}
			return blocks, nil
		}
	}
	snippet := string(trimmed)
	if len(snippet) > 120 {
		snippet = snippet[:120] + "…"
	}
	return nil, fmt.Errorf("rex blocks JSON: unexpected payload %q", snippet)
}
