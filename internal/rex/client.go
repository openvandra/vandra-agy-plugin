// Package rex implements a Superlogical Rex terminal backend for
// vandra-agy-plugin, allowing Vandra AGY sessions to run inside Rex Server
// panes so they can be viewed and taken over natively from Rex Mac/iOS apps.
package rex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	Host    string // optional --host target (REX_HOST)
	Session string // optional shared Rex session label/ID (REX_VANDRA_SESSION)
	PutDir  string // local staging directory for terminal-put files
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

	mu   sync.Mutex
	bin  string
	meta map[string]*blockMeta // blockID -> metadata
}

// NewClient constructs a Rex backend client.
func NewClient(opts Options) *Client {
	if opts.Server == "" {
		opts.Server = os.Getenv("REX_SERVER")
	}
	if opts.Host == "" {
		opts.Host = os.Getenv("REX_HOST")
	}
	if opts.Session == "" {
		opts.Session = os.Getenv("REX_VANDRA_SESSION")
	}
	if opts.PutDir == "" {
		opts.PutDir = filepath.Join(os.TempDir(), "vandra-agy-rex-puts")
	}
	return &Client{
		opts: opts,
		meta: make(map[string]*blockMeta),
	}
}

// FindBinary locates the `rex` CLI executable.
func FindBinary(explicit string) string {
	candidates := []string{explicit, os.Getenv("REX_BIN")}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "bin", "rex"))
	}
	candidates = append(candidates,
		"/Applications/Rex.app/Contents/MacOS/rex",
		"/opt/homebrew/bin/rex",
		"/usr/local/bin/rex",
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

// encodeLabel encodes Vandra session/agent/account labels into a Rex session
// or block label so sessions can be rediscovered cleanly after plugin restarts.
func encodeLabel(labels map[string]string) string {
	sid := labels["vandra_session"]
	if sid == "" {
		return labelPrefix + "session"
	}
	acct := labels["vandra_account"]
	if acct != "" {
		return labelPrefix + sid + ":" + acct
	}
	return labelPrefix + sid
}

// decodeLabel reconstructs Vandra labels from a Rex session/block label.
func decodeLabel(label string) (map[string]string, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(label), labelPrefix)
	if !ok || rest == "" {
		return nil, false
	}
	sid, acct, _ := strings.Cut(rest, ":")
	if sid == "" {
		return nil, false
	}
	return map[string]string{
		"vandra_agent":   "agy",
		"vandra_session": sid,
		"vandra_account": acct,
	}, true
}

// Run starts agy in a new Rex session (or shared Rex session block) and returns
// a herdr.Terminal descriptor addressed by the Rex block ID.
func (c *Client) Run(ctx context.Context, opts herdr.RunOptions) (herdr.Terminal, error) {
	if len(opts.Argv) == 0 {
		return herdr.Terminal{}, errors.New("rex: empty argv")
	}
	label := encodeLabel(opts.Labels)
	var args []string
	dedicated := c.opts.Session == ""
	if dedicated {
		args = append(args, "new", label)
	} else {
		args = append(args, "run", "-s", c.opts.Session, "--label", label, "--focus=false")
	}
	if c.opts.Host != "" {
		args = append(args, "--host", c.opts.Host)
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
	if blockID == "" && sessionID != "" {
		// Resolve the initial block created inside the new session.
		if bOut, bErr := c.execRex(ctx, nil, "block", "ls", "-s", sessionID, "--short=false", "--json"); bErr == nil {
			if blocks := parseBlocksJSON(bOut); len(blocks) > 0 {
				blockID = blocks[0].blockID()
				if pid == 0 {
					pid = blocks[0].PID
				}
			}
		}
	}
	if blockID == "" {
		return herdr.Terminal{}, fmt.Errorf("rex: could not determine created block ID from output: %s", strings.TrimSpace(string(out)))
	}

	cols, rows := opts.Cols, opts.Rows
	if cols <= 0 || rows <= 0 {
		cols, rows = 120, 40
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
		Address: blockID,
		Name:    label,
		Argv:    append([]string(nil), opts.Argv...),
		Cwd:     opts.Cwd,
		State:   "live",
		PID:     pid,
		Cols:    cols,
		Rows:    rows,
		Labels:  labelsCopy,
	}, nil
}

// List returns live Rex blocks matching the requested Vandra labels.
func (c *Client) List(ctx context.Context, all bool, labels map[string]string) ([]herdr.Terminal, error) {
	args := []string{"block", "ls", "--short=false", "--json"}
	if c.opts.Session != "" {
		args = append(args, "-s", c.opts.Session)
	} else {
		args = append(args, "-A")
	}
	if c.opts.Host != "" {
		args = append(args, "--host", c.opts.Host)
	}
	out, err := c.execRex(ctx, nil, args...)
	if err != nil {
		return nil, err
	}
	rawBlocks := parseBlocksJSON(out)
	var terms []herdr.Terminal
	for _, b := range rawBlocks {
		t := c.blockToTerminal(b)
		if !all && t.State != "live" {
			continue
		}
		if !labelsMatch(t.Labels, labels) {
			continue
		}
		terms = append(terms, t)
	}
	return terms, nil
}

// Get inspects a single Rex block and maps its OSC 7501 program_status to herdr.Status.
func (c *Client) Get(ctx context.Context, terminal string) (herdr.Terminal, error) {
	out, err := c.execRex(ctx, nil, "block", "inspect", terminal, "--json")
	if err != nil {
		// Fall back to list scan in case block inspect requires -b or exited.
		if list, lerr := c.List(ctx, true, nil); lerr == nil {
			for _, t := range list {
				if t.Address == terminal {
					return t, nil
				}
			}
		}
		return herdr.Terminal{Address: terminal, State: "finished"}, nil
	}
	var b rexBlock
	if err := json.Unmarshal(bytes.TrimSpace(out), &b); err != nil {
		return herdr.Terminal{}, fmt.Errorf("rex block inspect decode: %w", err)
	}
	if b.ID == "" && b.BlockID == "" {
		b.ID = terminal
	}
	return c.blockToTerminal(b), nil
}

// Read captures the visible plain-text screen of a Rex terminal block.
func (c *Client) Read(ctx context.Context, terminal string, _ int) (string, error) {
	out, err := c.execRex(ctx, nil, "capture", "-b", terminal, "--format=text", "--trim")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// Send pastes text and presses Enter atomically via `rex send --submit`.
func (c *Client) Send(ctx context.Context, terminal, text string) error {
	_, err := c.execRex(ctx, []byte(text), "send", "--submit", "-b", terminal)
	return err
}

// SendForce submits text into a Rex block regardless of blocked status.
func (c *Client) SendForce(ctx context.Context, terminal, text string) error {
	return c.Send(ctx, terminal, text)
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

// Kill closes the Rex block (and its dedicated Rex session when owned by Vandra).
func (c *Client) Kill(ctx context.Context, terminal string) error {
	c.mu.Lock()
	m := c.meta[terminal]
	delete(c.meta, terminal)
	c.mu.Unlock()

	var err error
	if m != nil && m.dedicatedSession && m.sessionID != "" {
		_, err = c.execRex(ctx, nil, "kill", m.sessionID)
	} else {
		_, err = c.execRex(ctx, nil, "block", "close", terminal)
	}
	_ = os.RemoveAll(filepath.Join(c.opts.PutDir, sanitizeDirToken(terminal)))
	return err
}

// Put writes a pasted file beside the session and returns its path.
func (c *Client) Put(ctx context.Context, terminal, name string, data []byte) (string, error) {
	if len(data) > herdr.MaxPutBytes {
		return "", fmt.Errorf("file exceeds %d bytes limit", herdr.MaxPutBytes)
	}
	base := filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	if base == "" || base == "." || base == ".." {
		return "", errors.New("rex: invalid filename")
	}
	dir := filepath.Join(c.opts.PutDir, sanitizeDirToken(terminal))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, base)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return "", err
	}
	if c.opts.Host != "" {
		remote := "/tmp/vandra-agy-" + sanitizeDirToken(terminal) + "-" + base
		if _, err := c.execRex(ctx, nil, "cp", dst, c.opts.Host+":"+remote); err != nil {
			return "", err
		}
		return remote, nil
	}
	return dst, nil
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
	State   string `json:"state"`
	Kind    string `json:"kind"`
	App     string `json:"app"`
	Title   string `json:"title"`
	Msg     string `json:"msg"`
	Message string `json:"message"`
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
	c.mu.Lock()
	m := c.meta[addr]
	c.mu.Unlock()

	labels := map[string]string{}
	if decoded, ok := decodeLabel(b.Label); ok {
		labels = decoded
	} else if decoded, ok := decodeLabel(b.SessionLabel); ok {
		labels = decoded
	}
	if m != nil {
		for k, v := range m.labels {
			labels[k] = v
		}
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
	if m != nil {
		if len(argv) == 0 {
			argv = append([]string(nil), m.argv...)
		}
		if cwd == "" {
			cwd = m.cwd
		}
		if cols <= 0 {
			cols = m.cols
		}
		if rows <= 0 {
			rows = m.rows
		}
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
		ID        string `json:"id"`
		SessionID string `json:"session_id"`
		BlockID   string `json:"block_id"`
		PID       int    `json:"pid"`
		Session   *struct {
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

func parseBlocksJSON(out []byte) []rexBlock {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil
	}
	var list []rexBlock
	if json.Unmarshal(trimmed, &list) == nil {
		return list
	}
	var wrap struct {
		Blocks []rexBlock `json:"blocks"`
	}
	if json.Unmarshal(trimmed, &wrap) == nil {
		return wrap.Blocks
	}
	return nil
}
