// Package herdr is a Go client for herdr-core (hc), speaking both plain
// JSON-RPC 2.0 and herdr-core's 8-kind binary framed attach protocol over
// Unix domain sockets.
package herdr

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Wire constants matching herdr-core/crates/herdr-core/src/wire.rs and put.rs.
const (
	FrameHeader         = 9
	MaxPayload          = 16 << 20
	MaxLine             = 64 << 20
	MaxPutBytes         = 8 << 20
	StreamWindow        = 256 << 10
	CreditThreshold     = 64 << 10
	FrameData           = byte(0)
	FrameCredit         = byte(1)
	FrameClose          = byte(2)
	FrameResize         = byte(3)
	FrameFocus          = byte(4)
	FrameFacts          = byte(5)
	FrameAutomaticInput = byte(6)
	FrameSizeControl    = byte(7)
)

// RPCError is a structured error returned by herdr-core.
type RPCError struct {
	Code    int
	Kind    string
	Message string
	Hint    string
}

func (e *RPCError) Error() string {
	if e.Kind != "" {
		return fmt.Sprintf("herdr-core %s: %s", e.Kind, e.Message)
	}
	return fmt.Sprintf("herdr-core: %s", e.Message)
}

// Display describes a viewer's colors (#rrggbb) and cell size in pixels.
type Display struct {
	FG     string  `json:"fg,omitempty"`
	BG     string  `json:"bg,omitempty"`
	Cursor string  `json:"cursor,omitempty"`
	Cell   *[2]int `json:"cell,omitempty"`
}

// Terminal is a terminal record returned by herdr-core.
type Terminal struct {
	Address    string            `json:"address"`
	Name       string            `json:"name"`
	Argv       []string          `json:"argv"`
	Cwd        string            `json:"cwd"`
	State      string            `json:"state"`
	PID        int               `json:"pid"`
	Cols       int               `json:"cols"`
	Rows       int               `json:"rows"`
	Title      string            `json:"title"`
	Labels     map[string]string `json:"labels"`
	Reason     string            `json:"reason"`
	ExitCode   *int32            `json:"exit_code"`
	Signal     *int32            `json:"signal"`
	Status     *Status           `json:"status"`
	Foreground *Foreground       `json:"foreground"`
}

// Status is an OSC 7501 program status record reported by herdr-core.
type Status struct {
	State string `json:"state"`
	Kind  string `json:"kind,omitempty"`
	App   string `json:"app,omitempty"`
	Title string `json:"title,omitempty"`
	Msg   string `json:"msg,omitempty"`
}

// Foreground describes the foreground process group inside a terminal.
type Foreground struct {
	PID  int      `json:"pid"`
	Name string   `json:"name"`
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd"`
}

// CloseReason is the JSON payload on a server-sent CLOSE frame.
type CloseReason struct {
	Reason   string `json:"reason"`
	ExitCode *int32 `json:"exit_code"`
	Signal   *int32 `json:"signal"`
}

// RunOptions configures terminal.run.
type RunOptions struct {
	Argv       []string          `json:"argv,omitempty"`
	Cwd        string            `json:"cwd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	Name       string            `json:"name,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	Cols       int               `json:"cols,omitempty"`
	Rows       int               `json:"rows,omitempty"`
	Display    *Display          `json:"display,omitempty"`
	Keep       bool              `json:"keep,omitempty"`
	Notify     bool              `json:"notify,omitempty"`
	Background bool              `json:"-"`
}

// Client talks to a local herdr-core Unix socket, auto-starting herdr-core if installed.
type Client struct {
	mu      sync.Mutex
	socket  string
	bin     string
	seq     atomic.Int64
	started bool
}

// NewClient constructs a herdr-core client. If socket is empty, default
// herdr-core socket candidates are discovered automatically.
func NewClient(socket, bin string) *Client {
	return &Client{socket: socket, bin: bin}
}

// DiscoverSockets returns candidate Unix socket paths for herdr-core.
func DiscoverSockets() []string {
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		for _, existing := range out {
			if existing == p {
				return
			}
		}
		out = append(out, p)
	}
	if s := os.Getenv("HERDR_CORE_SOCKET"); s != "" {
		add(s)
	}
	stateBase := os.Getenv("XDG_STATE_HOME")
	if stateBase == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			stateBase = filepath.Join(home, ".local", "state")
		}
	}
	if stateBase != "" {
		session := os.Getenv("HC_SESSION")
		if session == "" {
			session = "default"
		}
		add(filepath.Join(stateBase, "herdr-core", session, session+".sock"))
		add(filepath.Join(stateBase, "herdr-core", session+".sock"))
		if session != "default" {
			add(filepath.Join(stateBase, "herdr-core", "default", "default.sock"))
		}
		add(filepath.Join(stateBase, "herdr-core", "herdr-app", "herdr-app.sock"))
	}
	return out
}

// FindBinary locates the herdr-core executable.
func FindBinary(explicit string) string {
	candidates := []string{explicit, os.Getenv("HERDR_CORE_BIN")}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "bin", "herdr-core"))
	}
	candidates = append(candidates, "/opt/homebrew/bin/herdr-core", "/usr/local/bin/herdr-core")
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("herdr-core"); err == nil {
		return p
	}
	return ""
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	c.mu.Lock()
	sock := c.socket
	bin := c.bin
	c.mu.Unlock()

	dialer := net.Dialer{Timeout: 3 * time.Second}
	if sock != "" {
		conn, err := dialer.DialContext(ctx, "unix", sock)
		if err == nil {
			return conn, nil
		}
	} else {
		for _, cand := range DiscoverSockets() {
			conn, err := dialer.DialContext(ctx, "unix", cand)
			if err == nil {
				c.mu.Lock()
				c.socket = cand
				c.mu.Unlock()
				return conn, nil
			}
		}
	}

	// Attempt to start herdr-core once if installed.
	if err := c.ensureStarted(ctx, bin); err != nil {
		return nil, err
	}
	for _, cand := range c.candidates() {
		conn, err := dialer.DialContext(ctx, "unix", cand)
		if err == nil {
			c.mu.Lock()
			c.socket = cand
			c.mu.Unlock()
			return conn, nil
		}
	}
	return nil, errors.New("herdr-core is not running and could not be reached")
}

func (c *Client) candidates() []string {
	c.mu.Lock()
	sock := c.socket
	c.mu.Unlock()
	if sock != "" {
		return []string{sock}
	}
	return DiscoverSockets()
}

func (c *Client) ensureStarted(ctx context.Context, explicitBin string) error {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return errors.New("herdr-core socket unavailable")
	}
	bin := FindBinary(explicitBin)
	if bin == "" {
		c.mu.Unlock()
		return errors.New("herdr-core not found; install with: curl -fsSL https://releases.herdr.dev/core/install.sh | sh")
	}
	c.started = true
	c.mu.Unlock()

	startCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(startCtx, bin, "server", "start")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("start herdr-core: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcResponse struct {
	ID     int64           `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    *struct {
			Kind string `json:"kind"`
			Hint string `json:"hint"`
		} `json:"data"`
	} `json:"error"`
}

func (r *rpcResponse) err() error {
	if r.Error == nil {
		return nil
	}
	e := &RPCError{Code: r.Error.Code, Message: r.Error.Message}
	if r.Error.Data != nil {
		e.Kind = r.Error.Data.Kind
		e.Hint = r.Error.Data.Hint
	}
	return e
}

// Call executes one plain JSON-RPC 2.0 method on herdr-core.
func (c *Client) Call(ctx context.Context, method string, params, out any) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if params == nil {
		params = map[string]any{}
	}
	reqBytes, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      c.seq.Add(1),
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(reqBytes, '\n')); err != nil {
		return err
	}
	line, err := readLine(bufio.NewReaderSize(conn, 64<<10))
	if err != nil {
		return err
	}
	var resp rpcResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return err
	}
	if err := resp.err(); err != nil {
		return err
	}
	if out == nil || len(resp.Result) == 0 {
		return nil
	}
	return json.Unmarshal(resp.Result, out)
}

func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > MaxLine {
			return nil, errors.New("herdr-core answer too large")
		}
		line = append(line, part...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return bytes.TrimSpace(line), err
		}
	}
}

// Run starts a program in a new herdr-core terminal and returns its record.
func (c *Client) Run(ctx context.Context, opts RunOptions) (Terminal, error) {
	params := map[string]any{
		"argv":      opts.Argv,
		"no_parent": true,
	}
	if opts.Cwd != "" {
		params["cwd"] = opts.Cwd
	}
	if len(opts.Env) > 0 {
		params["env"] = opts.Env
	}
	if opts.Name != "" {
		params["name"] = opts.Name
	}
	if len(opts.Labels) > 0 {
		params["labels"] = opts.Labels
	}
	if opts.Cols > 0 && opts.Rows > 0 {
		params["size"] = map[string]int{"cols": opts.Cols, "rows": opts.Rows}
	}
	if opts.Display != nil {
		params["display"] = opts.Display
	}
	if opts.Keep {
		params["keep"] = true
	}
	if !opts.Notify {
		params["no_notify"] = true
	}
	var term Terminal
	if err := c.Call(ctx, "terminal.run", params, &term); err != nil {
		return Terminal{}, err
	}
	return term, nil
}

// List returns live terminals matching optional labels.
func (c *Client) List(ctx context.Context, all bool, labels map[string]string) ([]Terminal, error) {
	params := map[string]any{"all": all}
	if len(labels) > 0 {
		params["labels"] = labels
	}
	var res struct {
		Terminals []Terminal `json:"terminals"`
	}
	if err := c.Call(ctx, "terminal.list", params, &res); err != nil {
		return nil, err
	}
	return res.Terminals, nil
}

// Get fetches one terminal's current facts.
func (c *Client) Get(ctx context.Context, terminal string) (Terminal, error) {
	var term Terminal
	if err := c.Call(ctx, "terminal.get", map[string]any{"terminal": terminal}, &term); err != nil {
		return Terminal{}, err
	}
	return term, nil
}

// Read returns the visible screen text plus optional history lines.
func (c *Client) Read(ctx context.Context, terminal string, lines int) (string, error) {
	params := map[string]any{"terminal": terminal}
	if lines > 0 {
		params["lines"] = lines
	}
	var res struct {
		Text string `json:"text"`
	}
	if err := c.Call(ctx, "terminal.read", params, &res); err != nil {
		return "", err
	}
	return res.Text, nil
}

// Send pastes text and presses Enter (respecting herdr-core's draft_wait).
func (c *Client) Send(ctx context.Context, terminal, text string) error {
	return c.Call(ctx, "terminal.send", map[string]any{"terminal": terminal, "text": text}, nil)
}

// SendForce pastes text and presses Enter even when the agent reports blocked
// (e.g., answering a Write-in free-text dialog prompt).
func (c *Client) SendForce(ctx context.Context, terminal, text string) error {
	return c.Call(ctx, "terminal.send", map[string]any{"terminal": terminal, "text": text, "force": true}, nil)
}

// Keys presses named keys (e.g. "enter", "esc", "up", "down", "ctrl+c").
func (c *Client) Keys(ctx context.Context, terminal string, keys ...string) error {
	return c.Call(ctx, "terminal.keys", map[string]any{"terminal": terminal, "keys": keys}, nil)
}

// Interrupt presses the terminal's stop key (Esc for reporting agents, else Ctrl+C).
func (c *Client) Interrupt(ctx context.Context, terminal string, timeoutSec float64) error {
	params := map[string]any{"terminal": terminal}
	if timeoutSec > 0 {
		params["timeout"] = timeoutSec
	}
	return c.Call(ctx, "terminal.interrupt", params, nil)
}

// Kill terminates a terminal's program (HUP -> TERM -> KILL).
func (c *Client) Kill(ctx context.Context, terminal string) error {
	return c.Call(ctx, "terminal.kill", map[string]any{"terminal": terminal}, nil)
}

// Put writes bytes beside a live terminal and returns the landed path.
func (c *Client) Put(ctx context.Context, terminal, name string, data []byte) (string, error) {
	if len(data) > MaxPutBytes {
		return "", fmt.Errorf("file exceeds %d bytes limit", MaxPutBytes)
	}
	var res struct {
		Path string `json:"path"`
	}
	err := c.Call(ctx, "terminal.put", map[string]any{
		"terminal": terminal,
		"name":     name,
		"data":     base64.StdEncoding.EncodeToString(data),
	}, &res)
	return res.Path, err
}

// EncodeFrame encodes one herdr-core binary frame.
func EncodeFrame(channel uint32, kind byte, payload []byte) []byte {
	b := make([]byte, FrameHeader+len(payload))
	binary.LittleEndian.PutUint32(b[0:4], channel)
	b[4] = kind
	binary.LittleEndian.PutUint32(b[5:9], uint32(len(payload)))
	copy(b[FrameHeader:], payload)
	return b
}
