// Package mcpshim bridges Antigravity CLI MCP tool calls to Vandra's
// output/call RPC via a per-plugin Unix domain socket and a stdio mcp-shim
// subcommand. Outside Vandra (no VANDRA_MCP_SOCKET), mcp-shim returns an empty
// tool list so standalone agy usage is completely unaffected.
package mcpshim

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	EnvSocket  = "VANDRA_MCP_SOCKET"
	EnvSession = "VANDRA_MCP_SESSION"
	EnvToken   = "VANDRA_MCP_TOKEN"
)

// Tool describes one Vandra Node tool passed in PluginSessionRef.tools.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Schema      json.RawMessage `json:"schema,omitempty"`
}

// CallFunc executes one Vandra Node tool via output/call.
type CallFunc func(ctx context.Context, callID, tool string, args json.RawMessage) (string, error)

type sessionSlot struct {
	token   string
	tools   []Tool
	invoke  CallFunc
	turnCtx context.Context
}

type brokerRequest struct {
	Action  string          `json:"action"` // "list" or "call"
	Session string          `json:"session"`
	Token   string          `json:"token"`
	CallID  string          `json:"call_id,omitempty"`
	Tool    string          `json:"tool,omitempty"`
	Args    json.RawMessage `json:"args,omitempty"`
}

type brokerResponse struct {
	Tools []Tool `json:"tools,omitempty"`
	Text  string `json:"text,omitempty"`
	Error string `json:"error,omitempty"`
}

// Broker listens on a private Unix socket inside the plugin directory and
// routes authenticated MCP tool list/call requests to the active turn.
type Broker struct {
	socket  string
	tempDir string
	ln      net.Listener
	ctx     context.Context
	cancel  context.CancelFunc
	sem     chan struct{}

	mu       sync.RWMutex
	sessions map[string]*sessionSlot
	wg       sync.WaitGroup
}

const (
	// maxUnixSocketPath stays safely under macOS's 104-byte sockaddr_un.sun_path.
	maxUnixSocketPath = 96
	// maxBrokerConns bounds concurrent local MCP shim connections.
	maxBrokerConns = 32
	// brokerReadTimeout bounds reading one JSON request line from mcp-shim.
	brokerReadTimeout = 5 * time.Second
)

// NewBroker starts a private 0600 Unix socket broker at socketPath. If
// socketPath exceeds the OS Unix socket path limit, a short private 0700
// directory under /tmp is used and cleaned up on Close.
func NewBroker(socketPath string) (*Broker, error) {
	var tempDir string
	if len(socketPath) >= maxUnixSocketPath {
		var raw [6]byte
		_, _ = rand.Read(raw[:])
		tempDir = filepath.Join("/tmp", "vandra-agy-"+hex.EncodeToString(raw[:]))
		if err := os.MkdirAll(tempDir, 0o700); err != nil {
			return nil, err
		}
		socketPath = filepath.Join(tempDir, "m.sock")
	} else if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, err
	}
	_ = os.Chmod(socketPath, 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	b := &Broker{
		socket:   socketPath,
		tempDir:  tempDir,
		ln:       ln,
		ctx:      ctx,
		cancel:   cancel,
		sem:      make(chan struct{}, maxBrokerConns),
		sessions: make(map[string]*sessionSlot),
	}
	b.wg.Add(1)
	go b.acceptLoop()
	return b, nil
}

// Socket returns the Unix socket path for VANDRA_MCP_SOCKET.
func (b *Broker) Socket() string { return b.socket }

// Close cancels in-flight callbacks, stops accepting connections, and removes
// the socket file.
func (b *Broker) Close() error {
	b.cancel()
	err := b.ln.Close()
	b.wg.Wait()
	_ = os.Remove(b.socket)
	if b.tempDir != "" {
		_ = os.RemoveAll(b.tempDir)
	}
	return err
}

// RegisterSession allocates (or returns) a session token and updates its tools.
func (b *Broker) RegisterSession(sessionID string, tools []Tool) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	slot := b.sessions[sessionID]
	if slot == nil {
		var raw [24]byte
		_, _ = rand.Read(raw[:])
		slot = &sessionSlot{token: hex.EncodeToString(raw[:])}
		b.sessions[sessionID] = slot
	}
	if len(tools) > 0 {
		slot.tools = append([]Tool(nil), tools...)
	}
	return slot.token
}

// BindTurn attaches the active turn's context and output/call callback to
// sessionID and returns a cleanup function that detaches and cancels in-flight
// tool callbacks once the turn completes.
func (b *Broker) BindTurn(turnCtx context.Context, sessionID string, tools []Tool, invoke CallFunc) (token string, release func()) {
	if turnCtx == nil {
		turnCtx = context.Background()
	}
	callCtx, cancelTurn := context.WithCancel(turnCtx)
	b.mu.Lock()
	slot := b.sessions[sessionID]
	if slot == nil {
		var raw [24]byte
		_, _ = rand.Read(raw[:])
		slot = &sessionSlot{token: hex.EncodeToString(raw[:])}
		b.sessions[sessionID] = slot
	}
	if len(tools) > 0 {
		slot.tools = append([]Tool(nil), tools...)
	}
	slot.invoke = invoke
	slot.turnCtx = callCtx
	token = slot.token
	b.mu.Unlock()
	return token, func() {
		cancelTurn()
		b.mu.Lock()
		if cur := b.sessions[sessionID]; cur == slot {
			cur.invoke = nil
			cur.turnCtx = nil
		}
		b.mu.Unlock()
	}
}

func (b *Broker) acceptLoop() {
	defer b.wg.Done()
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		select {
		case b.sem <- struct{}{}:
		case <-b.ctx.Done():
			_ = conn.Close()
			return
		}
		b.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				<-b.sem
				_ = c.Close()
				b.wg.Done()
			}()
			b.handleConn(c)
		}(conn)
	}
}

func (b *Broker) handleConn(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(brokerReadTimeout))
	scanner := bufio.NewScanner(c)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)
	if !scanner.Scan() {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	var req brokerRequest
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		writeBrokerResponse(c, brokerResponse{Error: "invalid broker request"})
		return
	}
	b.mu.RLock()
	slot := b.sessions[req.Session]
	var tools []Tool
	var invoke CallFunc
	var turnCtx context.Context
	authed := slot != nil && subtle.ConstantTimeCompare([]byte(slot.token), []byte(req.Token)) == 1
	if authed {
		tools = append([]Tool(nil), slot.tools...)
		invoke = slot.invoke
		turnCtx = slot.turnCtx
	}
	b.mu.RUnlock()

	if !authed {
		writeBrokerResponse(c, brokerResponse{Error: "unauthorized session"})
		return
	}
	switch req.Action {
	case "list":
		writeBrokerResponse(c, brokerResponse{Tools: tools})
	case "call":
		if invoke == nil {
			writeBrokerResponse(c, brokerResponse{Error: "no active Vandra turn for this session"})
			return
		}
		args := req.Args
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		callCtx := b.ctx
		if turnCtx != nil {
			var stop context.CancelFunc
			callCtx, stop = context.WithCancel(turnCtx)
			stopAfter := context.AfterFunc(b.ctx, stop)
			defer func() {
				stopAfter()
				stop()
			}()
		}
		text, err := invoke(callCtx, req.CallID, req.Tool, args)
		if err != nil {
			writeBrokerResponse(c, brokerResponse{Error: err.Error()})
			return
		}
		writeBrokerResponse(c, brokerResponse{Text: text})
	default:
		writeBrokerResponse(c, brokerResponse{Error: "unknown broker action"})
	}
}

func writeBrokerResponse(c net.Conn, resp brokerResponse) {
	b, _ := json.Marshal(resp)
	_, _ = c.Write(append(b, '\n'))
}

// EnsureAGYPluginConfig installs the env-gated vandra-bridge MCP plugin under
// ~/.gemini/config/plugins/vandra-bridge so agy sessions launched by this
// plugin automatically load vandra-agy-plugin mcp-shim without affecting
// standalone agy sessions.
func EnsureAGYPluginConfig(selfBinary string) error {
	geminiDir := os.Getenv("ANTIGRAVITY_GEMINI_DIR")
	if geminiDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return fmt.Errorf("resolve home dir: %w", err)
		}
		geminiDir = filepath.Join(home, ".gemini")
	}
	return EnsureAGYPluginConfigAt(geminiDir, selfBinary)
}

// EnsureAGYPluginConfigAt installs the env-gated vandra-bridge MCP plugin under
// <geminiDir>/config/plugins/vandra-bridge for an isolated account home.
func EnsureAGYPluginConfigAt(geminiDir, selfBinary string) error {
	if selfBinary == "" {
		return errors.New("empty plugin binary path")
	}
	if geminiDir == "" {
		return errors.New("empty gemini directory")
	}
	unlock, err := lockBridgeConfig(geminiDir)
	if err != nil {
		return err
	}
	defer unlock()
	mcpCfg, err := json.MarshalIndent(map[string]any{
		"mcpServers": map[string]any{
			"vandra": map[string]any{
				"command": selfBinary,
				"args":    []string{"mcp-shim"},
			},
		},
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(geminiDir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(geminiDir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, parent := range []string{"config", "config/plugins"} {
		if err := root.Mkdir(parent, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err := root.Lstat(parent)
		if err != nil || !info.IsDir() {
			return errBridgeConflict
		}
	}
	files := map[string][]byte{
		"plugin.json":     []byte("{\n  \"name\": \"vandra-bridge\"\n}\n"),
		"mcp_config.json": append(mcpCfg, '\n'),
	}
	return installBridge(root, files)
}

const bridgeDir = "config/plugins/vandra-bridge"

func installBridge(root *os.Root, files map[string][]byte) error {
	if _, err := root.Lstat(bridgeDir); !errors.Is(err, os.ErrNotExist) {
		return matchBridge(root, files)
	}
	// Keep incomplete installs outside the directory scanned by the CLI.
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	staging := "config/.vandra-bridge-" + hex.EncodeToString(id[:])
	if err := root.Mkdir(staging, 0700); err != nil {
		return err
	}
	defer root.Remove(staging)
	for name, data := range files {
		path := filepath.Join(staging, name)
		file, err := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer root.Remove(path)
		_, writeErr := file.Write(data)
		if err := errors.Join(writeErr, file.Close()); err != nil {
			return err
		}
	}
	if _, err := root.Lstat(bridgeDir); !errors.Is(err, os.ErrNotExist) {
		return matchBridge(root, files)
	}
	if err := root.Rename(staging, bridgeDir); err != nil {
		// A competing installer may have published a complete bridge first.
		if _, statErr := root.Lstat(bridgeDir); statErr != nil {
			return err
		}
		return matchBridge(root, files)
	}
	return nil
}

func matchBridge(root *os.Root, files map[string][]byte) error {
	info, err := root.Lstat(bridgeDir)
	if err != nil || !info.IsDir() {
		return errBridgeConflict
	}
	bridge, err := root.OpenRoot(bridgeDir)
	if err != nil {
		return err
	}
	defer bridge.Close()
	entries, err := fs.ReadDir(bridge.FS(), ".")
	if err != nil || len(entries) != len(files) {
		return errBridgeConflict
	}
	for name, want := range files {
		info, err := bridge.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(want)) {
			return errBridgeConflict
		}
		data, err := bridge.ReadFile(name)
		if err != nil || !bytes.Equal(data, want) {
			return errBridgeConflict
		}
	}
	return nil
}

var errBridgeConflict = errors.New("existing vandra-bridge configuration differs from this plugin")
