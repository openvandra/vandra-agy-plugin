// Package mcpshim bridges Antigravity CLI MCP tool calls to Vandra's
// output/call RPC via a per-plugin Unix domain socket and a stdio mcp-shim
// subcommand. Outside Vandra (no VANDRA_MCP_SOCKET), mcp-shim returns an empty
// tool list so standalone agy usage is completely unaffected.
package mcpshim

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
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
	token  string
	tools  []Tool
	invoke CallFunc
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

	mu       sync.RWMutex
	sessions map[string]*sessionSlot
	wg       sync.WaitGroup
}

// maxUnixSocketPath stays safely under macOS's 104-byte sockaddr_un.sun_path.
const maxUnixSocketPath = 96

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
	b := &Broker{
		socket:   socketPath,
		tempDir:  tempDir,
		ln:       ln,
		sessions: make(map[string]*sessionSlot),
	}
	b.wg.Add(1)
	go b.acceptLoop()
	return b, nil
}

// Socket returns the Unix socket path for VANDRA_MCP_SOCKET.
func (b *Broker) Socket() string { return b.socket }

// Close stops accepting connections and removes the socket file.
func (b *Broker) Close() error {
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

// BindTurn attaches the active turn's output/call callback to sessionID and
// returns a cleanup function that detaches it once the turn completes.
func (b *Broker) BindTurn(sessionID string, tools []Tool, invoke CallFunc) (token string, release func()) {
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
	token = slot.token
	b.mu.Unlock()
	return token, func() {
		b.mu.Lock()
		if cur := b.sessions[sessionID]; cur == slot {
			cur.invoke = nil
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
		b.wg.Add(1)
		go func(c net.Conn) {
			defer b.wg.Done()
			defer func() { _ = c.Close() }()
			b.handleConn(c)
		}(conn)
	}
}

func (b *Broker) handleConn(c net.Conn) {
	scanner := bufio.NewScanner(c)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)
	if !scanner.Scan() {
		return
	}
	var req brokerRequest
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		writeBrokerResponse(c, brokerResponse{Error: "invalid broker request"})
		return
	}
	b.mu.RLock()
	slot := b.sessions[req.Session]
	var tools []Tool
	var invoke CallFunc
	authed := slot != nil && subtle.ConstantTimeCompare([]byte(slot.token), []byte(req.Token)) == 1
	if authed {
		tools = append([]Tool(nil), slot.tools...)
		invoke = slot.invoke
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
		text, err := invoke(context.Background(), req.CallID, req.Tool, args)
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
	if selfBinary == "" {
		return errors.New("empty plugin binary path")
	}
	geminiDir := os.Getenv("ANTIGRAVITY_GEMINI_DIR")
	if geminiDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return fmt.Errorf("resolve home dir: %w", err)
		}
		geminiDir = filepath.Join(home, ".gemini")
	}
	pluginDir := filepath.Join(geminiDir, "config", "plugins", "vandra-bridge")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		return err
	}
	manifest := []byte("{\n  \"name\": \"vandra-bridge\"\n}\n")
	if err := writeIfChanged(filepath.Join(pluginDir, "plugin.json"), manifest); err != nil {
		return err
	}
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
	return writeIfChanged(filepath.Join(pluginDir, "mcp_config.json"), append(mcpCfg, '\n'))
}

func writeIfChanged(path string, content []byte) error {
	if cur, err := os.ReadFile(path); err == nil && string(cur) == string(content) {
		return nil
	}
	return os.WriteFile(path, content, 0o600)
}
