package agy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/mcpshim"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

const (
	labelSession = "vandra_session"
	labelAgent   = "vandra_agent"
	labelAccount = "vandra_account"
	agentTag     = "agy"
)

var reLogConv = regexp.MustCompile(`(?i)\]\s+streaming conversation ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`)

type sessionRef struct {
	ID         string         `json:"id"`
	Cwd        string         `json:"cwd"`
	Native     string         `json:"native"`
	Permission string         `json:"permission"`
	Model      string         `json:"model"`
	Effort     string         `json:"effort"`
	Provider   *ProviderRef   `json:"provider,omitempty"`
	Tools      []mcpshim.Tool `json:"tools"`
}

type sessionState struct {
	id             string
	cwd            string
	accountID      string
	termAddr       string
	termClosed     bool
	native         string
	title          string
	logPath        string
	permission     string
	launchedBypass bool
	turning        bool
	model          string
	effort         string
	mcpToken       string
	permMu         sync.Mutex
}

// Plugin serves Vandra agent/3 for Antigravity CLI (agy) backed by a
// TerminalBackend (herdr-core by default, or Superlogical Rex).
type Plugin struct {
	conn       *rpc.Conn
	backend    TerminalBackend
	broker     *mcpshim.Broker
	dir        string
	program    string
	selfBinary string
	appDataDir string
	bridgeDir  string
	detached   bool

	// Overridable in tests for deterministic isolated-account testing.
	realHome      string
	wrapOS        string
	baseEnv       []string
	statusTimeout time.Duration
	signInTimeout time.Duration

	mu         sync.Mutex
	closed     bool
	sessions   map[string]*sessionState
	models     []Model
	acctModels map[string][]Model
	titles     map[string]string // native conversation ID -> latest OSC 7501 title
	signing    map[string]context.CancelFunc
	deleting   map[string]bool
	viewers    sync.Map // out -> *terminalViewer
}

// New constructs a Plugin backed by herdr-core. If hc is nil, a default
// herdr-core client is created.
func New(hc *herdr.Client, selfBinary string) *Plugin {
	if hc == nil {
		hc = herdr.NewClient("", "")
	}
	return NewWithBackend(herdrBackend{Client: hc}, selfBinary)
}

// NewWithBackend constructs a Plugin using the provided TerminalBackend.
func NewWithBackend(backend TerminalBackend, selfBinary string) *Plugin {
	if backend == nil {
		backend = herdrBackend{Client: herdr.NewClient("", "")}
	}
	return &Plugin{
		backend:    backend,
		selfBinary: selfBinary,
		appDataDir: AppDataDir(),
		sessions:   make(map[string]*sessionState),
		acctModels: make(map[string][]Model),
		titles:     make(map[string]string),
		signing:    make(map[string]context.CancelFunc),
		deleting:   make(map[string]bool),
	}
}

// AttachConn binds the JSON-RPC connection before running.
func (p *Plugin) AttachConn(c *rpc.Conn) { p.conn = c }

// Close releases plugin resources. If detach was called, running herdr-core
// terminals are kept alive for the next Vandra Node; otherwise terminals
// started during this plugin lifetime are terminated cleanly.
func (p *Plugin) Close() {
	p.mu.Lock()
	p.closed = true
	for _, cancel := range p.signing {
		cancel()
	}
	detached := p.detached
	var addrs []string
	if !detached {
		for _, st := range p.sessions {
			if st.termAddr != "" {
				addrs = append(addrs, st.termAddr)
			}
		}
		clear(p.sessions)
	}
	p.mu.Unlock()
	if len(addrs) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		for _, addr := range addrs {
			_ = p.backend.Kill(ctx, addr)
		}
		cancel()
	}
	if p.broker != nil {
		_ = p.broker.Close()
	}
}

// Handle dispatches one Vandra agent/3 JSON-RPC call.
func (p *Plugin) Handle(ctx context.Context, id int64, method string, params json.RawMessage) (any, error) {
	if method == "initialize" {
		return p.handleInitialize(params)
	}
	if p.dir == "" {
		return nil, errors.New("plugin not initialized")
	}
	switch method {
	case "turn":
		return rpc.Empty{}, p.handleTurn(ctx, params)
	case "transcript":
		return p.handleTranscript(params)
	case "read":
		return p.handleRead(params)
	case "stream":
		return rpc.Empty{}, p.handleStream(ctx, id, params)
	case "history":
		return p.handleHistory(params)
	case "models":
		return p.handleModels(ctx, false)
	case "discoverModels":
		_, err := p.handleModels(ctx, true)
		return rpc.Empty{}, err
	case "commands":
		return map[string]any{"commands": SlashCommands()}, nil
	case "account":
		return p.handleAccount(ctx)
	case "plan-limits":
		return p.handlePlanLimits(ctx, params)
	case "account-probe":
		return p.handleAccountProbe(ctx, params)
	case "account-sign-in":
		return p.handleAccountSignIn(ctx, params)
	case "account-delete":
		return rpc.Empty{}, p.handleAccountDelete(ctx, params)
	case "account-models":
		return p.handleAccountModels(ctx, params)
	case "account-transfer":
		return rpc.Empty{}, p.handleAccountTransfer(ctx, params)
	case "account-transfer-finish":
		return rpc.Empty{}, p.handleAccountTransferFinish(ctx, params)
	case "steer":
		return rpc.Empty{}, p.handleSteer(ctx, params)
	case "compact":
		return rpc.Empty{}, p.handleCompact(ctx, params)
	case "set-permission":
		return rpc.Empty{}, p.handleSetPermission(ctx, params)
	case "installed":
		return map[string]any{"installed": p.program}, nil
	case "processes":
		return p.handleProcesses(ctx)
	case "stop-session", "stop-for-archive":
		return rpc.Empty{}, p.handleStopSession(ctx, params)
	case "start-session":
		return rpc.Empty{}, p.handleStartSession(ctx, params)
	case "stop-resting":
		return rpc.Empty{}, p.handleStopResting(ctx)
	case "dormant":
		return p.handleDormant(ctx, params)
	case "detach":
		p.mu.Lock()
		p.detached = true
		p.mu.Unlock()
		return rpc.Empty{}, nil
	case "terminal-attach":
		return p.handleTerminalAttach(ctx, params)
	case "terminal-input":
		return p.handleTerminalInput(ctx, params)
	case "terminal-resize":
		return p.handleTerminalResize(ctx, params)
	case "terminal-release":
		return p.handleTerminalRelease(ctx, params)
	case "terminal-focus":
		return p.handleTerminalFocus(ctx, params)
	case "terminal-facts":
		return p.handleTerminalFacts(ctx, params)
	case "terminal-put":
		return p.handleTerminalPut(ctx, params)
	case "terminal-stop":
		return p.handleTerminalStop(ctx, params)
	case "terminal_title":
		return p.handleTerminalTitle(ctx, params)
	default:
		return nil, rpc.ErrNoMethod
	}
}

func (p *Plugin) defaultSessionEnv() map[string]string {
	env := map[string]string{"AGY_CLI_OSC7501": "on"}
	for _, k := range []string{"AGY_CLI_OSC7501", "AGY_CLI_OSC7501_MESSAGES", "JETSKI_APP_DATA_DIR"} {
		if v := os.Getenv(k); v != "" {
			env[k] = v
		}
	}
	// The CLI and transcript reader must use the same data root even with a private bridge.
	if p.appDataDir != "" {
		env["ANTIGRAVITY_APP_DATA_DIR"] = p.appDataDir
	}
	if p.bridgeDir != "" {
		env["ANTIGRAVITY_GEMINI_DIR"] = p.bridgeDir
	} else if dir := os.Getenv("ANTIGRAVITY_GEMINI_DIR"); dir != "" {
		env["ANTIGRAVITY_GEMINI_DIR"] = dir
	}
	return env
}

func (p *Plugin) handleInitialize(params json.RawMessage) (any, error) {
	var in struct {
		Protocol int      `json:"protocol"`
		Dir      string   `json:"dir"`
		Program  string   `json:"program"`
		Path     []string `json:"path"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	if in.Protocol != rpc.Protocol {
		return nil, fmt.Errorf("Node speaks protocol %d, plugin speaks %d", in.Protocol, rpc.Protocol)
	}
	if in.Dir == "" {
		return nil, fmt.Errorf("%w: dir required", rpc.ErrParams)
	}
	if err := os.MkdirAll(filepath.Join(in.Dir, "logs"), 0o700); err != nil {
		return nil, err
	}
	program := in.Program
	if program == "" {
		program = findAgy(in.Path)
	}
	if program == "" {
		return nil, errors.New("agy executable not found")
	}
	broker, err := mcpshim.NewBroker(filepath.Join(in.Dir, "mcp.sock"))
	if err != nil {
		return nil, fmt.Errorf("start MCP broker: %w", err)
	}
	if p.selfBinary != "" {
		bridgeDir := os.Getenv("ANTIGRAVITY_GEMINI_DIR")
		private := bridgeDir == ""
		if private {
			// Separate installations may use different shim executables on the same Node.
			binaryID := sha256.Sum256([]byte(p.selfBinary))
			bridgeDir = filepath.Join(in.Dir, "gemini", fmt.Sprintf("%x", binaryID[:12]))
		}
		configErr := mcpshim.EnsureAGYPluginConfigAt(bridgeDir, p.selfBinary)
		if configErr == nil && private {
			configErr = linkGeminiSettings(bridgeDir)
		}
		if configErr != nil {
			_ = broker.Close()
			return nil, fmt.Errorf("prepare MCP bridge: %w", configErr)
		}
		p.bridgeDir = bridgeDir
	}
	p.dir = in.Dir
	p.program = program
	p.broker = broker
	p.recoverAllAccountTokens()

	caps := []string{
		"terminal_stream",
		"terminal_title",
		"titles",
		"models",
		"discoverModels",
		"session_models",
		"commands",
		"account",
		"restricts",
		"plan_limits",
		"usage",
		"usage-linewise",
		"steer",
		"compact",
		"permission",
		"installed",
		"processes",
		"stops",
		"resting",
		"dormant",
		"stop-for-archive",
	}
	if supportsAgentAccounts() {
		caps = append(caps, "agent_accounts", "agent_account_switch")
	}

	reply := map[string]any{
		"protocol":     rpc.Protocol,
		"capabilities": caps,
		"permissions": []map[string]any{
			{
				"id":          "plan",
				"label":       "Plan",
				"description": "Plan changes before executing edits or commands",
				"risk":        "PERMISSION_RISK_READ_ONLY",
			},
			{
				"id":          "default",
				"label":       "Ask",
				"description": "Ask before editing files or running commands",
				"risk":        "PERMISSION_RISK_ASK",
			},
			{
				"id":          "accept-edits",
				"label":       "Accept edits",
				"description": "Auto-approve file edits and ask for shell commands",
				"risk":        "PERMISSION_RISK_AUTO_EDIT",
				"default":     true,
			},
			{
				"id":          "auto",
				"label":       "Auto",
				"description": "Auto-approve edits and safe commands within workspace",
				"risk":        "PERMISSION_RISK_AUTO_EDIT",
			},
			{
				"id":          "bypass",
				"label":       "Full access",
				"description": "Skip AGY permission prompts (--dangerously-skip-permissions). Choose Dangerous to auto-approve remaining prompts",
				"risk":        "PERMISSION_RISK_FULL",
			},
		},
		"resume": "agy --conversation {id}",
	}
	if supportsAgentAccounts() {
		reply["agentAccounts"] = true
		reply["agentAccountSwitch"] = true
	}
	return reply, nil
}

func findAgy(extraPath []string) string {
	for _, dir := range extraPath {
		cand := filepath.Join(dir, "agy")
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath("agy"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".local", "bin", "agy")
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand
		}
	}
	return ""
}

func (p *Plugin) ensureTerminal(ctx context.Context, s sessionRef, cols, rows int, display herdr.Display) (*sessionState, error) {
	accountID, err := accountIDOf(s.Provider)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	existing := p.sessions[s.ID]
	var savedNative string
	if existing != nil {
		savedNative = existing.native
	}
	p.mu.Unlock()

	wantPerm := s.Permission
	if wantPerm == "" && existing != nil && existing.permission != "" {
		wantPerm = existing.permission
	}

	if existing != nil && existing.termAddr != "" {
		if t, err := p.backend.Get(ctx, existing.termAddr); err == nil && t.State == "live" {
			// Switching accounts or crossing the --dangerously-skip-permissions
			// boundary requires restarting agy with --conversation <native> in
			// the target account's isolated HOME.
			needRestart := existing.accountID != accountID ||
				(wantPerm != "" && (wantPerm == "bypass") != existing.launchedBypass)
			if needRestart {
				existing.permMu.Lock()
				p.mu.Lock()
				isTurning := existing.turning
				p.mu.Unlock()
				if !isTurning {
					if nat := p.discoverNativeID(existing); nat != "" {
						savedNative = nat
					}
					_ = p.backend.Kill(ctx, existing.termAddr)
					p.mu.Lock()
					existing.termAddr = ""
					p.mu.Unlock()
					existing.permMu.Unlock()
					goto spawnFresh
				}
				existing.permMu.Unlock()
			}
			p.mu.Lock()
			existing.termClosed = false
			p.mu.Unlock()
			return existing, nil
		}
	}

	// Re-discover an existing live terminal kept by herdr-core across Node restarts.
	if terms, err := p.backend.List(ctx, false, map[string]string{labelSession: s.ID, labelAgent: agentTag}); err == nil && len(terms) > 0 {
		t := terms[0]
		launchedBypass := slices.Contains(t.Argv, "--dangerously-skip-permissions")
		termAccount := t.Labels[labelAccount]
		if termAccount != accountID || (wantPerm != "" && (wantPerm == "bypass") != launchedBypass) {
			_ = p.backend.Kill(ctx, t.Address)
		} else {
			st := &sessionState{
				id:             s.ID,
				cwd:            s.Cwd,
				accountID:      accountID,
				termAddr:       t.Address,
				native:         s.Native,
				logPath:        filepath.Join(p.dir, "logs", s.ID+".log"),
				permission:     s.Permission,
				launchedBypass: launchedBypass,
				model:          s.Model,
				effort:         s.Effort,
			}
			if st.native == "" {
				st.native = savedNative
			}
			if p.broker != nil {
				st.mcpToken = p.broker.RegisterSession(s.ID, s.Tools)
			}
			p.mu.Lock()
			p.sessions[s.ID] = st
			p.mu.Unlock()
			return st, nil
		}
	}

spawnFresh:
	if s.Native == "" && savedNative != "" {
		s.Native = savedNative
	}
	logPath := filepath.Join(p.dir, "logs", s.ID+".log")
	mode := wantPerm
	if mode == "" {
		mode = "accept-edits"
	}
	s.Permission = mode
	argv := buildAgyArgv(p.program, logPath, s)

	var env map[string]string
	if accountID != "" {
		lock, ready, err := p.beginAccountRead(ctx, accountID, false)
		if err != nil {
			return nil, err
		}
		if !ready {
			releaseAccount(lock)
			return nil, &rpc.KindError{
				Kind:      "oauth_expired",
				Message:   "Antigravity account is signed out",
				SignedOut: false,
			}
		}
		_, acctHome, _, wrapperBin, prepErr := p.prepareAccountHome(accountID)
		releaseAccount(lock)
		if prepErr != nil {
			return nil, prepErr
		}
		env = p.accountEnvMap(acctHome, wrapperBin)
	} else {
		env = p.defaultSessionEnv()
	}
	var token string
	if p.broker != nil {
		token = p.broker.RegisterSession(s.ID, s.Tools)
		env[mcpshim.EnvSocket] = p.broker.Socket()
		env[mcpshim.EnvSession] = s.ID
		env[mcpshim.EnvToken] = token
	}
	if cols <= 0 || rows <= 0 {
		cols, rows = 120, 40
	}
	var dispPtr *herdr.Display
	if display != (herdr.Display{}) {
		dispPtr = &display
	}
	term, err := p.backend.Run(ctx, herdr.RunOptions{
		Argv:    argv,
		Cwd:     s.Cwd,
		Env:     env,
		Labels:  map[string]string{labelSession: s.ID, labelAgent: agentTag, labelAccount: accountID},
		Cols:    cols,
		Rows:    rows,
		Display: dispPtr,
	})
	if err != nil {
		return nil, err
	}
	st := &sessionState{
		id:             s.ID,
		cwd:            s.Cwd,
		accountID:      accountID,
		termAddr:       term.Address,
		native:         s.Native,
		logPath:        logPath,
		permission:     mode,
		launchedBypass: mode == "bypass",
		model:          s.Model,
		effort:         s.Effort,
		mcpToken:       token,
	}
	p.mu.Lock()
	p.sessions[s.ID] = st
	p.mu.Unlock()
	return st, nil
}

func (p *Plugin) discoverNativeID(st *sessionState) string {
	if st.native != "" {
		return st.native
	}
	data, err := os.ReadFile(st.logPath)
	if err != nil {
		return ""
	}
	matches := reLogConv.FindAllSubmatch(data, -1)
	if len(matches) == 0 {
		return ""
	}
	st.native = string(matches[len(matches)-1][1])
	return st.native
}

func (p *Plugin) handleTurn(ctx context.Context, params json.RawMessage) error {
	var in struct {
		Out     string     `json:"out"`
		Session sessionRef `json:"session"`
		Prompt  struct {
			Text  string `json:"text"`
			Files []struct {
				Path string `json:"path"`
			} `json:"files"`
		} `json:"prompt"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return err
	}

	accountID, err := accountIDOf(in.Session.Provider)
	if err != nil {
		return err
	}
	var acctLock *os.File
	if accountID != "" {
		var ready bool
		acctLock, ready, err = p.beginAccountRead(ctx, accountID, false)
		if err != nil {
			return err
		}
		defer releaseAccount(acctLock)
		if !ready {
			return &rpc.KindError{
				Kind:      "oauth_expired",
				Message:   "Antigravity account is signed out",
				SignedOut: false,
			}
		}
	}

	st, err := p.ensureTerminal(ctx, in.Session, 120, 40, herdr.Display{})
	if err != nil {
		return err
	}
	dataDir := p.accountDataDir(st.accountID)
	p.mu.Lock()
	st.turning = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		st.turning = false
		p.mu.Unlock()
	}()

	// Bind Vandra MCP tools callback for the lifetime of this turn.
	if p.broker != nil {
		_, release := p.broker.BindTurn(ctx, in.Session.ID, in.Session.Tools, func(callCtx context.Context, callID, tool string, args json.RawMessage) (string, error) {
			var res struct {
				Text string `json:"text"`
			}
			err := p.conn.Call(callCtx, "output/call", map[string]any{
				"out":  in.Out,
				"call": callID,
				"tool": tool,
				"args": string(args),
			}, &res)
			return res.Text, err
		})
		defer release()
	}

	// Wait for AGY TUI to reach its initial input box if freshly started.
	// Automatically accept AGY's first-run workspace trust prompt for the
	// directory the user opened in Vandra, and bridge any other dialog.
	waitReady := time.NewTimer(20 * time.Second)
	defer waitReady.Stop()
	readyTick := time.NewTicker(readyPollStep)
	defer readyTick.Stop()
	trustSent := false
	readyDialogSig := ""
	blockedIdlePolls := 0
readyLoop:
	for {
		termInfo, gerr := p.backend.Get(ctx, st.termAddr)
		if gerr == nil {
			p.recordStatusTitle(st, st.native, termInfo.Status)
		}
		blocked := gerr == nil && termInfo.Status != nil && termInfo.Status.State == "blocked"
		if screen, err := p.backend.Read(ctx, st.termAddr, 0); err == nil {
			ss := AnalyzeScreen(screen)
			if ss.Dialog != nil {
				blockedIdlePolls = 0
				if ss.Dialog.IsTrustPrompt && !trustSent {
					trustSent = true
					_ = p.backend.Keys(ctx, st.termAddr, "enter")
				} else if !ss.Dialog.IsTrustPrompt {
					sig := ss.Dialog.Signature()
					if sig != readyDialogSig {
						readyDialogSig = sig
						if err := p.askDialog(ctx, in.Out, st.termAddr, ss.Dialog); err != nil {
							return err
						}
					}
				}
			} else if !blocked && (ss.InputBox || ss.Idle) && ParseCurrentMode(screen) != "" {
				break readyLoop
			} else if blocked && screenReadyForInput(ss) {
				if isNonModalBlockedStatus(termInfo.Status) {
					break readyLoop
				}
				blockedIdlePolls++
				if blockedIdlePolls >= 3 {
					break readyLoop
				}
			} else {
				blockedIdlePolls = 0
			}
		}
		select {
		case <-readyTick.C:
		case <-waitReady.C:
			break readyLoop
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}

	// Apply mid-session model / effort changes, and ensure AGY's live mode
	// matches the requested Vandra permission (AGY switches modes via shift+tab,
	// and defaults to "auto" on startup when --mode is omitted).
	if in.Session.Model != "" && in.Session.Model != st.model {
		_ = p.sendText(ctx, in.Out, st.termAddr, "/model "+in.Session.Model)
		st.model = in.Session.Model
	}
	if in.Session.Effort != "" && in.Session.Effort != st.effort {
		_ = p.sendText(ctx, in.Out, st.termAddr, "/effort "+in.Session.Effort)
		st.effort = in.Session.Effort
	}
	wantPerm := in.Session.Permission
	if wantPerm == "" {
		p.mu.Lock()
		wantPerm = st.permission
		p.mu.Unlock()
	}
	if wantPerm != "" && wantPerm != "bypass" {
		_ = p.applyLivePermission(ctx, st, wantPerm)
		p.mu.Lock()
		st.permission = wantPerm
		p.mu.Unlock()
	} else if wantPerm == "bypass" {
		p.mu.Lock()
		st.permission = wantPerm
		p.mu.Unlock()
	}
	_ = p.conn.Call(ctx, "output/applied", map[string]any{"out": in.Out}, nil)

	// Record baseline transcript offset before sending prompt.
	nativeID := st.native
	if nativeID == "" {
		nativeID = p.discoverNativeID(st)
	}
	var offset int64
	if nativeID != "" {
		if fi, err := os.Stat(TranscriptPath(dataDir, nativeID)); err == nil {
			offset = fi.Size()
		}
	}

	// Build prompt text with any attached file paths.
	promptText := in.Prompt.Text
	for _, f := range in.Prompt.Files {
		if f.Path != "" {
			if promptText != "" {
				promptText += "\n"
			}
			promptText += f.Path
		}
	}
	if err := p.sendText(ctx, in.Out, st.termAddr, promptText); err != nil {
		return err
	}

	// Local AGY slash commands (/skills, /usage, /context, etc.) draw a panel
	// under AGY's input box without writing to transcript.jsonl. Capture and
	// emit the panel text back into Vandra's conversation timeline.
	if IsLocalCommand(promptText) {
		panelDeadline := time.NewTimer(4 * time.Second)
		defer panelDeadline.Stop()
		panelTick := time.NewTicker(250 * time.Millisecond)
		defer panelTick.Stop()
		lastPanel := ""
		stable := 0
		for {
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case <-panelDeadline.C:
				if lastPanel != "" {
					p.emitPanelItem(ctx, in.Out, lastPanel)
				}
				return nil
			case <-panelTick.C:
			}
			screen, err := p.backend.Read(ctx, st.termAddr, 0)
			if err != nil {
				continue
			}
			ss := AnalyzeScreen(screen)
			if ss.Dialog != nil {
				if err := p.askDialog(ctx, in.Out, st.termAddr, ss.Dialog); err != nil {
					return err
				}
				return nil
			}
			if ss.Panel != "" {
				if ss.Panel == lastPanel {
					stable++
					if stable >= 2 {
						p.emitPanelItem(ctx, in.Out, lastPanel)
						return nil
					}
				} else {
					lastPanel = ss.Panel
					stable = 0
				}
			}
		}
	}

	bound := in.Session.Native != ""
	var sawBusy, sawReply bool
	idlePolls := 0
	var idleSince time.Time
	lastDialogSig := ""
	started := time.Now()
	poll := time.NewTicker(turnPollStep)
	defer poll.Stop()

	flushTranscript := func() {
		if nativeID == "" {
			nativeID = p.discoverNativeID(st)
		}
		if nativeID != "" && !bound {
			if err := p.conn.Call(ctx, "output/bind", map[string]any{"out": in.Out, "native": nativeID}, nil); err == nil {
				bound = true
			}
		}
		if nativeID == "" {
			return
		}
		tp := TranscriptPath(dataDir, nativeID)
		lines, nextPos, err := ReadRange(tp, offset, 0, 128, 1<<20, true, false)
		if err != nil || nextPos <= offset {
			return
		}
		offset = nextPos
		for _, lr := range lines {
			for _, it := range lr.Items {
				if it.AgentText != nil || it.Reasoning != nil || it.ToolCall != nil {
					sawReply = true
				}
				_ = p.conn.Call(ctx, "output/live", map[string]any{
					"out":  in.Out,
					"item": it.LiveJSON(),
				}, nil)
			}
		}
	}

	cancelTurn := func() error {
		cause := context.Cause(ctx)
		if errors.Is(cause, rpc.ErrDetached) {
			return cause
		}
		intCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = p.backend.Interrupt(intCtx, st.termAddr, 3)
		cancel()
		return &rpc.KindError{Kind: "turn_stopped", Message: "turn stopped"}
	}

	for {
		select {
		case <-ctx.Done():
			return cancelTurn()
		case <-poll.C:
		}

		flushTranscript()

		// Check terminal health and screen state.
		termInfo, err := p.backend.Get(ctx, st.termAddr)
		if ctx.Err() != nil {
			return cancelTurn()
		}
		if err != nil || termInfo.State != "live" {
			return &rpc.KindError{Kind: "transient", Message: "agy terminal exited during turn"}
		}
		p.recordStatusTitle(st, nativeID, termInfo.Status)
		screen, err := p.backend.Read(ctx, st.termAddr, 0)
		if ctx.Err() != nil {
			return cancelTurn()
		}
		if err != nil {
			continue
		}
		ss := AnalyzeScreen(screen)
		statusState := ""
		if termInfo.Status != nil {
			statusState = termInfo.Status.State
		}
		if ss.Busy || statusState == "working" {
			sawBusy = true
			idlePolls = 0
			idleSince = time.Time{}
			lastDialogSig = ""
			continue
		}
		if ss.Dialog != nil {
			idlePolls = 0
			idleSince = time.Time{}
			if ss.Dialog.IsTrustPrompt {
				_ = p.backend.Keys(ctx, st.termAddr, "enter")
				continue
			}
			sig := ss.Dialog.Signature()
			if sig != lastDialogSig {
				lastDialogSig = sig
				if err := p.askDialog(ctx, in.Out, st.termAddr, ss.Dialog); err != nil {
					return err
				}
			}
			continue
		}
		softBlocked := statusState == "blocked" && screenReadyForInput(ss)
		isIdle := ss.Idle || statusState == "idle" || statusState == "done"
		if isIdle && (statusState != "blocked" || softBlocked) {
			idlePolls++
			if idleSince.IsZero() {
				idleSince = time.Now()
			}
			// Require two consecutive idle observations after a reply (to avoid
			// flickering between tool calls), or an idle grace period after busy
			// so transcript.jsonl finishes flushing. For an unrecognized blocked
			// status with an idle input box, always wait the full idle grace
			// window so a real modal dialog that is still rendering is never
			// mistaken for turn completion.
			unknownBlocked := softBlocked && !isNonModalBlockedStatus(termInfo.Status)
			settled := false
			if unknownBlocked {
				settled = (sawReply || sawBusy) && time.Since(started) > turnMinWait && time.Since(idleSince) >= idleGraceWait
			} else {
				settled = (sawReply && idlePolls >= 2) || (sawBusy && time.Since(started) > turnMinWait && time.Since(idleSince) >= idleGraceWait)
			}
			if settled {
				flushTranscript()
				return nil
			}
		} else {
			idlePolls = 0
			idleSince = time.Time{}
		}
	}
}

func (p *Plugin) emitPanelItem(ctx context.Context, out, panel string) {
	text := "```\n" + panel + "\n```"
	it := rpc.Item{
		ID:        fmt.Sprintf("agy:panel:%d", time.Now().UnixNano()),
		AtMs:      time.Now().UnixMilli(),
		AgentText: &text,
	}
	_ = p.conn.Call(ctx, "output/live", map[string]any{
		"out":  out,
		"item": it.LiveJSON(),
	}, nil)
}

func (p *Plugin) askDialog(ctx context.Context, out, termAddr string, dlg *ApprovalDialog) error {
	if dlg.IsQuestion {
		return p.askQuestionDialog(ctx, out, termAddr, dlg)
	}
	return p.askPermissionDialog(ctx, out, termAddr, dlg)
}

func (p *Plugin) askQuestionDialog(ctx context.Context, out, termAddr string, dlg *ApprovalDialog) error {
	qText := dlg.Title
	if m := reQuestionHeader.FindStringSubmatch(qText); m != nil && strings.TrimSpace(m[2]) != "" {
		qText = strings.TrimSpace(m[2])
	}
	choices := make([]map[string]any, 0, len(dlg.Options))
	for i, o := range dlg.Options {
		if dlg.HasWriteIn && i == dlg.WriteInIndex {
			continue
		}
		c := map[string]any{"label": o.Label}
		if o.Detail != "" {
			c["description"] = o.Detail
		}
		choices = append(choices, c)
	}
	qObj := map[string]any{
		"id":       "q0",
		"text":     qText,
		"choices":  choices,
		"multiple": dlg.SpaceToggles,
		"other":    dlg.HasWriteIn,
	}
	if dlg.Header != "" {
		qObj["header"] = dlg.Header
	}
	var ans struct {
		Answers []struct {
			QuestionID string   `json:"questionId"`
			Choices    []string `json:"choices"`
			Text       string   `json:"text"`
		} `json:"answers"`
	}
	err := p.conn.Call(ctx, "output/ask", map[string]any{
		"out": out,
		"request": map[string]any{
			"id": fmt.Sprintf("ask-%d", time.Now().UnixNano()),
			"questions": map[string]any{
				"questions": []map[string]any{qObj},
			},
		},
	}, &ans)
	if err != nil {
		return err
	}
	if len(ans.Answers) == 0 {
		return p.backend.Keys(ctx, termAddr, "esc")
	}
	a := ans.Answers[0]
	cursor := dlg.SelectedIndex
	if cursor < 0 {
		cursor = 0
	}
	if strings.TrimSpace(a.Text) != "" && dlg.HasWriteIn {
		keys := append(MoveKeys(dlg.WriteInIndex-cursor), "enter")
		if err := p.backend.Keys(ctx, termAddr, keys...); err != nil {
			return err
		}
		select {
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		return p.backend.SendForce(ctx, termAddr, a.Text)
	}
	if dlg.SpaceToggles {
		for _, chosen := range a.Choices {
			idx := findOptionByLabel(dlg.Options, chosen)
			if idx < 0 {
				continue
			}
			keys := append(MoveKeys(idx-cursor), "space")
			if err := p.backend.Keys(ctx, termAddr, keys...); err != nil {
				return err
			}
			cursor = idx
			select {
			case <-time.After(80 * time.Millisecond):
			case <-ctx.Done():
				return context.Cause(ctx)
			}
		}
		return p.backend.Keys(ctx, termAddr, "enter")
	}
	if len(a.Choices) > 0 {
		if idx := findOptionByLabel(dlg.Options, a.Choices[0]); idx >= 0 {
			keys := append(MoveKeys(idx-cursor), "enter")
			return p.backend.Keys(ctx, termAddr, keys...)
		}
	}
	return p.backend.Keys(ctx, termAddr, "esc")
}

func findOptionByLabel(opts []DialogOption, label string) int {
	for i, o := range opts {
		if o.Label == label {
			return i
		}
	}
	for i, o := range opts {
		if strings.EqualFold(strings.TrimSpace(o.Label), strings.TrimSpace(label)) {
			return i
		}
	}
	return -1
}

func (p *Plugin) askPermissionDialog(ctx context.Context, out, termAddr string, dlg *ApprovalDialog) error {
	kinds := classifyDialogOptions(dlg.Options)
	opts := make([]map[string]any, 0, len(dlg.Options))
	var detailExtra []string
	for i, o := range dlg.Options {
		id := strconv.Itoa(i)
		if o.Number > 0 {
			id = strconv.Itoa(o.Number)
		}
		entry := map[string]any{
			"id":    id,
			"label": o.Label,
		}
		if kinds[i] != "" {
			entry["kind"] = kinds[i]
		}
		opts = append(opts, entry)
		if o.Detail != "" {
			detailExtra = append(detailExtra, fmt.Sprintf("- **%s**: %s", o.Label, o.Detail))
		}
	}
	tool := dlg.Header
	if tool == "" {
		tool = "agy"
	}
	detail := dlg.Detail
	if len(detailExtra) > 0 {
		if detail != "" {
			detail += "\n\n"
		}
		detail += strings.Join(detailExtra, "\n")
	}
	var ans struct {
		Option string `json:"option"`
	}
	err := p.conn.Call(ctx, "output/ask", map[string]any{
		"out": out,
		"request": map[string]any{
			"id": fmt.Sprintf("ask-%d", time.Now().UnixNano()),
			"permission": map[string]any{
				"tool":    tool,
				"title":   dlg.Title,
				"detail":  detail,
				"options": opts,
			},
		},
	}, &ans)
	if err != nil {
		return err
	}
	if ans.Option == "" {
		return p.backend.Keys(ctx, termAddr, "esc")
	}
	chosenIdx := -1
	for i, o := range dlg.Options {
		id := strconv.Itoa(i)
		if o.Number > 0 {
			id = strconv.Itoa(o.Number)
		}
		if id == ans.Option {
			chosenIdx = i
			break
		}
	}
	if chosenIdx < 0 {
		return p.backend.Keys(ctx, termAddr, "esc")
	}
	opt := dlg.Options[chosenIdx]
	// Explicit multi-step key sequences (e.g. AGY subagent approval panel:
	// ctrl+k to approve, alt+j -> 2 -> esc to deny).
	if len(opt.Keys) > 0 {
		for stepIdx, group := range opt.Keys {
			if err := p.backend.Keys(ctx, termAddr, group...); err != nil {
				return err
			}
			if stepIdx+1 < len(opt.Keys) {
				select {
				case <-time.After(250 * time.Millisecond):
				case <-ctx.Done():
					return context.Cause(ctx)
				}
			}
		}
		return nil
	}
	// Cursor-safe navigation: move from the observed cursor row to the chosen
	// row and press Enter (never send digit+Enter, which risks confirming row 0
	// if the dialog ignores number shortcuts).
	if dlg.SelectedIndex >= 0 {
		keys := append(MoveKeys(chosenIdx-dlg.SelectedIndex), "enter")
		return p.backend.Keys(ctx, termAddr, keys...)
	}
	if opt.Number > 0 {
		return p.backend.Keys(ctx, termAddr, strconv.Itoa(opt.Number))
	}
	return p.backend.Keys(ctx, termAddr, "enter")
}

func (p *Plugin) handleTranscript(params json.RawMessage) (any, error) {
	var s sessionRef
	if err := rpc.Decode(params, &s); err != nil {
		return nil, err
	}
	native := s.Native
	var stateAccount string
	if native == "" || s.Provider == nil {
		p.mu.Lock()
		if st := p.sessions[s.ID]; st != nil {
			if native == "" {
				native = st.native
			}
			stateAccount = st.accountID
		}
		p.mu.Unlock()
	}
	if native == "" {
		return map[string]any{"path": filepath.Join(p.dir, "empty-"+s.ID+".jsonl")}, nil
	}
	accountID := stateAccount
	if s.Provider != nil {
		if id, err := accountIDOf(s.Provider); err == nil {
			accountID = id
		}
	}
	tp := TranscriptPath(p.accountDataDir(accountID), native)
	if _, err := os.Stat(tp); err == nil {
		return map[string]any{"path": tp}, nil
	}
	// Match vandra agy-acp: read transcripts by native ID even when the caller
	// omits provider or after a cross-account transfer.
	if accountID != "" {
		if def := TranscriptPath(p.appDataDir, native); def != "" {
			if _, err := os.Stat(def); err == nil {
				return map[string]any{"path": def}, nil
			}
		}
	}
	if p.dir != "" {
		if entries, err := os.ReadDir(filepath.Join(p.dir, "accounts")); err == nil {
			for _, e := range entries {
				if !e.IsDir() || !validAccountID(e.Name()) {
					continue
				}
				cand := TranscriptPath(p.accountDataDir(e.Name()), native)
				if _, err := os.Stat(cand); err == nil {
					return map[string]any{"path": cand}, nil
				}
			}
		}
	}
	return map[string]any{"path": tp}, nil
}

func (p *Plugin) handleRead(params json.RawMessage) (any, error) {
	var in struct {
		Range *struct {
			Path     string    `json:"path"`
			From     rpc.Int64 `json:"from"`
			To       rpc.Int64 `json:"to"`
			MaxLines int       `json:"maxLines"`
			MaxBytes rpc.Int64 `json:"maxBytes"`
		} `json:"range"`
		Lines *struct {
			Lines []string `json:"lines"`
		} `json:"lines"`
		Project bool            `json:"project"`
		Meter   json.RawMessage `json:"meter"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	meter := len(in.Meter) > 0 && string(in.Meter) != "null"
	var read []rpc.LineRead
	switch {
	case in.Range != nil:
		var err error
		read, _, err = ReadRange(in.Range.Path, int64(in.Range.From), int64(in.Range.To), in.Range.MaxLines, int64(in.Range.MaxBytes), in.Project, meter)
		if err != nil {
			return nil, err
		}
		if in.Project && len(read) > 0 {
			if title := p.resolveTitleForTranscript(in.Range.Path); title != "" {
				read[len(read)-1].Title = title
			}
		}
	case in.Lines != nil:
		read = make([]rpc.LineRead, 0, len(in.Lines.Lines))
		state := &TranscriptState{}
		for _, b64 := range in.Lines.Lines {
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid line base64", rpc.ErrParams)
			}
			read = append(read, ProjectLineStateful(raw, "", in.Project, meter, state))
		}
	}
	return map[string]any{
		"read": base64.StdEncoding.EncodeToString(rpc.EncodeLinesRead(read)),
	}, nil
}

func (p *Plugin) handleStream(ctx context.Context, callID int64, params json.RawMessage) error {
	var in struct {
		Range struct {
			Path     string    `json:"path"`
			From     rpc.Int64 `json:"from"`
			To       rpc.Int64 `json:"to"`
			MaxLines int       `json:"maxLines"`
			MaxBytes rpc.Int64 `json:"maxBytes"`
		} `json:"range"`
		Project bool            `json:"project"`
		Meter   json.RawMessage `json:"meter"`
		Window  int             `json:"window"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return err
	}
	window := in.Window
	if window <= 0 || window > rpc.MaxWindow {
		window = 1
	}
	room, done := p.conn.Room(callID, window)
	defer done()
	meter := len(in.Meter) > 0 && string(in.Meter) != "null"
	pos := int64(in.Range.From)
	to := int64(in.Range.To)
	maxBytes := int64(in.Range.MaxBytes)
	dbChecked := false
	lastTitle := ""
	for {
		lines, nextPos, err := ReadRange(in.Range.Path, pos, to, in.Range.MaxLines, maxBytes, in.Project, meter)
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			return nil
		}
		if in.Project {
			title := p.liveTitleForTranscript(in.Range.Path)
			if title == "" && !dbChecked {
				dbChecked = true
				title = p.dbTitleForTranscript(in.Range.Path)
			}
			if title != "" && title != lastTitle {
				lines[len(lines)-1].Title = title
				lastTitle = title
			}
		}
		select {
		case <-room:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		p.conn.Notify("stream/chunk", map[string]any{
			"stream": strconv.FormatInt(callID, 10),
			"read":   base64.StdEncoding.EncodeToString(rpc.EncodeLinesRead(lines)),
		})
		pos = nextPos
		if to > 0 && pos >= to {
			return nil
		}
	}
}

func (p *Plugin) handleHistory(params json.RawMessage) (any, error) {
	var in struct {
		Limit int `json:"limit"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	return map[string]any{"sessions": ListHistory(p.appDataDir, in.Limit)}, nil
}

func (p *Plugin) handleModels(ctx context.Context, refresh bool) (any, error) {
	p.mu.Lock()
	cached := p.models
	p.mu.Unlock()
	if !refresh && len(cached) > 0 {
		return map[string]any{"models": cached}, nil
	}
	models, err := FetchModels(ctx, p.program)
	if err != nil {
		if len(cached) > 0 {
			return map[string]any{"models": cached}, nil
		}
		return map[string]any{"models": []Model{}}, nil
	}
	p.mu.Lock()
	p.models = models
	p.mu.Unlock()
	return map[string]any{"models": models}, nil
}

func (p *Plugin) handleSteer(ctx context.Context, params json.RawMessage) error {
	var in struct {
		Session sessionRef `json:"session"`
		Prompt  struct {
			Text string `json:"text"`
		} `json:"prompt"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return err
	}
	p.mu.Lock()
	st := p.sessions[in.Session.ID]
	p.mu.Unlock()
	if st == nil || st.termAddr == "" {
		return &rpc.KindError{Kind: "steer_refused", Message: "session terminal is not running"}
	}
	return p.sendText(ctx, "", st.termAddr, in.Prompt.Text)
}

func (p *Plugin) handleCompact(ctx context.Context, params json.RawMessage) error {
	var in struct {
		Session      sessionRef `json:"session"`
		Instructions string     `json:"instructions"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return err
	}
	accountID, err := accountIDOf(in.Session.Provider)
	if err != nil {
		return err
	}
	var acctLock *os.File
	if accountID != "" {
		var ready bool
		acctLock, ready, err = p.beginAccountRead(ctx, accountID, false)
		if err != nil {
			return err
		}
		defer releaseAccount(acctLock)
		if !ready {
			return &rpc.KindError{
				Kind:      "oauth_expired",
				Message:   "Antigravity account is signed out",
				SignedOut: false,
			}
		}
	}

	st, err := p.ensureTerminal(ctx, in.Session, 120, 40, herdr.Display{})
	if err != nil {
		return err
	}
	p.mu.Lock()
	st.turning = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		st.turning = false
		p.mu.Unlock()
	}()
	cmd := "/compact"
	if s := strings.TrimSpace(in.Instructions); s != "" {
		cmd += " " + s
	}
	return p.sendText(ctx, "", st.termAddr, cmd)
}

func (p *Plugin) handleSetPermission(ctx context.Context, params json.RawMessage) error {
	var s sessionRef
	if err := rpc.Decode(params, &s); err != nil {
		return err
	}
	if s.Permission == "" {
		return nil
	}
	p.mu.Lock()
	st := p.sessions[s.ID]
	if st == nil {
		p.mu.Unlock()
		return nil
	}
	st.permission = s.Permission
	turning := st.turning
	termAddr := st.termAddr
	needRestart := (s.Permission == "bypass") != st.launchedBypass
	p.mu.Unlock()

	// Never interrupt an active turn or dialog; the next turn will reconcile
	// both bypass restarts and shift+tab mode transitions before sending.
	if turning || termAddr == "" {
		return nil
	}
	if needRestart {
		st.permMu.Lock()
		defer st.permMu.Unlock()
		p.mu.Lock()
		stillIdle := !st.turning && st.termAddr != ""
		stillMismatch := (st.permission == "bypass") != st.launchedBypass
		addr := st.termAddr
		p.mu.Unlock()
		if !stillIdle || !stillMismatch {
			return nil
		}
		// Preserve discovered conversation ID so the next turn/attach resumes
		// seamlessly with --conversation <native> and the new bypass flag.
		_ = p.discoverNativeID(st)
		_ = p.backend.Kill(ctx, addr)
		p.mu.Lock()
		if st.termAddr == addr {
			st.termAddr = ""
			st.launchedBypass = false
		}
		p.mu.Unlock()
		return nil
	}
	return p.applyLivePermission(ctx, st, s.Permission)
}

var (
	readyPollStep      = 200 * time.Millisecond
	turnPollStep       = 250 * time.Millisecond
	blockedConfirmWait = 250 * time.Millisecond
	dialogClearWait    = 2 * time.Second
	turnMinWait        = time.Second
	idleGraceWait      = 1500 * time.Millisecond
	permPollStep       = 50 * time.Millisecond
	permSettleWait     = 80 * time.Millisecond
	permChangeWait     = time.Second
)

// isNonModalBlockedStatus reports whether an OSC 7501 blocked status is known
// to be advisory/non-modal in AGY CLI (such as "Approve plan" after creating a
// feedback-requesting plan artifact, where AGY returns to the idle ">" prompt
// with no modal dialog on screen).
func isNonModalBlockedStatus(st *herdr.Status) bool {
	if st == nil || st.State != "blocked" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(st.Msg), "Approve plan")
}

// screenReadyForInput reports whether the visible AGY screen is at its normal
// idle input prompt with an explicit idle footer and no active dialog or turn.
func screenReadyForInput(ss ScreenState) bool {
	return ss.Dialog == nil && !ss.Busy && ss.InputBox && ss.Idle && ss.IdleFooter
}

func isBlockedRPCError(err error) bool {
	var rpcErr *herdr.RPCError
	return errors.As(err, &rpcErr) && rpcErr.Kind == "blocked"
}

// sendText submits text to the AGY terminal. When the backend rejects with
// OSC 7501 state=blocked, it checks the live screen before deciding:
//   - a trust prompt or interactive dialog is bridged (when out != "") and retried;
//   - a non-modal / stale blocked status while the TUI is sitting idle at its
//     normal input box uses SendForce;
//   - any other screen state preserves the blocked error so we never type over
//     an unrecognized modal dialog.
func (p *Plugin) sendText(ctx context.Context, out, termAddr, text string) error {
	const maxAttempts = 4
	lastDialogSig := ""
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := p.backend.Send(ctx, termAddr, text)
		if err == nil || !isBlockedRPCError(err) {
			return err
		}
		termInfo, _ := p.backend.Get(ctx, termAddr)
		screen, rerr := p.backend.Read(ctx, termAddr, 0)
		if rerr != nil {
			return err
		}
		ss := AnalyzeScreen(screen)
		if ss.Dialog != nil {
			sig := ss.Dialog.Signature()
			if sig == lastDialogSig {
				if !p.waitDialogChange(ctx, termAddr, sig) {
					return err
				}
				continue
			}
			if ss.Dialog.IsTrustPrompt {
				if kerr := p.backend.Keys(ctx, termAddr, "enter"); kerr != nil {
					return kerr
				}
			} else if out != "" {
				if derr := p.askDialog(ctx, out, termAddr, ss.Dialog); derr != nil {
					return derr
				}
			} else {
				return err
			}
			lastDialogSig = sig
			_ = p.waitDialogChange(ctx, termAddr, sig)
			continue
		}
		if !screenReadyForInput(ss) {
			return err
		}
		if !isNonModalBlockedStatus(termInfo.Status) {
			// Guard against OSC 7501 arriving slightly before a real modal
			// dialog renders on screen.
			select {
			case <-time.After(blockedConfirmWait):
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			screen, rerr = p.backend.Read(ctx, termAddr, 0)
			if rerr != nil {
				return err
			}
			ss = AnalyzeScreen(screen)
			if ss.Dialog != nil {
				continue
			}
			if !screenReadyForInput(ss) {
				return err
			}
		}
		return p.backend.SendForce(ctx, termAddr, text)
	}
	return p.backend.Send(ctx, termAddr, text)
}

// waitDialogChange polls until the dialog with signature sig disappears or
// changes on screen, up to dialogClearWait.
func (p *Plugin) waitDialogChange(ctx context.Context, termAddr, sig string) bool {
	deadline := time.NewTimer(dialogClearWait)
	defer deadline.Stop()
	tick := time.NewTicker(readyPollStep)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
		}
		screen, err := p.backend.Read(ctx, termAddr, 0)
		if err != nil {
			continue
		}
		ss := AnalyzeScreen(screen)
		if ss.Dialog == nil || ss.Dialog.Signature() != sig {
			return true
		}
	}
}

func (p *Plugin) applyLivePermission(ctx context.Context, st *sessionState, perm string) error {
	switch perm {
	case "plan", "default", "accept-edits", "auto":
	default:
		return nil
	}
	st.permMu.Lock()
	defer st.permMu.Unlock()

	p.mu.Lock()
	termAddr := st.termAddr
	p.mu.Unlock()
	if termAddr == "" {
		return nil
	}

	// AGY 1.6+ cycles execution modes with shift+tab (auto -> plan -> default ->
	// accept-edits -> auto) and has no /mode slash command. Wait for each
	// shift+tab to visibly change the status bar before pressing again so rapid
	// jumps never overshoot.
	for step := 0; step < 8; step++ {
		// Abort early if a newer set-permission call superseded this target.
		p.mu.Lock()
		latest := st.permission
		p.mu.Unlock()
		if latest != "" && latest != perm {
			return nil
		}

		screen, err := p.backend.Read(ctx, termAddr, 0)
		if err != nil {
			return err
		}
		cur := ParseCurrentMode(screen)
		if cur == "" {
			select {
			case <-time.After(150 * time.Millisecond):
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			continue
		}
		if cur == perm {
			// Verify the mode is stable (guards against AGY's brief startup
			// default -> auto transition right after trust confirmation).
			select {
			case <-time.After(permSettleWait):
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			if again, err := p.backend.Read(ctx, termAddr, 0); err == nil && ParseCurrentMode(again) == perm {
				return nil
			}
			continue
		}
		if err := p.backend.Keys(ctx, termAddr, "shift+tab"); err != nil {
			return err
		}
		// Poll until AGY actually repaints a different mode (up to permChangeWait).
		deadline := time.Now().Add(permChangeWait)
		for time.Now().Before(deadline) {
			select {
			case <-time.After(permPollStep):
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			nextScr, err := p.backend.Read(ctx, termAddr, 0)
			if err != nil {
				return err
			}
			if next := ParseCurrentMode(nextScr); next != "" && next != cur {
				break
			}
		}
	}
	return nil
}

func buildAgyArgv(program, logPath string, s sessionRef) []string {
	argv := []string{program, "--no-server", "--log-file", logPath}
	switch s.Permission {
	case "bypass":
		argv = append(argv, "--dangerously-skip-permissions")
	case "default":
		// AGY 1.6+ omits a --mode default flag and defaults to auto when --mode
		// is omitted. Start safely in plan mode (1 shift+tab before default) so
		// applyLivePermission transitions deterministically plan -> default
		// without racing AGY's async startup default -> auto switch.
		argv = append(argv, "--mode", "plan")
	case "plan", "accept-edits", "auto":
		argv = append(argv, "--mode", s.Permission)
	default:
		argv = append(argv, "--mode", "accept-edits")
	}
	if s.Model != "" {
		argv = append(argv, "--model", s.Model)
	}
	if s.Effort != "" {
		argv = append(argv, "--effort", s.Effort)
	}
	if s.Native != "" {
		argv = append(argv, "--conversation", s.Native)
	}
	return argv
}

func classifyDialogOptions(options []DialogOption) []string {
	kinds := make([]string, len(options))
	hasAllowOnce := false
	for i, o := range options {
		lower := strings.ToLower(strings.TrimSpace(o.Label))
		switch {
		case strings.HasPrefix(lower, "no") || strings.HasPrefix(lower, "not now") ||
			strings.HasPrefix(lower, "deny") || strings.HasPrefix(lower, "reject") ||
			strings.HasPrefix(lower, "cancel") || strings.HasPrefix(lower, "decline") ||
			strings.HasPrefix(lower, "abort"):
			kinds[i] = "OPTION_KIND_REJECT"
		case strings.HasPrefix(lower, "yes") || strings.HasPrefix(lower, "allow") ||
			strings.HasPrefix(lower, "approve") || strings.HasPrefix(lower, "accept") ||
			strings.HasPrefix(lower, "confirm") || strings.HasPrefix(lower, "run") ||
			strings.HasPrefix(lower, "continue"):
			if !hasAllowOnce && !strings.Contains(lower, "always") && !strings.Contains(lower, "never ask") {
				kinds[i] = "OPTION_KIND_ALLOW_ONCE"
				hasAllowOnce = true
			}
		}
	}
	if !hasAllowOnce && len(options) > 0 {
		lower := strings.ToLower(strings.TrimSpace(options[0].Label))
		if strings.HasPrefix(lower, "yes") || strings.HasPrefix(lower, "allow") || strings.HasPrefix(lower, "approve") {
			kinds[0] = "OPTION_KIND_ALLOW_ONCE"
		}
	}
	return kinds
}

func (p *Plugin) handleProcesses(ctx context.Context) (any, error) {
	terms, err := p.backend.List(ctx, false, map[string]string{labelAgent: agentTag})
	if err != nil {
		return map[string]any{"processes": []any{}}, nil
	}
	procs := make([]map[string]any, 0, len(terms))
	for _, t := range terms {
		sid := t.Labels[labelSession]
		if sid == "" {
			continue
		}
		idle := t.Status != nil && (t.Status.State == "idle" || t.Status.State == "done")
		procs = append(procs, map[string]any{
			"id":       sid,
			"pid":      t.PID,
			"provider": t.Labels[labelAccount],
			"idle":     idle,
		})
	}
	return map[string]any{"processes": procs}, nil
}

func (p *Plugin) handleStopSession(ctx context.Context, params json.RawMessage) error {
	var s sessionRef
	if err := rpc.Decode(params, &s); err != nil {
		return err
	}
	p.mu.Lock()
	st := p.sessions[s.ID]
	delete(p.sessions, s.ID)
	if st != nil && st.native != "" {
		delete(p.titles, st.native)
	}
	p.mu.Unlock()
	if st != nil && st.termAddr != "" {
		return p.backend.Kill(ctx, st.termAddr)
	}
	if terms, err := p.backend.List(ctx, false, map[string]string{labelSession: s.ID, labelAgent: agentTag}); err == nil {
		for _, t := range terms {
			_ = p.backend.Kill(ctx, t.Address)
		}
	}
	return nil
}

func (p *Plugin) handleStartSession(ctx context.Context, params json.RawMessage) error {
	var s sessionRef
	if err := rpc.Decode(params, &s); err != nil {
		return err
	}
	_, err := p.ensureTerminal(ctx, s, 120, 40, herdr.Display{})
	return err
}

func (p *Plugin) handleStopResting(ctx context.Context) error {
	terms, err := p.backend.List(ctx, false, map[string]string{labelAgent: agentTag})
	if err != nil {
		return nil
	}
	for _, t := range terms {
		_ = p.backend.Kill(ctx, t.Address)
	}
	p.mu.Lock()
	clear(p.sessions)
	clear(p.titles)
	p.mu.Unlock()
	return nil
}

func (p *Plugin) handleDormant(ctx context.Context, params json.RawMessage) (any, error) {
	var s sessionRef
	if err := rpc.Decode(params, &s); err != nil {
		return nil, err
	}
	terms, err := p.backend.List(ctx, false, map[string]string{labelSession: s.ID, labelAgent: agentTag})
	if err != nil || len(terms) == 0 {
		return map[string]any{"dormant": true}, nil
	}
	return map[string]any{"dormant": false}, nil
}
