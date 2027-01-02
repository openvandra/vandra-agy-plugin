package agy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

type fakeBlockedBackend struct {
	mu         sync.Mutex
	term       herdr.Terminal
	screens    []string
	screenIdx  int
	sends      []string
	forceSends []string
	keys       [][]string
	onSend     func(b *fakeBlockedBackend, text string, force bool)
	onKeys     func(b *fakeBlockedBackend, keys []string)
}

func (f *fakeBlockedBackend) Run(_ context.Context, _ herdr.RunOptions) (herdr.Terminal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.term, nil
}

func (f *fakeBlockedBackend) List(_ context.Context, _ bool, _ map[string]string) ([]herdr.Terminal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []herdr.Terminal{f.term}, nil
}

func (f *fakeBlockedBackend) Get(_ context.Context, _ string) (herdr.Terminal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.term, nil
}

func (f *fakeBlockedBackend) Read(_ context.Context, _ string, _ int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.screens) == 0 {
		return "", nil
	}
	idx := f.screenIdx
	if idx >= len(f.screens) {
		idx = len(f.screens) - 1
	} else {
		f.screenIdx++
	}
	return f.screens[idx], nil
}

func (f *fakeBlockedBackend) Send(_ context.Context, terminal, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.term.Status != nil && f.term.Status.State == "blocked" {
		kind := f.term.Status.Kind
		if kind == "" {
			kind = "blocked"
		}
		return &herdr.RPCError{Kind: "blocked", Message: terminal + " is blocked (" + kind + ")"}
	}
	f.sends = append(f.sends, text)
	if f.onSend != nil {
		f.onSend(f, text, false)
	}
	return nil
}

func (f *fakeBlockedBackend) SendForce(_ context.Context, _ string, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forceSends = append(f.forceSends, text)
	if f.onSend != nil {
		f.onSend(f, text, true)
	}
	return nil
}

func (f *fakeBlockedBackend) Keys(_ context.Context, _ string, keys ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = append(f.keys, append([]string(nil), keys...))
	if f.onKeys != nil {
		f.onKeys(f, keys)
	}
	return nil
}

func (f *fakeBlockedBackend) Interrupt(_ context.Context, _ string, _ float64) error { return nil }
func (f *fakeBlockedBackend) Kill(_ context.Context, _ string) error                 { return nil }
func (f *fakeBlockedBackend) Put(_ context.Context, _, _ string, _ []byte) (string, error) {
	return "", nil
}
func (f *fakeBlockedBackend) Attach(_ context.Context, _ string, _ herdr.AttachOptions) (TerminalAttachStream, error) {
	return nil, errors.New("not implemented")
}

func withFastTurnTimings(t *testing.T) {
	t.Helper()
	oldReady := readyPollStep
	oldTurn := turnPollStep
	oldClear := dialogClearWait
	oldMin := turnMinWait
	oldGrace := idleGraceWait
	readyPollStep = 10 * time.Millisecond
	turnPollStep = 10 * time.Millisecond
	dialogClearWait = 120 * time.Millisecond
	turnMinWait = 20 * time.Millisecond
	idleGraceWait = 30 * time.Millisecond
	t.Cleanup(func() {
		readyPollStep = oldReady
		turnPollStep = oldTurn
		dialogClearWait = oldClear
		turnMinWait = oldMin
		idleGraceWait = oldGrace
	})
}

const approvePlanIdleScreen = `  需要你拍板的 3 个决策
                                                              1 artifact · /artifact to review
──────────────────────────────────────────────────────────────────────────────────────────────
>
──────────────────────────────────────────────────────────────────────────────────────────────
  press esc again to rewind
? for shortcuts                                                      auto · Gemini Neon · high
`

func TestHandleTurnRecoversFromApprovePlanBlockedStatus(t *testing.T) {
	withFastTurnTimings(t)

	appData := t.TempDir()
	nativeID := "conv-approve-plan"
	tp := TranscriptPath(appData, nativeID)
	if err := os.MkdirAll(filepath.Dir(tp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tp, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	backend := &fakeBlockedBackend{
		term: herdr.Terminal{
			Address: "t28",
			State:   "live",
			Argv:    []string{"agy", "--dangerously-skip-permissions"},
			Status: &herdr.Status{
				App:   "antigravity",
				Kind:  "permission",
				Msg:   "Approve plan",
				State: "blocked",
			},
		},
		screens: []string{approvePlanIdleScreen},
		onSend: func(b *fakeBlockedBackend, text string, force bool) {
			if !force || text != "continue" {
				return
			}
			// Simulate AGY working and finishing with another Approve plan status.
			b.term.Status = &herdr.Status{App: "antigravity", State: "working"}
			b.screens = []string{"Working...\nesc to cancel\n"}
			b.screenIdx = 0
			go func() {
				time.Sleep(25 * time.Millisecond)
				line := `{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2027-01-02T10:00:00Z","content":"proceeding"}` + "\n"
				_ = os.WriteFile(tp, []byte(line), 0o600)
				b.mu.Lock()
				b.term.Status = &herdr.Status{
					App:   "antigravity",
					Kind:  "permission",
					Msg:   "Approve plan",
					State: "blocked",
				}
				b.screens = []string{approvePlanIdleScreen}
				b.screenIdx = 0
				b.mu.Unlock()
			}()
		},
	}

	n2pR, n2pW := io.Pipe()
	p2nR, p2nW := io.Pipe()
	p := NewWithBackend(backend, "")
	p.dir = t.TempDir()
	p.program = "agy"
	p.appDataDir = appData
	p.sessions["s1"] = &sessionState{
		id:             "s1",
		cwd:            t.TempDir(),
		termAddr:       "t28",
		native:         nativeID,
		permission:     "bypass",
		launchedBypass: true,
	}
	srv := rpc.NewConn(n2pR, p2nW, p.Handle)
	p.AttachConn(srv)
	go func() { _ = srv.Run() }()

	var liveTexts []string
	var liveMu sync.Mutex
	node := rpc.NewConn(p2nR, n2pW, func(_ context.Context, _ int64, method string, params json.RawMessage) (any, error) {
		if method == "output/live" {
			var m struct {
				Item struct {
					Agent *struct {
						Text string `json:"text"`
					} `json:"agent"`
				} `json:"item"`
			}
			_ = json.Unmarshal(params, &m)
			if m.Item.Agent != nil {
				liveMu.Lock()
				liveTexts = append(liveTexts, m.Item.Agent.Text)
				liveMu.Unlock()
			}
		}
		return rpc.Empty{}, nil
	})
	go func() { _ = node.Run() }()
	t.Cleanup(func() {
		_ = n2pW.Close()
		_ = p2nW.Close()
		_ = n2pR.Close()
		_ = p2nR.Close()
	})

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	start := time.Now()
	if err := node.Call(ctx, "turn", map[string]any{
		"out":     "1",
		"session": map[string]any{"id": "s1", "cwd": p.sessions["s1"].cwd, "native": nativeID, "permission": "bypass"},
		"prompt":  map[string]any{"text": "continue"},
	}, nil); err != nil {
		t.Fatalf("turn failed under Approve plan blocked status: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("turn stalled waiting for blocked readyLoop: took %v", elapsed)
	}

	backend.mu.Lock()
	forceSends := append([]string(nil), backend.forceSends...)
	backend.mu.Unlock()
	if len(forceSends) != 1 || forceSends[0] != "continue" {
		t.Fatalf("forceSends = %v, want [continue]", forceSends)
	}
	liveMu.Lock()
	gotLive := append([]string(nil), liveTexts...)
	liveMu.Unlock()
	if len(gotLive) != 1 || gotLive[0] != "proceeding" {
		t.Fatalf("liveTexts = %v, want [proceeding]", gotLive)
	}
}

func TestSendTextGuardsAgainstRealAndUnrecognizedDialogs(t *testing.T) {
	withFastTurnTimings(t)

	approvalScreen := strings.Join([]string{
		"Run command",
		"Allow execution of this command?",
		"> 1. Yes, allow once",
		"  2. No, deny",
		"  ↑/↓ Navigate · enter Confirm",
	}, "\n")

	t.Run("real dialog without out channel preserves blocked error", func(t *testing.T) {
		backend := &fakeBlockedBackend{
			term: herdr.Terminal{
				Address: "t1",
				State:   "live",
				Status:  &herdr.Status{State: "blocked", Kind: "permission", Msg: "Approve bash?"},
			},
			screens: []string{approvalScreen},
		}
		p := NewWithBackend(backend, "")
		err := p.sendText(t.Context(), "", "t1", "steer msg")
		if !isBlockedRPCError(err) {
			t.Fatalf("err = %v, want blocked RPCError", err)
		}
		if len(backend.forceSends) != 0 {
			t.Fatalf("SendForce must not be called for a real dialog: %v", backend.forceSends)
		}
	})

	t.Run("unrecognized modal without idle footer preserves blocked error", func(t *testing.T) {
		backend := &fakeBlockedBackend{
			term: herdr.Terminal{
				Address: "t1",
				State:   "live",
				Status:  &herdr.Status{State: "blocked", Kind: "permission", Msg: "Custom modal"},
			},
			screens: []string{"Some unknown modal\nPress enter to continue\n"},
		}
		p := NewWithBackend(backend, "")
		err := p.sendText(t.Context(), "1", "t1", "hello")
		if !isBlockedRPCError(err) {
			t.Fatalf("err = %v, want blocked RPCError", err)
		}
		if len(backend.forceSends) != 0 {
			t.Fatalf("SendForce must not be called without idle input box: %v", backend.forceSends)
		}
	})

	t.Run("unknown blocked status fails closed even when idle footer is visible", func(t *testing.T) {
		backend := &fakeBlockedBackend{
			term: herdr.Terminal{
				Address: "t1",
				State:   "live",
				Status:  &herdr.Status{State: "blocked", Kind: "permission", Msg: "Approve bash?"},
			},
			screens: []string{approvePlanIdleScreen},
		}
		p := NewWithBackend(backend, "")
		err := p.sendText(t.Context(), "1", "t1", "hello")
		if !isBlockedRPCError(err) {
			t.Fatalf("err = %v, want blocked RPCError", err)
		}
		if len(backend.forceSends) != 0 {
			t.Fatalf("SendForce must never bypass unknown blocked statuses: %v", backend.forceSends)
		}
	})

	t.Run("Approve plan without out channel still falls back to SendForce when idle", func(t *testing.T) {
		backend := &fakeBlockedBackend{
			term: herdr.Terminal{
				Address: "t1",
				State:   "live",
				Status:  &herdr.Status{State: "blocked", Kind: "permission", Msg: "Approve plan"},
			},
			screens: []string{approvePlanIdleScreen},
		}
		p := NewWithBackend(backend, "")
		if err := p.sendText(t.Context(), "", "t1", "/compact"); err != nil {
			t.Fatalf("sendText = %v", err)
		}
		if len(backend.forceSends) != 1 || backend.forceSends[0] != "/compact" {
			t.Fatalf("forceSends = %v, want [/compact]", backend.forceSends)
		}
	})

	t.Run("consecutive dialogs beyond four and stale OSC status after screen clears", func(t *testing.T) {
		dialogNum := 0
		backend := &fakeBlockedBackend{
			term: herdr.Terminal{
				Address: "t1",
				State:   "live",
				Status:  &herdr.Status{State: "blocked", Kind: "permission", Msg: "Approve bash?"},
			},
			screens: []string{approvalScreen},
			onKeys: func(b *fakeBlockedBackend, _ []string) {
				dialogNum++
				if dialogNum < 5 {
					// Alternate distinct/identical dialogs; first clear briefly to idle then re-open.
					nextScreen := strings.Replace(approvalScreen, "Allow execution", "Allow step "+string(rune('0'+dialogNum)), 1)
					if dialogNum == 2 {
						nextScreen = approvalScreen
					}
					b.screens = []string{nextScreen}
					b.screenIdx = 0
				} else {
					// Screen clears immediately, while OSC 7501 status lags by 25ms.
					b.screens = []string{approvePlanIdleScreen}
					b.screenIdx = 0
					go func() {
						time.Sleep(25 * time.Millisecond)
						b.mu.Lock()
						b.term.Status = &herdr.Status{State: "idle"}
						b.mu.Unlock()
					}()
				}
			},
		}

		n2pR, n2pW := io.Pipe()
		p2nR, p2nW := io.Pipe()
		p := NewWithBackend(backend, "")
		srv := rpc.NewConn(n2pR, p2nW, p.Handle)
		p.AttachConn(srv)
		go func() { _ = srv.Run() }()

		asked := 0
		node := rpc.NewConn(p2nR, n2pW, func(_ context.Context, _ int64, method string, _ json.RawMessage) (any, error) {
			if method == "output/ask" {
				asked++
				return map[string]any{"option": "1"}, nil
			}
			return rpc.Empty{}, nil
		})
		go func() { _ = node.Run() }()
		t.Cleanup(func() {
			_ = n2pW.Close()
			_ = p2nW.Close()
			_ = n2pR.Close()
			_ = p2nR.Close()
		})

		if err := p.sendText(t.Context(), "1", "t1", "after five dialogs"); err != nil {
			t.Fatalf("sendText = %v", err)
		}
		if asked != 5 {
			t.Fatalf("asked = %d, want 5", asked)
		}
		if len(backend.sends) != 1 || backend.sends[0] != "after five dialogs" {
			t.Fatalf("sends = %v, want [after five dialogs]", backend.sends)
		}
	})

	t.Run("next dialog rendered before OSC blocked status is bridged without calling Send", func(t *testing.T) {
		secondDialog := strings.Replace(approvalScreen, "Allow execution", "Allow second command", 1)
		step := 0
		backend := &fakeBlockedBackend{
			term: herdr.Terminal{
				Address: "t1",
				State:   "live",
				Status:  &herdr.Status{State: "blocked", Kind: "permission", Msg: "Approve bash?"},
			},
			screens: []string{approvalScreen},
			onKeys: func(b *fakeBlockedBackend, _ []string) {
				step++
				if step == 1 {
					// Next dialog appears on screen while OSC status is momentarily idle.
					b.term.Status = &herdr.Status{State: "idle"}
					b.screens = []string{secondDialog}
					b.screenIdx = 0
				} else {
					b.term.Status = &herdr.Status{State: "idle"}
					b.screens = []string{approvePlanIdleScreen}
					b.screenIdx = 0
				}
			},
		}

		n2pR, n2pW := io.Pipe()
		p2nR, p2nW := io.Pipe()
		p := NewWithBackend(backend, "")
		srv := rpc.NewConn(n2pR, p2nW, p.Handle)
		p.AttachConn(srv)
		go func() { _ = srv.Run() }()

		asked := 0
		node := rpc.NewConn(p2nR, n2pW, func(_ context.Context, _ int64, method string, _ json.RawMessage) (any, error) {
			if method == "output/ask" {
				asked++
				return map[string]any{"option": "1"}, nil
			}
			return rpc.Empty{}, nil
		})
		go func() { _ = node.Run() }()
		t.Cleanup(func() {
			_ = n2pW.Close()
			_ = p2nW.Close()
			_ = n2pR.Close()
			_ = p2nR.Close()
		})

		if err := p.sendText(t.Context(), "1", "t1", "final prompt"); err != nil {
			t.Fatalf("sendText = %v", err)
		}
		if asked != 2 {
			t.Fatalf("asked = %d, want 2 (second dialog must be bridged before Send)", asked)
		}
		if len(backend.sends) != 1 || backend.sends[0] != "final prompt" {
			t.Fatalf("sends = %v, want [final prompt]", backend.sends)
		}
	})

	t.Run("stuck dialog fails closed without prompting twice", func(t *testing.T) {
		backend := &fakeBlockedBackend{
			term: herdr.Terminal{
				Address: "t1",
				State:   "live",
				Status:  &herdr.Status{State: "blocked", Kind: "permission", Msg: "Approve bash?"},
			},
			screens: []string{approvalScreen},
		}

		n2pR, n2pW := io.Pipe()
		p2nR, p2nW := io.Pipe()
		p := NewWithBackend(backend, "")
		srv := rpc.NewConn(n2pR, p2nW, p.Handle)
		p.AttachConn(srv)
		go func() { _ = srv.Run() }()

		asked := 0
		node := rpc.NewConn(p2nR, n2pW, func(_ context.Context, _ int64, method string, _ json.RawMessage) (any, error) {
			if method == "output/ask" {
				asked++
				return map[string]any{"option": "1"}, nil
			}
			return rpc.Empty{}, nil
		})
		go func() { _ = node.Run() }()
		t.Cleanup(func() {
			_ = n2pW.Close()
			_ = p2nW.Close()
			_ = n2pR.Close()
			_ = p2nR.Close()
		})

		err := p.sendText(t.Context(), "1", "t1", "never force")
		if !isBlockedRPCError(err) {
			t.Fatalf("err = %v, want blocked RPCError", err)
		}
		if asked != 1 {
			t.Fatalf("asked = %d, want 1", asked)
		}
		if len(backend.forceSends) != 0 {
			t.Fatalf("unexpected forceSends = %v", backend.forceSends)
		}
	})

	t.Run("slow-clearing dialog is not prompted twice", func(t *testing.T) {
		backend := &fakeBlockedBackend{
			term: herdr.Terminal{
				Address: "t1",
				State:   "live",
				Status:  &herdr.Status{State: "blocked", Kind: "permission", Msg: "Approve bash?"},
			},
			// Remain on approvalScreen for 2 polls after Keys before clearing.
			screens: []string{approvalScreen},
			onKeys: func(b *fakeBlockedBackend, _ []string) {
				b.screens = []string{approvalScreen, approvalScreen, approvePlanIdleScreen}
				b.screenIdx = 0
				go func() {
					time.Sleep(25 * time.Millisecond)
					b.mu.Lock()
					b.term.Status = &herdr.Status{State: "idle"}
					b.mu.Unlock()
				}()
			},
		}

		n2pR, n2pW := io.Pipe()
		p2nR, p2nW := io.Pipe()
		p := NewWithBackend(backend, "")
		srv := rpc.NewConn(n2pR, p2nW, p.Handle)
		p.AttachConn(srv)
		go func() { _ = srv.Run() }()

		asked := 0
		node := rpc.NewConn(p2nR, n2pW, func(_ context.Context, _ int64, method string, _ json.RawMessage) (any, error) {
			if method == "output/ask" {
				asked++
				return map[string]any{"option": "1"}, nil
			}
			return rpc.Empty{}, nil
		})
		go func() { _ = node.Run() }()
		t.Cleanup(func() {
			_ = n2pW.Close()
			_ = p2nW.Close()
			_ = n2pR.Close()
			_ = p2nR.Close()
		})

		if err := p.sendText(t.Context(), "1", "t1", "after slow clear"); err != nil {
			t.Fatalf("sendText = %v", err)
		}
		if asked != 1 {
			t.Fatalf("asked = %d, want 1 (same dialog must not be prompted twice)", asked)
		}
		if len(backend.forceSends) != 0 {
			t.Fatalf("unexpected forceSends = %v", backend.forceSends)
		}
		if len(backend.sends) != 1 || backend.sends[0] != "after slow clear" {
			t.Fatalf("sends = %v, want [after slow clear]", backend.sends)
		}
	})

	t.Run("subagent approval bar above input box is not ready for input", func(t *testing.T) {
		subagentScreen := strings.Join([]string{
			"┃ self needs approval for Bash",
			"┃ ──────────────────────────────",
			"┃ ● Bash(ls)",
			"┃ ctrl+k approve · alt+j manage",
			"────────────────────────────────",
			"> ",
			"────────────────────────────────",
			"? for shortcuts   auto · Gemini Neon · high",
		}, "\n")
		ss := AnalyzeScreen(subagentScreen)
		if ss.Dialog == nil || screenReadyForInput(ss) {
			t.Fatalf("subagent screen must be treated as dialog, not ready: %+v", ss)
		}
	})
}
