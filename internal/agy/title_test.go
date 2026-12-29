package agy

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

func TestHerdrStatusOSC7501UnmarshalAndCleanTitle(t *testing.T) {
	raw := `{"state":"blocked","kind":"permission","app":"antigravity","title":"Fix Auth Bug\nsecond line","msg":"Run go test?"}`
	var st herdr.Status
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.State != "blocked" || st.Kind != "permission" || st.App != "antigravity" || st.Msg != "Run go test?" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if got := cleanTitle(st.Title); got != "Fix Auth Bug" {
		t.Fatalf("cleanTitle = %q, want %q", got, "Fix Auth Bug")
	}
	longTitle := strings.Repeat("a", maxSyncedTitleRunes+25)
	if got := cleanTitle(longTitle); len([]rune(got)) != maxSyncedTitleRunes || !strings.HasSuffix(got, "…") {
		t.Fatalf("long title not truncated cleanly: len=%d suffix=%q", len([]rune(got)), got[len(got)-4:])
	}
}

func TestOSC7501EnvAndTitleSyncAcrossReadAndTerminalTitle(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "hc-osc7501-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "hc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var mu sync.Mutex
	var capturedEnv map[string]string
	var started bool
	liveStatus := map[string]any{
		"state": "working",
		"app":   "antigravity",
		"title": "Refactor Terminal Pipeline",
		"msg":   "Running tests",
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				line, err := br.ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct {
					ID     int64          `json:"id"`
					Method string         `json:"method"`
					Params map[string]any `json:"params"`
				}
				if json.Unmarshal(line, &req) != nil {
					return
				}
				reply := func(res any) {
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
					_, _ = conn.Write(append(b, '\n'))
				}
				switch req.Method {
				case "terminal.run":
					mu.Lock()
					started = true
					capturedEnv = map[string]string{}
					if em, ok := req.Params["env"].(map[string]any); ok {
						for k, v := range em {
							capturedEnv[k] = v.(string)
						}
					}
					mu.Unlock()
					reply(map[string]any{
						"address": "t1",
						"pid":     4242,
						"state":   "live",
						"argv":    req.Params["argv"],
						"labels":  req.Params["labels"],
						"status":  liveStatus,
					})
				case "terminal.list":
					mu.Lock()
					isStarted := started
					st := liveStatus
					mu.Unlock()
					var terms []map[string]any
					if isStarted {
						terms = []map[string]any{
							{
								"address": "t1",
								"pid":     4242,
								"state":   "live",
								"labels":  map[string]string{labelSession: "s1", labelAgent: agentTag, labelAccount: ""},
								"status":  st,
							},
						}
					}
					reply(map[string]any{"terminals": terms})
				default:
					reply(map[string]any{})
				}
			}(c)
		}
	}()

	tmp := t.TempDir()
	appData := filepath.Join(tmp, "agy-data")
	p := New(herdr.NewClient(sock, ""), "")
	p.dir = filepath.Join(tmp, "plugin")
	p.program = "agy"
	p.appDataDir = appData
	if err := os.MkdirAll(filepath.Join(p.dir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Default ensureTerminal injects AGY_CLI_OSC7501=on unless explicitly overridden.
	t.Setenv("AGY_CLI_OSC7501", "")
	ctx := t.Context()
	st, err := p.ensureTerminal(ctx, sessionRef{ID: "s1", Cwd: tmp, Native: "conv-osc-1"}, 100, 32, herdr.Display{})
	if err != nil {
		t.Fatalf("ensureTerminal: %v", err)
	}
	mu.Lock()
	oscEnv := capturedEnv["AGY_CLI_OSC7501"]
	mu.Unlock()
	if oscEnv != "on" {
		t.Fatalf("AGY_CLI_OSC7501 = %q, want %q", oscEnv, "on")
	}

	// 2. handleTerminalTitle reads live OSC 7501 title via PID and caches it by native ID.
	ttParams, _ := json.Marshal(map[string]any{"pid": 4242})
	ttResAny, err := p.handleTerminalTitle(ctx, ttParams)
	if err != nil {
		t.Fatalf("handleTerminalTitle: %v", err)
	}
	ttRes := ttResAny.(map[string]any)
	if ttRes["conversation"] != "conv-osc-1" || ttRes["title"] != "Refactor Terminal Pipeline" {
		t.Fatalf("handleTerminalTitle = %+v", ttRes)
	}

	// 2b. handleTerminalTitle with both PID and mismatched conversation must NOT return
	// the PID terminal's title or invalidate a live session when PID mismatches conv.
	mismatchParams, _ := json.Marshal(map[string]any{"pid": 4242, "conversation": "conv-other"})
	mismatchAny, err := p.handleTerminalTitle(ctx, mismatchParams)
	if err != nil {
		t.Fatalf("handleTerminalTitle mismatch: %v", err)
	}
	if mismatchRes := mismatchAny.(map[string]any); mismatchRes["title"] != "" {
		t.Fatalf("expected empty title on PID+conversation mismatch, got %+v", mismatchRes)
	}
	mismatchPIDParams, _ := json.Marshal(map[string]any{"pid": 9999, "conversation": "conv-osc-1"})
	mismatchPIDAny, err := p.handleTerminalTitle(ctx, mismatchPIDParams)
	if err != nil {
		t.Fatalf("handleTerminalTitle mismatch PID: %v", err)
	}
	if res := mismatchPIDAny.(map[string]any); res["title"] != "" {
		t.Fatalf("expected empty title on mismatched PID for live conv, got %+v", res)
	}
	if st.termAddr != "t1" {
		t.Fatalf("mismatched PID cleared live session termAddr: %q", st.termAddr)
	}

	// 3. handleRead stamps the cached OSC 7501 title onto projected LineRead protobuf bytes.
	tp := TranscriptPath(appData, "conv-osc-1")
	if err := os.MkdirAll(filepath.Dir(tp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tp, []byte(`{"step_index":0,"type":"USER_INPUT","content":"hello"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	readParams, _ := json.Marshal(map[string]any{
		"range":   map[string]any{"path": tp, "from": 0, "to": 0, "maxLines": 10, "maxBytes": 65536},
		"project": true,
	})
	readResAny, err := p.handleRead(readParams)
	if err != nil {
		t.Fatalf("handleRead: %v", err)
	}
	rawBytes, err := base64.StdEncoding.DecodeString(readResAny.(map[string]any)["read"].(string))
	if err != nil {
		t.Fatalf("decode read bytes: %v", err)
	}
	if !strings.Contains(string(rawBytes), "Refactor Terminal Pipeline") {
		t.Fatalf("expected projected LineRead to include OSC 7501 title, bytes=%q", string(rawBytes))
	}

	// 4. recordStatusTitle updates cached title when AGY renames the conversation.
	p.recordStatusTitle(st, "conv-osc-1", &herdr.Status{State: "idle", Title: "Renamed Conversation Title"})
	if got := p.resolveTitleForTranscript(tp); got != "Renamed Conversation Title" {
		t.Fatalf("resolveTitleForTranscript after rename = %q", got)
	}

	// 5. Fallback to conversation_summaries.db stays refreshable (not pinned in p.titles)
	// and works for exited isolated-account sessions via session mapping and account scan.
	if sqliteBin, lookErr := exec.LookPath("sqlite3"); lookErr == nil {
		dbPath := filepath.Join(appData, "conversation_summaries.db")
		cmd := exec.Command(sqliteBin, dbPath, `CREATE TABLE conversation_summaries(conversation_id TEXT, title TEXT); INSERT INTO conversation_summaries VALUES('conv-db-only', 'Summary DB Title');`)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("seed summary db: %v (%s)", err, string(out))
		}
		tp2 := TranscriptPath(appData, "conv-db-only")
		if got := p.resolveTitleForTranscript(tp2); got != "Summary DB Title" {
			t.Fatalf("DB fallback title = %q, want %q", got, "Summary DB Title")
		}
		// Update DB row and ensure resolveTitleForTranscript sees the refreshed title.
		upd := exec.Command(sqliteBin, dbPath, `UPDATE conversation_summaries SET title = 'Refreshed DB Title' WHERE conversation_id = 'conv-db-only';`)
		if out, err := upd.CombinedOutput(); err != nil {
			t.Fatalf("update summary db: %v (%s)", err, string(out))
		}
		if got := p.resolveTitleForTranscript(tp2); got != "Refreshed DB Title" {
			t.Fatalf("refreshed DB fallback title = %q, want %q", got, "Refreshed DB Title")
		}
		// Evict stale live title when terminal exits so renamed DB title wins.
		seedLive := exec.Command(sqliteBin, dbPath, `INSERT INTO conversation_summaries VALUES('conv-osc-1', 'Renamed Elsewhere DB Title');`)
		if out, err := seedLive.CombinedOutput(); err != nil {
			t.Fatalf("seed conv-osc-1 db: %v (%s)", err, string(out))
		}
		p.markTerminalClosed(st.termAddr)
		if got := p.resolveTitleForTranscript(tp); got != "Renamed Elsewhere DB Title" {
			t.Fatalf("title after terminal closed = %q, want %q", got, "Renamed Elsewhere DB Title")
		}
		// Isolated-account fallback in handleTerminalTitle when no live terminal matches.
		acctDataDir := p.accountDataDir("acct-iso")
		if acctDataDir != "" && acctDataDir != appData {
			if err := os.MkdirAll(acctDataDir, 0o700); err != nil {
				t.Fatal(err)
			}
			isoDB := filepath.Join(acctDataDir, "conversation_summaries.db")
			seedIso := exec.Command(sqliteBin, isoDB, `CREATE TABLE conversation_summaries(conversation_id TEXT, title TEXT); INSERT INTO conversation_summaries VALUES('conv-iso-only', 'Isolated Account Title');`)
			if out, err := seedIso.CombinedOutput(); err != nil {
				t.Fatalf("seed isolated summary db: %v (%s)", err, string(out))
			}
			isoParams, _ := json.Marshal(map[string]any{"conversation": "conv-iso-only"})
			isoAny, err := p.handleTerminalTitle(ctx, isoParams)
			if err != nil {
				t.Fatalf("handleTerminalTitle isolated: %v", err)
			}
			if isoRes := isoAny.(map[string]any); isoRes["title"] != "Isolated Account Title" {
				t.Fatalf("isolated fallback handleTerminalTitle = %+v", isoRes)
			}
		}
	}

	// 6. Initialize advertises titles and terminal_title capabilities.
	initParams, _ := json.Marshal(map[string]any{"protocol": rpc.Protocol, "dir": p.dir, "program": "agy"})
	initAny, err := p.handleInitialize(initParams)
	if err != nil {
		t.Fatalf("handleInitialize: %v", err)
	}
	caps := initAny.(map[string]any)["capabilities"].([]string)
	var hasTitles, hasTermTitle bool
	for _, c := range caps {
		if c == "titles" {
			hasTitles = true
		}
		if c == "terminal_title" {
			hasTermTitle = true
		}
	}
	if !hasTitles || !hasTermTitle {
		t.Fatalf("missing title capabilities in %v", caps)
	}
}
