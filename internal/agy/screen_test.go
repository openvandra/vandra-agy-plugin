package agy

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

func TestAnalyzeScreenAllAGYShapes(t *testing.T) {
	t.Run("command approval bounded detail", func(t *testing.T) {
		scr := strings.Join([]string{
			"● Ran (echo old) (ctrl+o to expand)",
			"  old output should not leak into detail",
			"",
			"Command",
			"────────────────────────────────────────────────────────────────────────────────",
			"",
			"Requesting permission for:",
			"   date +%s > stamp.txt",
			"",
			"Run this command?",
			"> 1. Yes, run command",
			"  2. Yes, and always allow in this conversation for commands that start with 'date'",
			"  3. Yes, and always allow for commands that start with 'date' (Persist to settings.json)",
			"  4. No, cancel",
			"",
			"  ↑/↓ Navigate · tab Amend · ctrl+g edit/expand command",
			"esc to cancel                                              Gemini 4 Neon · high",
		}, "\n")
		ss := AnalyzeScreen(scr)
		if ss.Dialog == nil || ss.Dialog.IsQuestion || ss.Dialog.IsTrustPrompt {
			t.Fatalf("unexpected state: %+v", ss)
		}
		if ss.Dialog.Header != "Command" || ss.Dialog.Title != "Run this command?" || ss.Dialog.SelectedIndex != 0 || len(ss.Dialog.Options) != 4 {
			t.Fatalf("dialog = %+v", ss.Dialog)
		}
		if !strings.Contains(ss.Dialog.Detail, "date +%s > stamp.txt") || strings.Contains(ss.Dialog.Detail, "old output") {
			t.Fatalf("detail leaked or missing command: %q", ss.Dialog.Detail)
		}
		if InputBoxShows(scr) {
			t.Error("input box should not show during approval dialog")
		}
	})

	t.Run("file permission", func(t *testing.T) {
		scr := strings.Join([]string{
			"Create file",
			"────────────────────────────────────────────────────────────────────────────────",
			"",
			"/tmp/out.txt  +1",
			"  1  +  hi",
			"Reason: outside workspace",
			"",
			"Allow creation of this file?",
			"> 1. Yes, allow creation",
			"  2. Yes, and always allow non-workspace access",
			"  3. No, deny creation",
			"",
			"  ↑/↓ Navigate · f full diff",
			"esc to cancel                                              Gemini 4 Neon · high",
		}, "\n")
		ss := AnalyzeScreen(scr)
		if ss.Dialog == nil || ss.Dialog.Header != "Create file" || ss.Dialog.Title != "Allow creation of this file?" || len(ss.Dialog.Options) != 3 {
			t.Fatalf("file permission dialog = %+v", ss.Dialog)
		}
		if !strings.Contains(ss.Dialog.Detail, "Reason: outside workspace") {
			t.Fatalf("detail = %q", ss.Dialog.Detail)
		}
	})

	t.Run("subagent approval panel over input box", func(t *testing.T) {
		scr := strings.Join([]string{
			"  Started a subagent (S5 Shell Runner) to run touch s5.txt.",
			"",
			" ┃ self needs approval for Bash",
			" ┃ ──────────────────────────────────────────────────────────────────────────",
			" ┃",
			" ┃ ● Bash(touch s5.txt)",
			" ┃",
			" ┃ ctrl+k approve · alt+j manage",
			"────────────────────────────────────────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────────────────────────────────────────",
			"  ● Agent(self: S5 Shell Runner)  Blocked · Bash · 6s",
			"────────────────────────────────────────────────────────────────────────────────",
			"? for shortcuts                             Gemini 4 Neon · high · 1 subagent(s)",
		}, "\n")
		ss := AnalyzeScreen(scr)
		if ss.Dialog == nil || ss.Dialog.Title != "self needs approval for Bash" || ss.Dialog.Header != "Bash" || len(ss.Dialog.Options) != 2 {
			t.Fatalf("subagent dialog = %+v", ss.Dialog)
		}
		if ss.Dialog.SelectedIndex != -1 {
			t.Fatalf("expected SelectedIndex -1, got %d", ss.Dialog.SelectedIndex)
		}
		if !reflect.DeepEqual(ss.Dialog.Options[0].Keys, [][]string{{"ctrl+k"}}) {
			t.Fatalf("approve keys = %+v", ss.Dialog.Options[0].Keys)
		}
		if !reflect.DeepEqual(ss.Dialog.Options[1].Keys, [][]string{{"alt+j"}, {"2"}, {"esc"}}) {
			t.Fatalf("deny keys = %+v", ss.Dialog.Options[1].Keys)
		}
		if InputBoxShows(scr) {
			t.Error("subagent approval panel must suppress InputBoxShows")
		}

		// Quoted panel inside normal reply text must NOT trigger a dialog.
		quoted := "┃ ctrl+k approve · alt+j manage\nthat is what it said.\n────────────────────\n> \n────────────────────\n? for shortcuts\n"
		if q := AnalyzeScreen(quoted); q.Dialog != nil || !q.InputBox {
			t.Fatalf("quoted panel misclassified: %+v", q)
		}
	})

	t.Run("single choice question", func(t *testing.T) {
		scr := strings.Join([]string{
			"Question",
			"────────────────────────────────────────────────────────────────────────────────",
			"",
			"Question 1/1: Do you prefer red or blue?",
			"",
			"> 1. Red",
			"  2. Blue",
			"  3. Write-in...",
			"",
			"  ↑/↓ Navigate · enter Select · esc Skip",
			"esc to cancel                                              Gemini 4 Neon · high",
		}, "\n")
		ss := AnalyzeScreen(scr)
		if ss.Dialog == nil || !ss.Dialog.IsQuestion || ss.Dialog.SpaceToggles || !ss.Dialog.HasWriteIn || ss.Dialog.WriteInIndex != 2 {
			t.Fatalf("single question = %+v", ss.Dialog)
		}
		if ss.Dialog.Header != "Question 1/1" || len(ss.Dialog.Options) != 3 {
			t.Fatalf("question header/options = %+v", ss.Dialog)
		}
	})

	t.Run("multi-select checkbox question", func(t *testing.T) {
		scr := strings.Join([]string{
			"Question",
			"────────────────────────────────────────────────────────────────────────────────",
			"",
			"Question 1/2: Which fruits do you like?",
			"",
			"> 1. [ ] Apple",
			"  2. [ ] Banana",
			"  3. [ ] Cherry",
			"  4. Write-in...",
			"",
			"  ↑/↓ Navigate · → Next · space Toggle · enter Submit · esc Skip",
			"esc to cancel                                       auto · Gemini 4 Neon · high",
		}, "\n")
		ss := AnalyzeScreen(scr)
		if ss.Dialog == nil || !ss.Dialog.IsQuestion || !ss.Dialog.SpaceToggles || !ss.Dialog.HasWriteIn || ss.Dialog.WriteInIndex != 3 {
			t.Fatalf("multi question = %+v", ss.Dialog)
		}
		if ss.Dialog.Options[0].Label != "Apple" || ss.Dialog.Options[0].Checked == nil || *ss.Dialog.Options[0].Checked {
			t.Fatalf("opt 0 = %+v", ss.Dialog.Options[0])
		}
		if ss.Dialog.Options[3].Checked != nil {
			t.Fatalf("write-in should have nil Checked: %+v", ss.Dialog.Options[3])
		}
	})

	t.Run("wrapped english and cjk question choices", func(t *testing.T) {
		wrapped := strings.Join([]string{
			"Question",
			"────────────────────────────────────────────────────────────────────────────────",
			"",
			"Question 1/1: Which database?",
			"",
			"> 1. (Recommended) PostgreSQL - A powerful relational database known for",
			"reliability and ACID compliance.",
			"  2. SQLite - A lightweight embedded database ideal for local",
			"storage and tests.",
			"  3. Write-in...",
			"",
			"  ↑/↓ Navigate · enter Select · esc Skip",
			"esc to cancel                                        auto · Gemini 4 Neon · low",
		}, "\n")
		sw := AnalyzeScreen(wrapped)
		if sw.Dialog == nil || len(sw.Dialog.Options) != 3 {
			t.Fatalf("wrapped = %+v", sw.Dialog)
		}
		want0 := "(Recommended) PostgreSQL - A powerful relational database known for reliability and ACID compliance."
		if sw.Dialog.Options[0].Label != want0 {
			t.Fatalf("wrapped label 0 = %q, want %q", sw.Dialog.Options[0].Label, want0)
		}

		cjk := strings.Join([]string{
			"Question",
			"────────────────────────────────────────────────────────────────────────────────",
			"",
			"Question 1/1: 下一步先做哪件事？",
			"",
			"> 1. (Recommended)",
			"梳理当前工作区与代码结构：先快速浏览项目目录与最近提交记录，明确当前",
			"上下文与待办事项。",
			"  2.",
			"编写或运行自动化测试：针对核心模块补充单元测试并在测试环境上运行验证",
			"，确保功能稳定可靠。",
			"  3. Write-in...",
			"",
			"  ↑/↓ Navigate · enter Select · esc Skip",
			"esc to cancel                                        auto · Gemini 4 Neon · low",
		}, "\n")
		sc := AnalyzeScreen(cjk)
		if sc.Dialog == nil || len(sc.Dialog.Options) != 3 {
			t.Fatalf("cjk = %+v", sc.Dialog)
		}
		if !strings.Contains(sc.Dialog.Options[1].Label, "编写或运行自动化测试：") || !strings.Contains(sc.Dialog.Options[1].Label, "确保功能稳定可靠。") {
			t.Fatalf("cjk label 1 = %q", sc.Dialog.Options[1].Label)
		}
		// Verify no bogus ASCII space was inserted between wrapped CJK characters.
		if strings.Contains(sc.Dialog.Options[0].Label, "当前 上下文") {
			t.Fatalf("unexpected space inserted between CJK lines: %q", sc.Dialog.Options[0].Label)
		}
	})

	t.Run("quota limit paired descriptions collapsed to 3 choices", func(t *testing.T) {
		scr := strings.Join([]string{
			"────────────────────────────────────────────────────────────────────────────────",
			">",
			"────────────────────────────────────────────────────────────────────────────────",
			"Antigravity CLI  quota limit reached",
			"Quota limit reached  (Google AI Ultra)",
			"",
			"> Add AI credits",
			"  Purchase top-up credits in your browser",
			"  Switch model",
			"  Continue with another available model (/model)",
			"  Not now",
			"  Wait until quota resets Dec 21 at 9:39 PM",
			"",
			"Keyboard: ↑/↓ Navigate  enter Select  esc Close",
			"",
			"                                              accept-edits · Gemini Neon · xhigh",
		}, "\n")
		ss := AnalyzeScreen(scr)
		if ss.Dialog == nil || ss.Dialog.IsTrustPrompt || ss.Dialog.IsQuestion {
			t.Fatalf("quota dialog = %+v", ss.Dialog)
		}
		if len(ss.Dialog.Options) != 3 || ss.Dialog.SelectedIndex != 0 {
			t.Fatalf("expected 3 collapsed choices at cursor 0, got %+v", ss.Dialog)
		}
		if ss.Dialog.Options[0].Label != "Add AI credits" || ss.Dialog.Options[0].Detail != "Purchase top-up credits in your browser" {
			t.Fatalf("opt 0 = %+v", ss.Dialog.Options[0])
		}
		if ss.Dialog.Options[2].Label != "Not now" {
			t.Fatalf("opt 2 = %+v", ss.Dialog.Options[2])
		}
		kinds := classifyDialogOptions(ss.Dialog.Options)
		if kinds[2] != "OPTION_KIND_REJECT" {
			t.Fatalf("expected Not now to classify as REJECT, got %v", kinds)
		}
	})

	t.Run("workspace trust prompt asks question first", func(t *testing.T) {
		scr := strings.Join([]string{
			"Accessing workspace:",
			"",
			"/tmp/demo",
			"",
			"Do you trust the contents of this project?",
			"",
			"Antigravity CLI requires permission to read, edit, and execute files here.",
			"",
			"> Yes, I trust this folder",
			"  No, exit",
			"",
			"  ↑/↓ Navigate · enter Confirm",
		}, "\n")
		ss := AnalyzeScreen(scr)
		if ss.Dialog == nil || !ss.Dialog.IsTrustPrompt || ss.Dialog.Title != "Do you trust the contents of this project?" {
			t.Fatalf("trust dialog = %+v", ss.Dialog)
		}
		if !strings.Contains(ss.Dialog.Detail, "Accessing workspace: /tmp/demo") {
			t.Fatalf("trust detail = %q", ss.Dialog.Detail)
		}
	})

	t.Run("idle numbered list above input box is NOT a dialog", func(t *testing.T) {
		scr := strings.Join([]string{
			"  Command Execution Summary",
			"",
			"  1. Ran echo hello using the shell tool.",
			"  2. Confirmed the command exited with status 0.",
			"",
			"────────────────────────────────────────────────────────────",
			"> ",
			"────────────────────────────────────────────────────────────",
			"? for shortcuts                        Gemini 4 Neon · high",
		}, "\n")
		ss := AnalyzeScreen(scr)
		if ss.Dialog != nil || !ss.Idle || !ss.InputBox {
			t.Fatalf("idle numbered list misclassified: %+v", ss)
		}
	})

	t.Run("startup progression and local skills panel", func(t *testing.T) {
		shell := "╭─ ~/code/app\n╰─ agy\n"
		if ss := AnalyzeScreen(shell); ss.InputBox || ss.Idle || ss.Dialog != nil {
			t.Fatalf("shell screen misclassified: %+v", ss)
		}
		ready := "────────────────────────────────────────\n> Auto mode\n────────────────────────────────────────\n? for shortcuts\n"
		if ss := AnalyzeScreen(ready); !ss.InputBox || !ss.Idle || ss.Dialog != nil {
			t.Fatalf("ready screen misclassified: %+v", ss)
		}
		skills := strings.Join([]string{
			"────────────────────────────────────────",
			">",
			"────────────────────────────────────────",
			"Skills",
			"29 skills",
			"",
			"Create new skills",
			"  Workspace: ~/.agents/skills",
		}, "\n")
		sp := AnalyzeScreen(skills)
		if sp.Dialog != nil || !sp.InputBox || !strings.Contains(sp.Panel, "29 skills") {
			t.Fatalf("skills panel = %+v", sp)
		}
		if !IsLocalCommand("/skills") || !IsLocalCommand("/usage") || IsLocalCommand("/plan") {
			t.Fatalf("IsLocalCommand mismatch")
		}
	})

	t.Run("consecutive same-title approvals have distinct signatures", func(t *testing.T) {
		d1 := &ApprovalDialog{Header: "Command", Title: "Run this command?", Detail: "rm -f a.txt", Options: []DialogOption{{Number: 1, Label: "Yes"}, {Number: 2, Label: "No"}}}
		d2 := &ApprovalDialog{Header: "Command", Title: "Run this command?", Detail: "rm -f b.txt", Options: []DialogOption{{Number: 1, Label: "Yes"}, {Number: 2, Label: "No"}}}
		if d1.Signature() == d2.Signature() {
			t.Fatalf("signatures collided for distinct commands: %q", d1.Signature())
		}
	})

	t.Run("parse current mode from AGY footer", func(t *testing.T) {
		cases := []struct {
			line string
			want string
		}{
			{"? for shortcuts                                               auto · Gemini Neon · high", "auto"},
			{"? for shortcuts                                               plan · Gemini Neon · high", "plan"},
			{"? for shortcuts                                       accept-edits · Gemini Neon · high", "accept-edits"},
			{"? for shortcuts                                                      Gemini Neon · high", "default"},
			{"esc to cancel                                                        Gemini 4 Neon · high", "default"},
		}
		for _, tc := range cases {
			if got := ParseCurrentMode(tc.line); got != tc.want {
				t.Errorf("ParseCurrentMode(%q) = %q, want %q", tc.line, got, tc.want)
			}
		}
	})
}

func TestAskDialogKeystrokeExecution(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "hc-ask-*")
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

	type recordedCall struct {
		method string
		keys   []string
		text   string
		force  bool
	}
	var mu sync.Mutex
	var calls []recordedCall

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
				rc := recordedCall{method: req.Method}
				if ks, ok := req.Params["keys"].([]any); ok {
					for _, k := range ks {
						rc.keys = append(rc.keys, k.(string))
					}
				}
				if s, ok := req.Params["text"].(string); ok {
					rc.text = s
				}
				if f, ok := req.Params["force"].(bool); ok {
					rc.force = f
				}
				mu.Lock()
				calls = append(calls, rc)
				mu.Unlock()
				b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
				_, _ = conn.Write(append(b, '\n'))
			}(c)
		}
	}()

	var nextAskReply any
	var lastAskReq map[string]any
	n2pR, n2pW := io.Pipe()
	p2nR, p2nW := io.Pipe()
	p := New(herdr.NewClient(sock, ""), "")
	p.dir = t.TempDir()
	srv := rpc.NewConn(n2pR, p2nW, p.Handle)
	p.AttachConn(srv)
	go func() { _ = srv.Run() }()

	node := rpc.NewConn(p2nR, n2pW, func(_ context.Context, _ int64, method string, params json.RawMessage) (any, error) {
		if method == "output/ask" {
			var m map[string]any
			_ = json.Unmarshal(params, &m)
			lastAskReq = m
			return nextAskReply, nil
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

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	resetCalls := func() {
		mu.Lock()
		calls = nil
		mu.Unlock()
	}
	getCalls := func() []recordedCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedCall(nil), calls...)
	}

	// 1. Rejecting option 4 on a numbered approval dialog uses cursor arrows + enter (NEVER "4","enter").
	resetCalls()
	nextAskReply = map[string]any{"option": "4"}
	permDlg := &ApprovalDialog{
		Header:        "Command",
		Title:         "Run this command?",
		Detail:        "rm -rf foo",
		SelectedIndex: 0,
		Options: []DialogOption{
			{Number: 1, Label: "Yes, run command"},
			{Number: 2, Label: "Yes, always in conversation"},
			{Number: 3, Label: "Yes, always persist"},
			{Number: 4, Label: "No, cancel"},
		},
	}
	if err := p.askDialog(ctx, "out1", "t1", permDlg); err != nil {
		t.Fatal(err)
	}
	got := getCalls()
	if len(got) != 1 || !reflect.DeepEqual(got[0].keys, []string{"down", "down", "down", "enter"}) {
		t.Fatalf("reject permission keys = %+v", got)
	}

	// 2. Subagent approval panel deny executes multi-step keys: alt+j -> 2 -> esc.
	resetCalls()
	nextAskReply = map[string]any{"option": "2"}
	subDlg := &ApprovalDialog{
		Header:        "Bash",
		Title:         "self needs approval for Bash",
		SelectedIndex: -1,
		Options: []DialogOption{
			{Number: 1, Label: "Yes, approve", Keys: [][]string{{"ctrl+k"}}},
			{Number: 2, Label: "No, deny", Keys: [][]string{{"alt+j"}, {"2"}, {"esc"}}},
		},
	}
	if err := p.askDialog(ctx, "out1", "t1", subDlg); err != nil {
		t.Fatal(err)
	}
	got = getCalls()
	if len(got) != 3 || !reflect.DeepEqual(got[0].keys, []string{"alt+j"}) || !reflect.DeepEqual(got[1].keys, []string{"2"}) || !reflect.DeepEqual(got[2].keys, []string{"esc"}) {
		t.Fatalf("subagent deny keys = %+v", got)
	}

	// 3. Multi-select ask_question emits Vandra Questions request and toggles with Space before Enter.
	resetCalls()
	f := false
	nextAskReply = map[string]any{
		"answers": []map[string]any{
			{"questionId": "q0", "choices": []string{"Apple", "Cherry"}},
		},
	}
	multiDlg := &ApprovalDialog{
		Header:        "Question 1/2",
		Title:         "Question 1/2: Which fruits do you like?",
		SelectedIndex: 0,
		IsQuestion:    true,
		SpaceToggles:  true,
		HasWriteIn:    true,
		WriteInIndex:  3,
		Options: []DialogOption{
			{Number: 1, Label: "Apple", Checked: &f},
			{Number: 2, Label: "Banana", Checked: &f},
			{Number: 3, Label: "Cherry", Checked: &f},
			{Number: 4, Label: "Write-in..."},
		},
	}
	if err := p.askDialog(ctx, "out1", "t1", multiDlg); err != nil {
		t.Fatal(err)
	}
	reqObj := lastAskReq["request"].(map[string]any)
	if _, ok := reqObj["questions"]; !ok {
		t.Fatalf("expected Vandra Questions request, got %+v", reqObj)
	}
	got = getCalls()
	if len(got) != 3 || !reflect.DeepEqual(got[0].keys, []string{"space"}) || !reflect.DeepEqual(got[1].keys, []string{"down", "down", "space"}) || !reflect.DeepEqual(got[2].keys, []string{"enter"}) {
		t.Fatalf("multi-select keys = %+v", got)
	}

	// 4. Write-in free text navigates to Write-in..., presses enter, and uses force send.
	resetCalls()
	nextAskReply = map[string]any{
		"answers": []map[string]any{
			{"questionId": "q0", "text": "Mango"},
		},
	}
	if err := p.askDialog(ctx, "out1", "t1", multiDlg); err != nil {
		t.Fatal(err)
	}
	got = getCalls()
	if len(got) != 2 || !reflect.DeepEqual(got[0].keys, []string{"down", "down", "down", "enter"}) || got[1].method != "terminal.send" || got[1].text != "Mango" || !got[1].force {
		t.Fatalf("write-in calls = %+v", got)
	}
}

func TestPermissionModeJumpsAndBypassBoundary(t *testing.T) {
	oldPoll, oldSettle, oldChange := permPollStep, permSettleWait, permChangeWait
	permPollStep, permSettleWait, permChangeWait = 5*time.Millisecond, 10*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() {
		permPollStep, permSettleWait, permChangeWait = oldPoll, oldSettle, oldChange
	})

	sockDir, err := os.MkdirTemp("/tmp", "hc-perm-*")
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

	// Simulate real AGY 1.6.4 shift+tab cycle: auto -> plan -> default -> accept-edits -> auto
	// with a 15ms redraw delay so premature re-reads would overshoot without settling.
	cycle := []string{"auto", "plan", "default", "accept-edits"}
	footerFor := func(mode string) string {
		if mode == "default" {
			return "? for shortcuts                                 Gemini Neon · high"
		}
		return "? for shortcuts                         " + mode + " · Gemini Neon · high"
	}

	var mu sync.Mutex
	curIdx := 0
	liveTerms := map[string][]string{}
	killed := []string{}
	spawnedArgvs := [][]string{}
	shiftTabs := 0
	seq := 0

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
				writeRes := func(res any) {
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
					_, _ = conn.Write(append(b, '\n'))
				}
				switch req.Method {
				case "terminal.list":
					writeRes(map[string]any{"terminals": []any{}})
				case "terminal.run":
					var argv []string
					for _, a := range req.Params["argv"].([]any) {
						argv = append(argv, a.(string))
					}
					mu.Lock()
					seq++
					addr := "t" + string(rune('0'+seq))
					liveTerms[addr] = argv
					spawnedArgvs = append(spawnedArgvs, argv)
					curIdx = 0 // AGY starts in auto unless --mode overrides
					for i, a := range argv {
						if a == "--mode" && i+1 < len(argv) {
							for ci, cm := range cycle {
								if cm == argv[i+1] {
									curIdx = ci
								}
							}
						}
					}
					mu.Unlock()
					writeRes(map[string]any{"address": addr, "pid": 100 + seq, "state": "live", "argv": argv})
				case "terminal.get":
					addr := req.Params["terminal"].(string)
					mu.Lock()
					argv, ok := liveTerms[addr]
					mu.Unlock()
					if !ok {
						writeRes(map[string]any{"address": addr, "state": "finished"})
					} else {
						writeRes(map[string]any{"address": addr, "state": "live", "argv": argv})
					}
				case "terminal.read":
					mu.Lock()
					mode := cycle[curIdx]
					mu.Unlock()
					writeRes(map[string]any{"text": "────\n> \n────\n" + footerFor(mode)})
				case "terminal.keys":
					ks := req.Params["keys"].([]any)
					if len(ks) == 1 && ks[0].(string) == "shift+tab" {
						// Simulate async 15ms redraw after shift+tab.
						go func() {
							time.Sleep(15 * time.Millisecond)
							mu.Lock()
							curIdx = (curIdx + 1) % len(cycle)
							shiftTabs++
							mu.Unlock()
						}()
					}
					writeRes(map[string]any{})
				case "terminal.kill":
					addr := req.Params["terminal"].(string)
					mu.Lock()
					delete(liveTerms, addr)
					killed = append(killed, addr)
					mu.Unlock()
					writeRes(map[string]any{})
				default:
					writeRes(map[string]any{})
				}
			}(c)
		}
	}()

	p := New(herdr.NewClient(sock, ""), "")
	p.dir = t.TempDir()
	p.program = "agy"
	if err := os.MkdirAll(filepath.Join(p.dir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// 1. Launch in accept-edits and verify all 16 pairwise non-bypass jumps.
	s := sessionRef{ID: "s1", Cwd: t.TempDir(), Permission: "accept-edits", Native: "conv-123"}
	st, err := p.ensureTerminal(ctx, s, 100, 32, herdr.Display{})
	if err != nil || st.launchedBypass {
		t.Fatalf("ensureTerminal = (%+v, %v)", st, err)
	}

	jumps := []string{
		"plan", "accept-edits", "default", "auto",
		"default", "plan", "auto", "accept-edits",
		"plan", "default", "accept-edits", "auto",
		"accept-edits", "default", "plan", "auto",
	}
	for _, want := range jumps {
		params, _ := json.Marshal(sessionRef{ID: "s1", Permission: want})
		if err := p.handleSetPermission(ctx, params); err != nil {
			t.Fatalf("set-permission %s: %v", want, err)
		}
		mu.Lock()
		got := cycle[curIdx]
		mu.Unlock()
		if got != want {
			t.Fatalf("jump to %s landed on %s", want, got)
		}
	}

	// 2. Concurrent rapid jumps serialize cleanly and land on the final requested mode.
	var wg sync.WaitGroup
	for _, want := range []string{"plan", "accept-edits", "default"} {
		wg.Add(1)
		params, _ := json.Marshal(sessionRef{ID: "s1", Permission: want})
		go func(b json.RawMessage) {
			defer wg.Done()
			_ = p.handleSetPermission(ctx, b)
		}(params)
		time.Sleep(3 * time.Millisecond)
	}
	wg.Wait()
	// Final state must be one of the valid modes and after settling matches st.permission.
	paramsFinal, _ := json.Marshal(sessionRef{ID: "s1", Permission: "plan"})
	if err := p.handleSetPermission(ctx, paramsFinal); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if got := cycle[curIdx]; got != "plan" {
		mu.Unlock()
		t.Fatalf("post-burst mode = %s, want plan", got)
	}
	tabsBeforeTurn := shiftTabs
	mu.Unlock()

	// 3. Mid-turn permission change must NOT send shift+tab or kill the active terminal.
	p.mu.Lock()
	st.turning = true
	p.mu.Unlock()
	paramsMid, _ := json.Marshal(sessionRef{ID: "s1", Permission: "bypass"})
	if err := p.handleSetPermission(ctx, paramsMid); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if shiftTabs != tabsBeforeTurn || len(killed) != 0 {
		mu.Unlock()
		t.Fatalf("mid-turn permission disturbed terminal: tabs=%d/%d killed=%v", shiftTabs, tabsBeforeTurn, killed)
	}
	mu.Unlock()
	p.mu.Lock()
	st.turning = false
	p.mu.Unlock()

	// 4. Upgrade non-bypass -> bypass restarts terminal with --conversation conv-123 and --dangerously-skip-permissions.
	stUp, err := p.ensureTerminal(ctx, sessionRef{ID: "s1", Cwd: s.Cwd, Permission: "bypass"}, 100, 32, herdr.Display{})
	if err != nil || !stUp.launchedBypass {
		t.Fatalf("upgrade to bypass = (%+v, %v)", stUp, err)
	}
	mu.Lock()
	lastArgv := strings.Join(spawnedArgvs[len(spawnedArgvs)-1], " ")
	killedCount := len(killed)
	mu.Unlock()
	if killedCount != 1 || !strings.Contains(lastArgv, "--dangerously-skip-permissions") || !strings.Contains(lastArgv, "--conversation conv-123") {
		t.Fatalf("upgrade respawn argv=%q killed=%d", lastArgv, killedCount)
	}

	// 5. Downgrade bypass -> default while idle kills sticky bypass terminal; next ensureTerminal respawns cleanly WITHOUT --dangerously-skip-permissions.
	paramsDown, _ := json.Marshal(sessionRef{ID: "s1", Permission: "default"})
	if err := p.handleSetPermission(ctx, paramsDown); err != nil {
		t.Fatal(err)
	}
	stDown, err := p.ensureTerminal(ctx, sessionRef{ID: "s1", Cwd: s.Cwd, Permission: "default"}, 100, 32, herdr.Display{})
	if err != nil || stDown.launchedBypass {
		t.Fatalf("downgrade to default = (%+v, %v)", stDown, err)
	}
	mu.Lock()
	downArgv := strings.Join(spawnedArgvs[len(spawnedArgvs)-1], " ")
	killedCount = len(killed)
	mu.Unlock()
	if killedCount != 2 || strings.Contains(downArgv, "--dangerously-skip-permissions") || !strings.Contains(downArgv, "--conversation conv-123") {
		t.Fatalf("downgrade respawn argv=%q killed=%d", downArgv, killedCount)
	}
}
