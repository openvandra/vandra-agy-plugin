package agy

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

func TestParseModelsAndUsage(t *testing.T) {
	rawModels := `Fetching available models...
gemini-4-neon-high	Gemini Neon (High)
gemini-4-neon-xhigh	Gemini Neon (XHigh)
gemini-4-neon-medium	Gemini Neon (Medium)
gemini-4-neon-low	Gemini Neon (Low)
gemini-pro-orchestrator-neon	Orchestrator (Neon)
`
	models := ParseModels([]byte(rawModels))
	if len(models) != 2 {
		t.Fatalf("got %d models, want 2: %+v", len(models), models)
	}
	if models[0].ID != "gemini-4-neon" || models[0].DefaultEffort != "medium" || len(models[0].Efforts) != 4 {
		t.Fatalf("neon model = %+v", models[0])
	}
	if models[1].ID != "gemini-pro-orchestrator-neon" || len(models[1].Efforts) != 0 {
		t.Fatalf("orchestrator model = %+v", models[1])
	}

	usageJSON := `{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini","buckets":[{"id":"b1","window":"5h","remaining_fraction":0.25,"reset_time":"2026-12-29T00:00:00Z"},{"id":"b2","window":"weekly","remaining_fraction":0.05,"reset_time":"2027-01-01T00:00:00Z"}]}]}}}`
	windows := ParseUsage([]byte(usageJSON))
	if len(windows) != 2 || windows[0].Kind != "LIMIT_KIND_FIVE_HOUR" || windows[1].Status != "LIMIT_STATUS_WARNING" {
		t.Fatalf("windows = %+v", windows)
	}
}

func TestTranscriptProjectionAndFullStepFallback(t *testing.T) {
	dir := t.TempDir()
	tp := filepath.Join(dir, "transcript.jsonl")
	full := filepath.Join(dir, "transcript_full.jsonl")
	lines := strings.Join([]string{
		`{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-28T06:00:00Z","content":"<USER_REQUEST>\nhello world\n</USER_REQUEST>\n<ADDITIONAL_METADATA>ignored</ADDITIONAL_METADATA>"}`,
		`{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-12-28T06:00:01Z","model":"gemini-4-neon","input_tokens":100,"output_tokens":20,"cache_read_tokens":50,"thinking":"plan","content":"done","tool_calls":[{"id":"c1","name":"run_command","args":{"CommandLine":"ls"}}]}`,
		`{"step_index":2,"type":"GENERIC","created_at":"2026-12-28T06:00:02Z","content":"<truncated 100 bytes>","exit_code":0,"truncated_fields":["content"]}`,
	}, "\n") + "\n"
	if err := os.WriteFile(tp, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(`{"step_index":2,"type":"GENERIC","created_at":"2026-12-28T06:00:02Z","content":"full output here","exit_code":0}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, pos, err := ReadRange(tp, 0, 0, 100, 1<<20, true, true)
	if err != nil || pos != int64(len(lines)) || len(got) != 3 {
		t.Fatalf("ReadRange = (%d, %d, %v)", len(got), pos, err)
	}
	if got[0].Items[0].UserText == nil || *got[0].Items[0].UserText != "hello world" {
		t.Fatalf("user item = %+v", got[0].Items)
	}
	if len(got[1].Usage) != 1 || got[1].Usage[0].Input != 100 || got[1].Usage[0].CacheRead != 50 {
		t.Fatalf("usage = %+v", got[1].Usage)
	}
	if len(got[1].Items) != 3 || got[1].Items[2].ToolCall.Kind != rpc.ToolKindExecute {
		t.Fatalf("planner items = %+v", got[1].Items)
	}
	if got[2].Items[0].ToolResult == nil || got[2].Items[0].ToolResult.Output != "full output here" {
		t.Fatalf("full fallback item = %+v", got[2].Items)
	}
	if got[2].Items[0].ToolResult.CallID != "c1" {
		t.Fatalf("expected paired CallID c1, got %q", got[2].Items[0].ToolResult.CallID)
	}
}

func TestTranscriptToolRenderingRealAGYFormat(t *testing.T) {
	dir := t.TempDir()
	tp := filepath.Join(dir, "transcript.jsonl")
	rawLines := []string{
		`{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-28T06:00:00Z","content":"<USER_REQUEST>\nedit and run\n</USER_REQUEST>"}`,
		// Real AGY format: no tool_call id, double-JSON-encoded args.
		`{"step_index":1,"type":"PLANNER_RESPONSE","created_at":"2026-12-28T06:00:01Z","tool_calls":[{"name":"write_file","args":{"Path":"\"/tmp/demo/hello.txt\"","Content":"\"line1\\nline2\\n\""}},{"name":"edit_file","args":{"Path":"\"/tmp/demo/hello.txt\"","Target":"\"line2\"","Replacement":"\"line2-updated\""}},{"name":"run_command","args":{"CommandLine":"\"cat /tmp/demo/hello.txt\"","WaitMsBeforeAsync":"5000","toolSummary":"\"Read hello.txt\""}},{"name":"call_mcp_tool","args":{"ServerName":"\"vandra_cd0ec44e\"","ToolName":"\"file_show\"","Arguments":"{\"path\":\"/tmp/demo/hello.txt\"}"}}]}`,
		`{"step_index":2,"type":"GENERIC","created_at":"2026-12-28T06:00:02Z","status":"DONE","content":"Created At: 2026-12-28T14:00:02+08:00\nCompleted At: 2026-12-28T14:00:02+08:00\nCreated file."}`,
		`{"step_index":3,"type":"GENERIC","created_at":"2026-12-28T06:00:03Z","status":"DONE","content":"Created At: 2026-12-28T14:00:03+08:00\nCompleted At: 2026-12-28T14:00:03+08:00\nApplied 1 edit."}`,
		`{"step_index":4,"type":"GENERIC","created_at":"2026-12-28T06:00:04Z","status":"DONE","exit_code":0,"content":"Created At: 2026-12-28T14:00:04+08:00\nCompleted At: 2026-12-28T14:00:04+08:00\nline1\nline2-updated\n"}`,
		`{"step_index":5,"type":"GENERIC","created_at":"2026-12-28T06:00:05Z","status":"ERROR","exit_code":1,"content":"Created At: 2026-12-28T14:00:05+08:00\nCompleted At: 2026-12-28T14:00:05+08:00\nnot found"}`,
	}
	content := strings.Join(rawLines, "\n") + "\n"
	if err := os.WriteFile(tp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	got, _, err := ReadRange(tp, 0, 0, 100, 1<<20, true, false)
	if err != nil || len(got) != len(rawLines) {
		t.Fatalf("ReadRange = (%d, %v)", len(got), err)
	}

	// Verify all 4 tool calls on step 1.
	calls := got[1].Items
	if len(calls) != 4 {
		t.Fatalf("got %d tool calls, want 4", len(calls))
	}
	// 1) write_file: clean unquoted path + ADD FileChange with content.
	w := calls[0].ToolCall
	if w.CallID != "agy:1:0" || w.Title != "/tmp/demo/hello.txt" || w.Kind != rpc.ToolKindEdit {
		t.Fatalf("write_file call = %+v", w)
	}
	if len(w.Changes) != 1 || w.Changes[0].Kind != rpc.FileChangeKindAdd || w.Changes[0].Path != "/tmp/demo/hello.txt" || w.Changes[0].Diff != "line1\nline2\n" {
		t.Fatalf("write_file changes = %+v", w.Changes)
	}
	// 2) edit_file: UPDATE FileChange with unified diff hunk.
	e := calls[1].ToolCall
	if e.CallID != "agy:1:1" || e.Title != "/tmp/demo/hello.txt" || len(e.Changes) != 1 || e.Changes[0].Kind != rpc.FileChangeKindUpdate {
		t.Fatalf("edit_file call = %+v", e)
	}
	if !strings.Contains(e.Changes[0].Diff, "-line2\n+line2-updated\n") {
		t.Fatalf("edit_file diff = %q", e.Changes[0].Diff)
	}
	// 3) run_command: Title is actual CommandLine, not toolSummary; Input is cleanly decoded JSON.
	cmd := calls[2].ToolCall
	if cmd.CallID != "agy:1:2" || cmd.Title != "cat /tmp/demo/hello.txt" || cmd.Kind != rpc.ToolKindExecute {
		t.Fatalf("run_command call = %+v", cmd)
	}
	if strings.Contains(cmd.Input, `\"cat`) {
		t.Fatalf("run_command input still double-encoded: %s", cmd.Input)
	}
	// 4) call_mcp_tool on vandra_* server: mapped to NodeTool with unwrapped Arguments.
	mcp := calls[3].ToolCall
	if mcp.CallID != "agy:1:3" || mcp.NodeTool != "file_show" || mcp.Title != "file_show" || mcp.Input != `{"path":"/tmp/demo/hello.txt"}` {
		t.Fatalf("vandra mcp call = %+v", mcp)
	}

	// Verify 1-to-1 sequential pairing & cleaned output headers on GENERIC steps.
	for i := 0; i < 4; i++ {
		res := got[2+i].Items[0].ToolResult
		wantID := "agy:1:" + string(rune('0'+i))
		if res == nil || res.CallID != wantID {
			t.Fatalf("result %d = %+v, want CallID %s", i, res, wantID)
		}
		if strings.Contains(res.Output, "Created At:") {
			t.Fatalf("result %d still has timestamp header: %q", i, res.Output)
		}
	}
	if got[4].Items[0].ToolResult.Output != "line1\nline2-updated\n" || got[4].Items[0].ToolResult.Error {
		t.Fatalf("cmd result = %+v", got[4].Items[0].ToolResult)
	}
	if !got[5].Items[0].ToolResult.Error || got[5].Items[0].ToolResult.Output != "not found" {
		t.Fatalf("err result = %+v", got[5].Items[0].ToolResult)
	}

	// Verify mid-file ReadRange still pairs GENERIC results to step 1's CallIDs!
	midOffset := int64(len(rawLines[0]) + 1 + len(rawLines[1]) + 1 + len(rawLines[2]) + 1)
	tail, _, err := ReadRange(tp, midOffset, 0, 100, 1<<20, true, false)
	if err != nil || len(tail) != 3 {
		t.Fatalf("mid-file ReadRange = (%d, %v)", len(tail), err)
	}
	if tail[0].Items[0].ToolResult.CallID != "agy:1:1" || tail[1].Items[0].ToolResult.CallID != "agy:1:2" || tail[2].Items[0].ToolResult.CallID != "agy:1:3" {
		t.Fatalf("mid-file paired IDs = %q, %q, %q", tail[0].Items[0].ToolResult.CallID, tail[1].Items[0].ToolResult.CallID, tail[2].Items[0].ToolResult.CallID)
	}

	// Verify protobuf encoding includes FileChange without error.
	if enc := rpc.EncodeLinesRead(got); len(enc) == 0 {
		t.Fatal("EncodeLinesRead returned empty bytes")
	}
}

func TestAnalyzeScreenStatesAndApprovalDialog(t *testing.T) {
	idle := "\n────────────────────────────────────────\n> \n────────────────────────────────────────\n? for shortcuts\n"
	if s := AnalyzeScreen(idle); !s.Idle || s.Busy || s.Dialog != nil {
		t.Fatalf("idle = %+v", s)
	}
	busy := "\nWorking...\nesc to cancel\n"
	if s := AnalyzeScreen(busy); !s.Busy || s.Idle {
		t.Fatalf("busy = %+v", s)
	}
	dialog := strings.Join([]string{
		"Create file",
		"/tmp/out.txt  +1",
		"Allow creation of this file?",
		"> 1. Yes, allow creation",
		"  2. Yes, and always allow",
		"  3. No, deny creation",
		"  ↑/↓ Navigate · enter Confirm",
	}, "\n")
	s := AnalyzeScreen(dialog)
	if s.Dialog == nil || s.Dialog.Title != "Allow creation of this file?" || len(s.Dialog.Options) != 3 {
		t.Fatalf("dialog = %+v", s.Dialog)
	}

	trust := strings.Join([]string{
		"Accessing workspace:",
		"/tmp/project",
		"Do you trust the contents of this project?",
		"Antigravity CLI requires permission to read, edit, and execute files here.",
		"> Yes, I trust this folder",
		"  No, exit",
		"↑/↓ Navigate · enter Confirm",
	}, "\n")
	ts := AnalyzeScreen(trust)
	if ts.Dialog == nil || !ts.Dialog.IsTrustPrompt || len(ts.Dialog.Options) != 2 || ts.Dialog.SelectedIndex != 0 {
		t.Fatalf("trust dialog = %+v", ts.Dialog)
	}

	kinds := classifyDialogOptions(s.Dialog.Options)
	if kinds[0] != "OPTION_KIND_ALLOW_ONCE" || kinds[1] != "" || kinds[2] != "OPTION_KIND_REJECT" {
		t.Fatalf("option kinds = %v, want [ALLOW_ONCE '' REJECT]", kinds)
	}

	argvBypass := strings.Join(buildAgyArgv("agy", "/tmp/a.log", sessionRef{Permission: "bypass", Model: "gemini-4-neon", Effort: "high"}), " ")
	if !strings.Contains(argvBypass, "--dangerously-skip-permissions") || strings.Contains(argvBypass, "--mode ") {
		t.Fatalf("bypass argv = %q", argvBypass)
	}
	argvDefault := strings.Join(buildAgyArgv("agy", "/tmp/a.log", sessionRef{Permission: "default"}), " ")
	if !strings.Contains(argvDefault, "--mode plan") || strings.Contains(argvDefault, "--dangerously-skip-permissions") {
		t.Fatalf("default argv = %q", argvDefault)
	}
	argvPlan := strings.Join(buildAgyArgv("agy", "/tmp/a.log", sessionRef{Permission: "plan"}), " ")
	if !strings.Contains(argvPlan, "--mode plan") {
		t.Fatalf("plan argv = %q", argvPlan)
	}
}

func TestPluginTerminalStreamEndToEnd(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "hc-test-*")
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
	var putFiles []string
	var killed bool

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
				writeJSON := func(res any) {
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
					_, _ = conn.Write(append(b, '\n'))
				}
				switch req.Method {
				case "terminal.list":
					writeJSON(map[string]any{"terminals": []any{}})
				case "terminal.run":
					writeJSON(map[string]any{"address": "t1", "pid": 999, "cols": 80, "rows": 24, "state": "live"})
				case "terminal.put":
					mu.Lock()
					putFiles = append(putFiles, req.Params["name"].(string))
					mu.Unlock()
					writeJSON(map[string]any{"path": "/tmp/herdr/t1/" + req.Params["name"].(string)})
				case "terminal.kill":
					mu.Lock()
					killed = true
					mu.Unlock()
					writeJSON(map[string]any{})
				case "hello":
					writeJSON(map[string]any{"framed": true, "features": []string{"size_control", "automatic_input", "resize_notifications"}})
					var hdr [herdr.FrameHeader]byte
					if _, err := io.ReadFull(br, hdr[:]); err != nil {
						return
					}
					n := binary.LittleEndian.Uint32(hdr[5:9])
					payload := make([]byte, n)
					if _, err := io.ReadFull(br, payload); err != nil {
						return
					}
					_ = json.Unmarshal(payload, &req)
					attachRes, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result": map[string]any{
							"channel":         5,
							"automatic_input": true,
							"size_control":    true,
							"terminal":        map[string]any{"address": "t1", "cols": 80, "rows": 24, "state": "live"},
						},
					})
					_, _ = conn.Write(herdr.EncodeFrame(0, herdr.FrameData, attachRes))
					var sz [5]byte
					binary.LittleEndian.PutUint16(sz[0:2], 80)
					binary.LittleEndian.PutUint16(sz[2:4], 24)
					sz[4] = 1
					_, _ = conn.Write(herdr.EncodeFrame(5, herdr.FrameSizeControl, sz[:]))
					_, _ = conn.Write(herdr.EncodeFrame(5, herdr.FrameData, []byte("agy ready")))
					for {
						if _, err := io.ReadFull(br, hdr[:]); err != nil {
							return
						}
						fn := binary.LittleEndian.Uint32(hdr[5:9])
						fp := make([]byte, fn)
						if fn > 0 {
							if _, err := io.ReadFull(br, fp); err != nil {
								return
							}
						}
						if hdr[4] == herdr.FrameClose {
							return
						}
						if hdr[4] == herdr.FrameData && strings.Contains(string(fp), "shot.png") {
							_, _ = conn.Write(herdr.EncodeFrame(5, herdr.FrameData, append([]byte("pasted:"), fp...)))
						}
					}
				}
			}(c)
		}
	}()

	// Wire fake Vandra Node <-> Plugin over io.Pipe.
	n2pR, n2pW := io.Pipe()
	p2nR, p2nW := io.Pipe()
	p := New(herdr.NewClient(sock, ""), "")
	p.appDataDir = t.TempDir()
	defer p.Close()
	srv := rpc.NewConn(n2pR, p2nW, p.Handle)
	p.AttachConn(srv)
	go func() { _ = srv.Run() }()

	termOuts := make(chan map[string]any, 16)
	node := rpc.NewConn(p2nR, n2pW, func(_ context.Context, _ int64, method string, params json.RawMessage) (any, error) {
		if method == "output/terminal" {
			var m map[string]any
			_ = json.Unmarshal(params, &m)
			termOuts <- m
			return rpc.Empty{}, nil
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

	// Create dummy executable so initialize succeeds without touching real agy.
	fakeAgy := filepath.Join(t.TempDir(), "agy")
	if err := os.WriteFile(fakeAgy, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	var initOut map[string]any
	if err := node.Call(ctx, "initialize", map[string]any{
		"protocol": 3,
		"dir":      t.TempDir(),
		"program":  fakeAgy,
	}, &initOut); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	attachCtx, detach := context.WithCancel(ctx)
	attachDone := make(chan error, 1)
	go func() {
		attachDone <- node.Call(attachCtx, "terminal-attach", map[string]any{
			"out":     "1",
			"session": map[string]any{"id": "s1", "cwd": t.TempDir()},
			"cols":    80,
			"rows":    24,
			"history": 1500,
		}, nil)
	}()

	first := <-termOuts
	if first["cols"].(float64) != 80 || first["leader"] != true {
		t.Fatalf("first size event = %+v", first)
	}
	second := <-termOuts
	raw, _ := base64.StdEncoding.DecodeString(second["data"].(string))
	if string(raw) != "agy ready" || second["restart"] != true {
		t.Fatalf("second data event = %q %+v", raw, second)
	}

	// Put a screenshot file via terminal-put and verify bracketed paste into PTY.
	shotPath := filepath.Join(t.TempDir(), "shot.png")
	if err := os.WriteFile(shotPath, []byte("png-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := node.Call(ctx, "terminal-put", map[string]any{
		"out":       "1",
		"path":      shotPath,
		"name":      "shot.png",
		"mediaType": "image/png",
		"size":      8,
	}, nil); err != nil {
		t.Fatalf("terminal-put: %v", err)
	}
	pastedEv := <-termOuts
	pastedRaw, _ := base64.StdEncoding.DecodeString(pastedEv["data"].(string))
	if !strings.Contains(string(pastedRaw), "/tmp/herdr/t1/shot.png") {
		t.Fatalf("expected pasted landed path, got %q", pastedRaw)
	}

	if err := node.Call(ctx, "terminal-stop", map[string]any{"out": "1"}, nil); err != nil {
		t.Fatalf("terminal-stop: %v", err)
	}
	detach()
	<-attachDone

	mu.Lock()
	defer mu.Unlock()
	if !killed || len(putFiles) != 1 || putFiles[0] != "shot.png" {
		t.Fatalf("killed=%v putFiles=%v", killed, putFiles)
	}
}
