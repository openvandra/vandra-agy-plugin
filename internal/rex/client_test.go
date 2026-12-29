package rex

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
)

func writeFakeRex(t *testing.T, dir, stateDir string) string {
	t.Helper()
	bin := filepath.Join(dir, "fake-rex")
	script := `#!/bin/sh
set -eu
STATE="` + stateDir + `"
mkdir -p "$STATE"
LOG="$STATE/calls.log"
printf '%s\n' "$*" >> "$LOG"

# Strip optional global --server <val>
if [ "${1:-}" = "--server" ]; then
  shift 2
fi

CMD="${1:-}"
shift || true

case "$CMD" in
  ls)
    if [ -f "$STATE/fail_all" ]; then
      printf 'server unreachable\n' >&2
      exit 1
    fi
    if [ -f "$STATE/bad_json" ]; then
      printf '{"unexpected":true}\n'
      exit 0
    fi
    LABEL=$(cat "$STATE/label" 2>/dev/null || echo "vandra-agy:s1")
    if [ -f "$STATE/live" ]; then
      printf '{"sessions":[{"session_id":"sess-1","label":"%s"}]}\n' "$LABEL"
    else
      printf '{"sessions":[]}\n'
    fi
    ;;
  new)
    LABEL="${1:-}"
    printf '%s\n' "$LABEL" > "$STATE/label"
    printf '1' > "$STATE/live"
    printf 'hello screen\n' > "$STATE/vt"
    printf '{"session_id":"sess-1","initial_windows":[{"window_id":"win-1","block_ids":["blk-1"]}]}\n'
    ;;
  run)
    printf '1' > "$STATE/live"
    printf 'shared block\n' > "$STATE/vt"
    printf '{"window_id":"win-2","block_ids":["blk-2"]}\n'
    ;;
  block)
    SUB="${1:-}"
    shift || true
    case "$SUB" in
      rename)
        ;;
      ls)
        if [ -f "$STATE/fail_all" ]; then
          printf 'server unreachable\n' >&2
          exit 1
        fi
        if [ -f "$STATE/bad_json" ]; then
          printf '{"unexpected":true}\n'
          exit 0
        fi
        LABEL=$(cat "$STATE/label" 2>/dev/null || echo "vandra-agy:s1")
        if [ -f "$STATE/live" ]; then
          printf '{"blocks":[{"block_id":"blk-1","label":"%s","window_id":"win-1"},{"block_id":"blk-user","label":"vim","window_id":"win-1"}]}\n' "$LABEL"
        else
          printf '{"blocks":[]}\n'
        fi
        ;;
      inspect)
        if [ -f "$STATE/fail_all" ]; then
          printf 'server unreachable\n' >&2
          exit 1
        fi
        LABEL=$(cat "$STATE/label" 2>/dev/null || echo "vandra-agy:s1")
        if [ -f "$STATE/live" ]; then
          printf '{"session_id":"sess-1","block":{"block_id":"blk-1","label":"%s","window_id":"win-1"}}\n' "$LABEL"
        else
          printf 'Error: block target "blk-1" not found\n' >&2
          exit 1
        fi
        ;;
      call)
        # args: -b <blockID> <method> [json]
        if [ "${1:-}" = "-b" ]; then
          BLK="${2:-}"
          shift 2
        fi
        METHOD="${1:-}"
        shift || true
        case "$METHOD" in
          process)
            if [ ! -f "$STATE/live" ]; then
              printf 'Error: block target "blk-1" not found\n' >&2
              exit 1
            fi
            printf '{"last_exit":null,"child":{"pid":7777,"name":"agy","cwd":"/tmp"},"foreground":{"pid":7777,"name":"agy","cwd":"/tmp"}}\n'
            ;;
          program_status)
            if [ -f "$STATE/blocked" ]; then
              printf '{"records":[{"state":"blocked","kind":"permission","app":"antigravity","title":"Fix Rex Title","msg":"Approve bash?","updated_at":"2026-12-29T11:00:00Z"}]}\n'
            else
              printf '{"records":[{"state":"working","app":"antigravity","title":"Fix Rex Title","msg":"Running","updated_at":"2026-12-29T11:00:00Z"}]}\n'
            fi
            ;;
          size)
            printf '{"columns":100,"rows":32}\n'
            ;;
          title)
            printf '{"title":"AGY Window"}\n'
            ;;
          format)
            if [ ! -f "$STATE/live" ]; then
              printf 'Error: block target "blk-1" not found\n' >&2
              exit 1
            fi
            VT=$(cat "$STATE/vt")
            printf '{"content":"%s","eof":true}\n' "$VT"
            ;;
          resize)
            printf 'CALL:-b %s resize %s\n' "${BLK:-}" "${1:-}" >> "$STATE/sent.log"
            printf '{}\n'
            ;;
          *)
            printf '{}\n'
            ;;
        esac
        ;;
      close)
        if [ -f "$STATE/fail_kill" ]; then
          printf 'close refused\n' >&2
          exit 1
        fi
        printf 'CLOSE:%s\n' "$*" >> "$STATE/sent.log"
        rm -f "$STATE/live"
        ;;
    esac
    ;;
  capture)
    if [ ! -f "$STATE/live" ]; then
      exit 1
    fi
    cat "$STATE/vt"
    ;;
  send)
    BODY=$(cat)
    printf 'SEND:%s\n' "$BODY" >> "$STATE/sent.log"
    printf 'updated:%s' "$BODY" > "$STATE/vt"
    ;;
  send-key)
    printf 'KEYS:%s\n' "$*" >> "$STATE/sent.log"
    ;;
  kill)
    if [ -f "$STATE/fail_kill" ]; then
      printf 'kill refused\n' >&2
      exit 1
    fi
    rm -f "$STATE/live"
    ;;
  events)
    printf '{"type":"session_event","payload":{"event":{"type":"program_status_changed"}}}\n'
    exec sleep 5
    ;;
  *)
    exit 1
    ;;
esac
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestRexClientEndToEndAndAttachStream(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake rex test runs on unix")
	}
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	putDir := filepath.Join(tmp, "puts")
	fakeRex := writeFakeRex(t, tmp, stateDir)

	c := NewClient(Options{
		Binary: fakeRex,
		Server: "unix:///tmp/test-rex.sock",
		PutDir: putDir,
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// 1. Run starts a dedicated Rex session with encoded Vandra label and env vars.
	term, err := c.Run(ctx, herdr.RunOptions{
		Argv:   []string{"agy", "--mode", "accept-edits"},
		Cwd:    tmp,
		Env:    map[string]string{"AGY_CLI_OSC7501": "on", "HOME": "/tmp/iso"},
		Labels: map[string]string{"vandra_agent": "agy", "vandra_session": "s1", "vandra_account": "acctA"},
		Cols:   100,
		Rows:   32,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if term.Address != "blk-1" || term.PID != 7777 || term.State != "live" {
		t.Fatalf("Run term = %+v", term)
	}

	// 2. List rediscovers labels and OSC 7501 program_status.
	list, err := c.List(ctx, false, map[string]string{"vandra_agent": "agy", "vandra_session": "s1", "vandra_account": "acctA"})
	if err != nil || len(list) != 1 {
		t.Fatalf("List = (%+v, %v)", list, err)
	}
	if list[0].Status == nil || list[0].Status.State != "working" || list[0].Status.Title != "Fix Rex Title" {
		t.Fatalf("List status = %+v", list[0].Status)
	}

	// 3. Get decodes blocked permission OSC 7501 status via `block call program_status`.
	if err := os.WriteFile(filepath.Join(stateDir, "blocked"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := c.Get(ctx, "blk-1")
	if err != nil || got.Status == nil || got.Status.State != "blocked" || got.Status.Kind != "permission" || got.Status.Msg != "Approve bash?" {
		t.Fatalf("Get = (%+v, %v)", got, err)
	}

	// 4. Read, blocked Send guard vs SendForce, Keys, and Put.
	screen, err := c.Read(ctx, "blk-1", 0)
	if err != nil || !strings.Contains(screen, "hello screen") {
		t.Fatalf("Read = (%q, %v)", screen, err)
	}
	// Send must reject while OSC 7501 status is blocked; SendForce bypasses the guard.
	if err := c.Send(ctx, "blk-1", "1"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected Send blocked error while blocked, got %v", err)
	}
	if err := c.SendForce(ctx, "blk-1", "forced-while-blocked"); err != nil {
		t.Fatalf("SendForce while blocked: %v", err)
	}
	_ = os.Remove(filepath.Join(stateDir, "blocked"))
	if err := c.Send(ctx, "blk-1", "hi from vandra"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if err := c.Keys(ctx, "blk-1", "shift+tab", "enter"); err != nil {
		t.Fatalf("Keys: %v", err)
	}
	landed, err := c.Put(ctx, "blk-1", "../shot.png", []byte("PNGDATA"))
	if err != nil || filepath.Base(landed) != "shot.png" {
		t.Fatalf("Put = (%q, %v)", landed, err)
	}
	if data, err := os.ReadFile(landed); err != nil || string(data) != "PNGDATA" {
		t.Fatalf("Put file = (%q, %v)", string(data), err)
	}
	// Second Put with same filename uses a distinct private staging subdir (no overwrite/collision).
	landed2, err := c.Put(ctx, "blk-1", "shot.png", []byte("PNGDATA2"))
	if err != nil || landed2 == landed {
		t.Fatalf("second Put = (%q, %v), want distinct path from %q", landed2, err, landed)
	}
	if fi, err := os.Stat(filepath.Dir(landed2)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("staging dir perm = (%v, %v), want 0700", fi, err)
	}

	// 5. Attach streams initial VT snapshot, applies initial leader size to Rex,
	// enforces single-leader automatic input & resize, promotes next viewer on close,
	// and emits Closed on Kill.
	stream, err := c.Attach(ctx, "blk-1", herdr.AttachOptions{Cols: 112, Rows: 36})
	if err != nil {
		t.Fatalf("Attach leader: %v", err)
	}
	defer func() { _ = stream.Close() }()
	if gotTerm := stream.Terminal(); gotTerm.Cols != 112 || gotTerm.Rows != 36 {
		t.Fatalf("Attach did not apply initial leader size: %+v", gotTerm)
	}
	if sb, err := os.ReadFile(filepath.Join(stateDir, "sent.log")); err != nil || !strings.Contains(string(sb), `CALL:-b blk-1 resize {"columns":112,"rows":36}`) {
		t.Fatalf("Attach did not resize Rex block to initial leader size: %q (%v)", string(sb), err)
	}

	follower, err := c.Attach(ctx, "blk-1", herdr.AttachOptions{Cols: 100, Rows: 32})
	if err != nil {
		t.Fatalf("Attach follower: %v", err)
	}
	defer func() { _ = follower.Close() }()

	// Follower automatic query reply is dropped; leader's is forwarded.
	if err := follower.Write([]byte("AUTO_FOLLOWER"), true); err != nil {
		t.Fatalf("follower automatic Write: %v", err)
	}
	if err := stream.Write([]byte("AUTO_LEADER"), true); err != nil {
		t.Fatalf("leader automatic Write: %v", err)
	}
	// Resize from leader forwards `rex block call -b blk-1 resize '{"columns":140,"rows":45}'`;
	// follower resize is ignored.
	if err := follower.Resize(80, 24); err != nil {
		t.Fatalf("follower Resize: %v", err)
	}
	if err := stream.Resize(140, 45); err != nil {
		t.Fatalf("leader Resize: %v", err)
	}

	// Leader Resize broadcasts updated dimensions to follower too.
	if fTerm := follower.Terminal(); fTerm.Cols != 140 || fTerm.Rows != 45 {
		t.Fatalf("follower did not receive leader resize broadcast: %+v", fTerm)
	}

	sentBytes, err := os.ReadFile(filepath.Join(stateDir, "sent.log"))
	if err != nil {
		t.Fatalf("read sent.log: %v", err)
	}
	sentLog := string(sentBytes)
	if strings.Contains(sentLog, "AUTO_FOLLOWER") {
		t.Fatalf("non-leader automatic reply was forwarded: %s", sentLog)
	}
	if !strings.Contains(sentLog, "SEND:AUTO_LEADER") {
		t.Fatalf("leader automatic reply missing: %s", sentLog)
	}
	if strings.Contains(sentLog, `"columns":80`) {
		t.Fatalf("non-leader resize was forwarded: %s", sentLog)
	}
	if !strings.Contains(sentLog, `CALL:-b blk-1 resize {"columns":140,"rows":45}`) {
		t.Fatalf("leader resize call missing: %s", sentLog)
	}

	events := make(chan herdr.StreamEvent, 8)
	loopDone := make(chan error, 1)
	go func() {
		loopDone <- stream.ReadLoop(ctx, func(ev herdr.StreamEvent) error {
			events <- ev
			return nil
		})
	}()

	// Initial VT snapshot with Restart=true and Leader=true.
	select {
	case ev := <-events:
		if !ev.Restart || !ev.HasSize || !ev.Leader || ev.Cols != 140 || !strings.Contains(string(ev.Data), "updated:AUTO_LEADER") {
			t.Fatalf("initial event = %+v (data=%q)", ev, string(ev.Data))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for initial VT snapshot")
	}

	// Interactive write triggers refreshed VT snapshot.
	if err := stream.Write([]byte("ping"), false); err != nil {
		t.Fatalf("Write: %v", err)
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-events:
			if strings.Contains(string(ev.Data), "updated:ping") {
				goto killBlock
			}
		case <-deadline:
			t.Fatal("timed out waiting for updated VT frame after Write")
		}
	}

killBlock:
	// Closing leader promotes follower, applies follower's saved geometry (80x24)
	// to Rex, and lets follower's automatic reply forward.
	_ = stream.Close()
	if err := <-loopDone; err != nil {
		t.Fatalf("leader ReadLoop err after detach: %v", err)
	}
	if got := follower.Terminal(); got.Cols != 80 || got.Rows != 24 {
		t.Fatalf("promoted follower geometry = %+v, want 80x24", got)
	}
	if err := follower.Write([]byte("AUTO_PROMOTED"), true); err != nil {
		t.Fatalf("promoted follower automatic Write: %v", err)
	}
	sentBytes, _ = os.ReadFile(filepath.Join(stateDir, "sent.log"))
	if !strings.Contains(string(sentBytes), `CALL:-b blk-1 resize {"columns":80,"rows":24}`) {
		t.Fatalf("promoted follower geometry resize missing: %s", string(sentBytes))
	}
	if !strings.Contains(string(sentBytes), "SEND:AUTO_PROMOTED") {
		t.Fatalf("promoted follower automatic reply missing: %s", string(sentBytes))
	}

	// Watch follower for Closed event on Kill.
	fEvents := make(chan herdr.StreamEvent, 8)
	fDone := make(chan error, 1)
	go func() {
		fDone <- follower.ReadLoop(ctx, func(ev herdr.StreamEvent) error {
			fEvents <- ev
			return nil
		})
	}()
	select {
	case <-fEvents:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for follower initial VT snapshot")
	}

	// Failed Kill must retain metadata and staged Put files so retries succeed
	// and attachments stay accessible while the block is still live.
	if err := os.WriteFile(filepath.Join(stateDir, "fail_kill"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Kill(ctx, "blk-1"); err == nil {
		t.Fatal("expected Kill error when fail_kill is set")
	}
	if _, err := os.Stat(landed); err != nil {
		t.Fatalf("failed Kill prematurely removed staged Put file %q: %v", landed, err)
	}
	_ = os.Remove(filepath.Join(stateDir, "fail_kill"))

	// Kill closes only blk-1 (preserving user-added blk-user pane in the session)
	// and cleans up staged Put files.
	if err := c.Kill(ctx, "blk-1"); err != nil {
		t.Fatalf("Kill retry: %v", err)
	}
	sentBytes, _ = os.ReadFile(filepath.Join(stateDir, "sent.log"))
	if !strings.Contains(string(sentBytes), "CLOSE:blk-1") {
		t.Fatalf("expected Kill to close only blk-1 when session has other blocks, sentLog=%s", string(sentBytes))
	}
	if _, err := os.Stat(landed); !os.IsNotExist(err) {
		t.Fatalf("expected Kill to clean up staged Put file %q", landed)
	}
	// ReadLoop emits Closed=true after block exits.
	deadline = time.After(3 * time.Second)
	for {
		select {
		case ev := <-fEvents:
			if ev.Closed {
				if err := <-fDone; err != nil {
					t.Fatalf("ReadLoop err after close: %v", err)
				}
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for Closed StreamEvent after Kill")
		}
	}
}

func TestRexErrorPropagationAndMalformedJSON(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake rex test runs on unix")
	}
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	fakeRex := writeFakeRex(t, tmp, stateDir)
	c := NewClient(Options{Binary: fakeRex})
	ctx := t.Context()

	// 1. Get propagates error when both inspect and list fail (does not fake "finished").
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "fail_all"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "blk-1"); err == nil {
		t.Fatal("expected Get error when inspect and list both fail, got nil")
	}
	_ = os.Remove(filepath.Join(stateDir, "fail_all"))

	// 2. List returns decode error on unexpected JSON payload.
	if err := os.WriteFile(filepath.Join(stateDir, "bad_json"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(ctx, false, nil); err == nil {
		t.Fatal("expected List error on unexpected JSON payload, got nil")
	}
	if _, err := parseBlocksJSON([]byte("not-json")); err == nil {
		t.Fatal("expected parseBlocksJSON error on malformed JSON")
	}

	// 3. Default Put creates private staging directory inside user cache dir
	// (never world-writable /tmp/vandra-agy-rex-puts) and a restarted Client cleans it up on Kill.
	landed, err := c.Put(ctx, "blk-priv", "note.txt", []byte("hi"))
	if err != nil {
		t.Fatalf("default Put: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Dir(landed))
	})
	if strings.Contains(landed, "/tmp/vandra-agy-rex-puts") {
		t.Fatalf("Put used world-writable /tmp path: %q", landed)
	}
	if fi, err := os.Stat(filepath.Dir(landed)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("Put staging dir perm = (%v, %v), want 0700", fi, err)
	}
	// Simulate plugin restart: a brand-new Client with empty in-memory putDirs
	// cleans up blk-priv without touching sibling blk-priv-2!
	sibling, err := c.Put(ctx, "blk-priv-2", "keep.txt", []byte("keep"))
	if err != nil {
		t.Fatalf("sibling Put: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Dir(sibling))
	})
	c2 := NewClient(Options{Binary: fakeRex})
	_ = c2.Kill(ctx, "blk-priv")
	if _, err := os.Stat(landed); !os.IsNotExist(err) {
		t.Fatalf("restarted Client.Kill did not clean up persisted Put file %q", landed)
	}
	if _, err := os.Stat(sibling); err != nil {
		t.Fatalf("Kill(blk-priv) deleted sibling blk-priv-2 attachment %q: %v", sibling, err)
	}
}

func TestEncodeDecodeLabel(t *testing.T) {
	lbl := encodeLabel(map[string]string{"vandra_agent": "agy", "vandra_session": "abc123", "vandra_account": "acct9"}, false)
	got, bypass, ok := decodeLabel(lbl)
	if !ok || bypass || got["vandra_agent"] != "agy" || got["vandra_session"] != "abc123" || got["vandra_account"] != "acct9" {
		t.Fatalf("decodeLabel(%q) = (%+v, %v, %v)", lbl, got, bypass, ok)
	}
	bypassLbl := encodeLabel(map[string]string{"vandra_agent": "agy", "vandra_session": "abc123"}, true)
	got2, bypass2, ok2 := decodeLabel(bypassLbl)
	if !ok2 || !bypass2 || got2["vandra_session"] != "abc123" || got2["vandra_account"] != "" {
		t.Fatalf("decodeLabel(%q) = (%+v, %v, %v)", bypassLbl, got2, bypass2, ok2)
	}
	// Restarted client recovers --dangerously-skip-permissions from label even without in-memory meta.
	c := NewClient(Options{})
	term := c.blockToTerminal(rexBlock{BlockID: "blk-b", Label: bypassLbl})
	if len(term.Argv) < 2 || term.Argv[1] != "--dangerously-skip-permissions" {
		t.Fatalf("expected bypass argv recovered from label, got %+v", term.Argv)
	}
	// User-added pane in a dedicated Rex session must not inherit Vandra labels.
	userPane := c.blockToTerminal(rexBlock{BlockID: "blk-user", Label: "vim", SessionLabel: lbl})
	if len(userPane.Labels) != 0 {
		t.Fatalf("user-added pane inherited Vandra labels: %+v", userPane.Labels)
	}
	// Colons inside session/account IDs round-trip reversibly.
	colonLbl := encodeLabel(map[string]string{"vandra_agent": "agy", "vandra_session": "s:1", "vandra_account": "acct:a"}, true)
	gotColon, bypassColon, okColon := decodeLabel(colonLbl)
	if !okColon || !bypassColon || gotColon["vandra_session"] != "s:1" || gotColon["vandra_account"] != "acct:a" {
		t.Fatalf("colon label round-trip failed: %q -> (%+v, %v, %v)", colonLbl, gotColon, bypassColon, okColon)
	}
	if _, _, ok := decodeLabel("unrelated-session"); ok {
		t.Fatal("unrelated label should not decode")
	}
}
