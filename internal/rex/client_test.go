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
  new)
    LABEL="${1:-}"
    printf '%s\n' "$LABEL" > "$STATE/label"
    printf '1' > "$STATE/live"
    printf 'hello screen\n' > "$STATE/vt"
    printf '{"session_id":"sess-1","block_id":"blk-1","pid":7777}\n'
    ;;
  run)
    printf '1' > "$STATE/live"
    printf 'shared block\n' > "$STATE/vt"
    printf '{"session_id":"shared-sess","block_id":"blk-2","pid":8888}\n'
    ;;
  block)
    SUB="${1:-}"
    shift || true
    case "$SUB" in
      ls)
        LABEL=$(cat "$STATE/label" 2>/dev/null || echo "vandra-agy:s1")
        if [ -f "$STATE/live" ]; then
          printf '[{"id":"blk-1","session_id":"sess-1","label":"%s","state":"live","pid":7777,"cols":100,"rows":32,"program_status":{"state":"working","app":"antigravity","title":"Fix Rex Title","msg":"Running"}}]\n' "$LABEL"
        else
          printf '[]\n'
        fi
        ;;
      inspect)
        LABEL=$(cat "$STATE/label" 2>/dev/null || echo "vandra-agy:s1")
        if [ -f "$STATE/live" ]; then
          printf '{"id":"blk-1","session_id":"sess-1","label":"%s","state":"live","pid":7777,"cols":100,"rows":32,"program_status":{"state":"blocked","kind":"permission","app":"antigravity","title":"Fix Rex Title","msg":"Approve bash?"}}\n' "$LABEL"
        else
          printf '{"id":"blk-1","session_id":"sess-1","label":"%s","state":"exited","exited":true,"exit_code":0}\n' "$LABEL"
        fi
        ;;
      close)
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
    printf 'updated:%s\n' "$BODY" > "$STATE/vt"
    ;;
  send-key)
    printf 'KEYS:%s\n' "$*" >> "$STATE/sent.log"
    ;;
  kill)
    rm -f "$STATE/live"
    ;;
  events)
    printf '{"type":"terminal.program_status_changed"}\n'
    sleep 5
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

	// 3. Get decodes blocked permission OSC 7501 status.
	got, err := c.Get(ctx, "blk-1")
	if err != nil || got.Status == nil || got.Status.State != "blocked" || got.Status.Kind != "permission" || got.Status.Msg != "Approve bash?" {
		t.Fatalf("Get = (%+v, %v)", got, err)
	}

	// 4. Read, Send, Keys, and Put.
	screen, err := c.Read(ctx, "blk-1", 0)
	if err != nil || !strings.Contains(screen, "hello screen") {
		t.Fatalf("Read = (%q, %v)", screen, err)
	}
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

	// 5. Attach streams initial VT snapshot, live updates on Write, and Close on Kill.
	stream, err := c.Attach(ctx, "blk-1", herdr.AttachOptions{Cols: 100, Rows: 32})
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	defer func() { _ = stream.Close() }()

	events := make(chan herdr.StreamEvent, 8)
	loopDone := make(chan error, 1)
	go func() {
		loopDone <- stream.ReadLoop(ctx, func(ev herdr.StreamEvent) error {
			events <- ev
			return nil
		})
	}()

	// Initial VT snapshot with Restart=true.
	select {
	case ev := <-events:
		if !ev.Restart || !ev.HasSize || ev.Cols != 100 || !strings.Contains(string(ev.Data), "updated:hi from vandra") {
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
	if err := c.Kill(ctx, "blk-1"); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	// ReadLoop emits Closed=true after block exits.
	deadline = time.After(3 * time.Second)
	for {
		select {
		case ev := <-events:
			if ev.Closed {
				if err := <-loopDone; err != nil {
					t.Fatalf("ReadLoop err after close: %v", err)
				}
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for Closed StreamEvent after Kill")
		}
	}
}

func TestEncodeDecodeLabel(t *testing.T) {
	lbl := encodeLabel(map[string]string{"vandra_agent": "agy", "vandra_session": "abc123", "vandra_account": "acct9"})
	got, ok := decodeLabel(lbl)
	if !ok || got["vandra_agent"] != "agy" || got["vandra_session"] != "abc123" || got["vandra_account"] != "acct9" {
		t.Fatalf("decodeLabel(%q) = (%+v, %v)", lbl, got, ok)
	}
	if _, ok := decodeLabel("unrelated-session"); ok {
		t.Fatal("unrelated label should not decode")
	}
}
