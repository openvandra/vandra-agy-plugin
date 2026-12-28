package herdr

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestClientPlainAndFramedAttach(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "hc-cli-*")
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
	var gotAuto, gotHuman []byte
	var gotFocus []byte
	var gotFacts map[string]any
	var gotResize [2]uint16

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				line, err := readLine(br)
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
				switch req.Method {
				case "terminal.run":
					reply, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result":  map[string]any{"address": "t1", "pid": 4242, "cols": 100, "rows": 30, "state": "live"},
					})
					_, _ = c.Write(append(reply, '\n'))
				case "terminal.put":
					reply, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result":  map[string]any{"path": "/tmp/t1/shot.png"},
					})
					_, _ = c.Write(append(reply, '\n'))
				case "hello":
					reply, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result": map[string]any{
							"framed":   true,
							"features": []string{"size_control", "automatic_input", "resize_notifications"},
						},
					})
					_, _ = c.Write(append(reply, '\n'))
					ch, kind, payload, err := readFrame(br)
					if err != nil || ch != 0 || kind != FrameData {
						return
					}
					_ = json.Unmarshal(payload, &req)
					attachReply, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result": map[string]any{
							"channel":              7,
							"automatic_input":      true,
							"size_control":         true,
							"resize_notifications": true,
							"terminal":             map[string]any{"address": "t1", "cols": 100, "rows": 30, "state": "live"},
						},
					})
					_, _ = c.Write(EncodeFrame(0, FrameData, attachReply))
					var sz [5]byte
					binary.LittleEndian.PutUint16(sz[0:2], 100)
					binary.LittleEndian.PutUint16(sz[2:4], 30)
					sz[4] = 1
					_, _ = c.Write(EncodeFrame(7, FrameSizeControl, sz[:]))
					_, _ = c.Write(EncodeFrame(7, FrameData, []byte("hello\x1b[?9001l world")))

					for {
						fch, fkind, fp, err := readFrame(br)
						if err != nil || fch != 7 {
							return
						}
						mu.Lock()
						switch fkind {
						case FrameAutomaticInput:
							gotAuto = append(gotAuto, fp...)
						case FrameData:
							gotHuman = append(gotHuman, fp...)
						case FrameFocus:
							gotFocus = append(gotFocus, fp...)
						case FrameFacts:
							_ = json.Unmarshal(fp, &gotFacts)
						case FrameResize:
							gotResize = [2]uint16{binary.LittleEndian.Uint16(fp[0:2]), binary.LittleEndian.Uint16(fp[2:4])}
						case FrameClose:
							mu.Unlock()
							return
						}
						mu.Unlock()
						if fkind == FrameData {
							_, _ = c.Write(EncodeFrame(7, FrameClose, []byte(`{"reason":"signaled","signal":15}`)))
						}
					}
				}
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cli := NewClient(sock, "")

	term, err := cli.Run(ctx, RunOptions{Argv: []string{"agy"}, Cols: 100, Rows: 30})
	if err != nil || term.Address != "t1" || term.PID != 4242 {
		t.Fatalf("Run = (%+v, %v)", term, err)
	}
	landed, err := cli.Put(ctx, "t1", "shot.png", []byte("png"))
	if err != nil || landed != "/tmp/t1/shot.png" {
		t.Fatalf("Put = (%q, %v)", landed, err)
	}

	stream, err := cli.Attach(ctx, "t1", AttachOptions{
		Cols:    100,
		Rows:    30,
		History: 1500,
		Display: Display{FG: "#ffffff", BG: "#000000", Cursor: "#ffffff", Cell: &[2]int{8, 16}},
	})
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	defer func() { _ = stream.Close() }()

	events := make(chan StreamEvent, 8)
	done := make(chan error, 1)
	go func() {
		done <- stream.ReadLoop(ctx, func(ev StreamEvent) error {
			events <- ev
			return nil
		})
	}()

	evSize := <-events
	if !evSize.HasSize || evSize.Cols != 100 || evSize.Rows != 30 || !evSize.Leader {
		t.Fatalf("size event = %+v", evSize)
	}
	evData := <-events
	if string(evData.Data) != "hello world" || !evData.Restart {
		t.Fatalf("data event = %q restart=%v", evData.Data, evData.Restart)
	}

	if err := stream.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	if err := stream.Focus(true); err != nil {
		t.Fatal(err)
	}
	if err := stream.SendFacts(Display{FG: "#111111"}, 120, 40); err != nil {
		t.Fatal(err)
	}
	if err := stream.Write([]byte("\x1b[?1;2c"), true); err != nil {
		t.Fatal(err)
	}
	if err := stream.Write([]byte("hi"), false); err != nil {
		t.Fatal(err)
	}

	evClose := <-events
	if !evClose.Closed || evClose.Reason.Reason != "signaled" || evClose.Reason.Signal == nil || *evClose.Reason.Signal != 15 {
		t.Fatalf("close event = %+v", evClose)
	}
	if err := <-done; err != nil {
		t.Fatalf("ReadLoop err = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if string(gotAuto) != "\x1b[?1;2c" || string(gotHuman) != "hi" || len(gotFocus) != 1 || gotFocus[0] != 1 || gotResize != [2]uint16{120, 40} || gotFacts["fg"] != "#111111" {
		t.Fatalf("server saw auto=%q human=%q focus=%v resize=%v facts=%v", gotAuto, gotHuman, gotFocus, gotResize, gotFacts)
	}
}
