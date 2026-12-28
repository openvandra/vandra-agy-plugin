package herdr

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// AttachOptions configures a framed terminal.attach stream on herdr-core.
type AttachOptions struct {
	Cols    int
	Rows    int
	History int
	Observe bool
	Resumed bool
	Display Display
}

// StreamEvent is one ordered update received on an AttachStream.
type StreamEvent struct {
	Data    []byte
	Cols    int
	Rows    int
	Leader  bool
	HasSize bool
	Restart bool
	Closed  bool
	Reason  CloseReason
}

// AttachStream is one framed attachment to a live herdr-core terminal.
type AttachStream struct {
	conn           net.Conn
	reader         *bufio.Reader
	channel        uint32
	terminal       Terminal
	observe        bool
	automaticInput bool
	sizeControl    bool

	writeMu  sync.Mutex
	closedMu sync.Mutex
	closed   bool
}

// Terminal returns the terminal snapshot reported by terminal.attach.
func (s *AttachStream) Terminal() Terminal { return s.terminal }

// Attach opens a framed binary stream to terminal, negotiating size_control,
// automatic_input, and resize_notifications with herdr-core.
func (c *Client) Attach(ctx context.Context, terminal string, opts AttachOptions) (*AttachStream, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if deadline, has := ctx.Deadline(); has {
		_ = conn.SetDeadline(deadline)
	}
	br := bufio.NewReaderSize(conn, 64<<10)

	// 1. Plain hello upgrading to framed mode with all supported features.
	helloReq, _ := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      0,
		Method:  "hello",
		Params: map[string]any{
			"framed":     true,
			"generation": 1,
			"features":   []string{"size_control", "automatic_input", "resize_notifications"},
		},
	})
	if _, err := conn.Write(append(helloReq, '\n')); err != nil {
		return nil, err
	}
	helloLine, err := readLine(br)
	if err != nil {
		return nil, err
	}
	var helloResp rpcResponse
	if err := json.Unmarshal(helloLine, &helloResp); err != nil {
		return nil, err
	}
	if err := helloResp.err(); err != nil {
		return nil, err
	}
	var helloRes struct {
		Framed   bool     `json:"framed"`
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(helloResp.Result, &helloRes); err != nil || !helloRes.Framed {
		return nil, errors.New("herdr-core did not accept framed mode")
	}
	hasFeature := func(want string) bool {
		for _, f := range helloRes.Features {
			if f == want {
				return true
			}
		}
		return false
	}

	// 2. Send terminal.attach on framed channel 0.
	cols, rows := opts.Cols, opts.Rows
	if cols <= 0 || rows <= 0 {
		cols, rows = 80, 24
	}
	attachParams := map[string]any{
		"terminal":             terminal,
		"cols":                 cols,
		"rows":                 rows,
		"history":              opts.History,
		"observe":              opts.Observe,
		"resumed":              opts.Resumed,
		"size_control":         hasFeature("size_control"),
		"resize_notifications": opts.Observe && hasFeature("resize_notifications"),
	}
	if opts.Display != (Display{}) {
		attachParams["display"] = opts.Display
	}
	attachReq, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "terminal.attach",
		Params:  attachParams,
	})
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(EncodeFrame(0, FrameData, attachReq)); err != nil {
		return nil, err
	}

	// 3. Read channel 0 reply.
	for {
		ch, kind, payload, err := readFrame(br)
		if err != nil {
			return nil, err
		}
		if ch != 0 || kind != FrameData {
			continue
		}
		var resp rpcResponse
		if err := json.Unmarshal(payload, &resp); err != nil {
			return nil, err
		}
		if resp.ID != 1 {
			continue
		}
		if err := resp.err(); err != nil {
			return nil, err
		}
		var res struct {
			Channel        uint32   `json:"channel"`
			Terminal       Terminal `json:"terminal"`
			AutomaticInput bool     `json:"automatic_input"`
			SizeControl    bool     `json:"size_control"`
		}
		if err := json.Unmarshal(resp.Result, &res); err != nil || res.Channel == 0 {
			return nil, errors.New("herdr-core returned no attach channel")
		}
		_ = conn.SetDeadline(time.Time{})
		ok = true
		return &AttachStream{
			conn:           conn,
			reader:         br,
			channel:        res.Channel,
			terminal:       res.Terminal,
			observe:        opts.Observe,
			automaticInput: hasFeature("automatic_input") && res.AutomaticInput,
			sizeControl:    hasFeature("size_control") && res.SizeControl,
		}, nil
	}
}

func readFrame(r io.Reader) (channel uint32, kind byte, payload []byte, err error) {
	var hdr [FrameHeader]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	channel = binary.LittleEndian.Uint32(hdr[0:4])
	kind = hdr[4]
	n := binary.LittleEndian.Uint32(hdr[5:9])
	if n > MaxPayload {
		return 0, 0, nil, fmt.Errorf("herdr-core frame of %d bytes exceeds limit", n)
	}
	if n == 0 {
		return channel, kind, nil, nil
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, 0, nil, err
	}
	return channel, kind, payload, nil
}

// ReadLoop pumps ordered stream events until ctx cancels, the stream closes,
// or deliver returns an error. Credit is returned automatically after deliver.
func (s *AttachStream) ReadLoop(ctx context.Context, deliver func(StreamEvent) error) error {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = s.Close()
	})
	defer stopCancel()

	var pendingSize *StreamEvent
	firstData := true
	credited := 0

	for {
		ch, kind, payload, err := readFrame(s.reader)
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if ch != s.channel {
			continue
		}
		switch kind {
		case FrameSizeControl:
			if len(payload) >= 5 {
				ev := StreamEvent{
					Cols:    int(binary.LittleEndian.Uint16(payload[0:2])),
					Rows:    int(binary.LittleEndian.Uint16(payload[2:4])),
					Leader:  payload[4]&1 != 0,
					HasSize: true,
				}
				if err := deliver(ev); err != nil {
					return err
				}
				pendingSize = nil
			}
		case FrameResize:
			if len(payload) >= 4 {
				ev := StreamEvent{
					Cols:    int(binary.LittleEndian.Uint16(payload[0:2])),
					Rows:    int(binary.LittleEndian.Uint16(payload[2:4])),
					HasSize: true,
				}
				pendingSize = &ev
			}
		case FrameData:
			clean := stripWin32InputMode(payload)
			ev := StreamEvent{
				Data:    clean,
				Restart: firstData,
			}
			firstData = false
			if pendingSize != nil {
				ev.Cols = pendingSize.Cols
				ev.Rows = pendingSize.Rows
				ev.Leader = pendingSize.Leader
				ev.HasSize = true
				pendingSize = nil
			}
			if err := deliver(ev); err != nil {
				return err
			}
			credited += len(payload)
			if credited >= CreditThreshold || len(payload) > 0 {
				if err := s.sendCredit(uint32(credited)); err != nil {
					if ctx.Err() != nil {
						return context.Cause(ctx)
					}
					return err
				}
				credited = 0
			}
		case FrameClose:
			var reason CloseReason
			if len(payload) > 0 {
				_ = json.Unmarshal(payload, &reason)
			}
			return deliver(StreamEvent{Closed: true, Reason: reason})
		}
	}
}

func (s *AttachStream) writeFrame(kind byte, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.conn.Write(EncodeFrame(s.channel, kind, payload))
	return err
}

func (s *AttachStream) sendCredit(n uint32) error {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], n)
	return s.writeFrame(FrameCredit, b[:])
}

// Write sends input bytes (using AUTOMATIC_INPUT when automatic && negotiated).
func (s *AttachStream) Write(data []byte, automatic bool) error {
	if s.observe {
		return errors.New("cannot write in observe mode")
	}
	if len(data) == 0 {
		return nil
	}
	kind := FrameData
	if automatic && s.automaticInput {
		kind = FrameAutomaticInput
	}
	return s.writeFrame(kind, data)
}

// Resize sends a RESIZE frame claiming size control.
func (s *AttachStream) Resize(cols, rows int) error {
	if s.observe {
		return errors.New("cannot resize in observe mode")
	}
	var b [4]byte
	binary.LittleEndian.PutUint16(b[0:2], uint16(cols))
	binary.LittleEndian.PutUint16(b[2:4], uint16(rows))
	return s.writeFrame(FrameResize, b[:])
}

// Focus sends a FOCUS frame (1 gained, 0 lost).
func (s *AttachStream) Focus(focused bool) error {
	if s.observe {
		return errors.New("cannot focus in observe mode")
	}
	v := byte(0)
	if focused {
		v = 1
	}
	return s.writeFrame(FrameFocus, []byte{v})
}

// SendFacts sends a FACTS frame with updated Display and optional preferred grid.
func (s *AttachStream) SendFacts(d Display, cols, rows int) error {
	if s.observe {
		return errors.New("cannot send facts in observe mode")
	}
	m := map[string]any{}
	if d.FG != "" {
		m["fg"] = d.FG
	}
	if d.BG != "" {
		m["bg"] = d.BG
	}
	if d.Cursor != "" {
		m["cursor"] = d.Cursor
	}
	if d.Cell != nil {
		m["cell"] = d.Cell
	}
	if cols > 0 && rows > 0 {
		m["size"] = map[string]int{"cols": cols, "rows": rows}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return s.writeFrame(FrameFacts, b)
}

// Close detaches cleanly by sending an empty CLOSE frame and closing the socket.
func (s *AttachStream) Close() error {
	s.closedMu.Lock()
	if s.closed {
		s.closedMu.Unlock()
		return nil
	}
	s.closed = true
	s.closedMu.Unlock()
	_ = s.writeFrame(FrameClose, nil)
	return s.conn.Close()
}

var (
	win32On  = []byte("\x1b[?9001h")
	win32Off = []byte("\x1b[?9001l")
)

// stripWin32InputMode removes herdr-core's ConPTY win32-input-mode marker
// before forwarding bytes to xterm.js (matching herdr-core/src/attach.rs).
func stripWin32InputMode(b []byte) []byte {
	if !bytes.Contains(b, win32On) && !bytes.Contains(b, win32Off) {
		return b
	}
	out := bytes.ReplaceAll(b, win32On, nil)
	return bytes.ReplaceAll(out, win32Off, nil)
}
