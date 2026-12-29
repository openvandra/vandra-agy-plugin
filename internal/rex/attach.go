package rex

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"sync"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
)

const attachPollInterval = 120 * time.Millisecond

// AttachStream bridges a live Rex terminal block to Vandra's terminal_stream
// using `rex capture --format=vt`, `rex events --json`, `rex send`, and
// `rex block call resize`.
type AttachStream struct {
	client    *Client
	blockID   string
	sessionID string
	observe   bool

	mu       sync.Mutex
	term     herdr.Terminal
	closed   bool
	wakeCh   chan struct{}
	closeCh  chan struct{}
	closeRun sync.Once
}

// Attach opens a live stream onto a Rex terminal block.
func (c *Client) Attach(ctx context.Context, terminal string, opts herdr.AttachOptions) (*AttachStream, error) {
	info, err := c.Get(ctx, terminal)
	if err != nil {
		return nil, err
	}
	if info.Cols <= 0 || info.Rows <= 0 {
		if opts.Cols > 0 && opts.Rows > 0 {
			info.Cols, info.Rows = opts.Cols, opts.Rows
		} else {
			info.Cols, info.Rows = 120, 40
		}
	}

	s := &AttachStream{
		client:  c,
		blockID: terminal,
		observe: opts.Observe,
		term:    info,
		wakeCh:  make(chan struct{}, 1),
		closeCh: make(chan struct{}),
	}

	c.mu.Lock()
	if m := c.meta[terminal]; m != nil {
		s.sessionID = m.sessionID
	}
	becameLeader := false
	if !opts.Observe {
		c.leaders[terminal] = append(c.leaders[terminal], s)
		becameLeader = len(c.leaders[terminal]) == 1
	}
	c.mu.Unlock()

	// Apply the leader's requested dimensions to Rex on attach so the PTY opens
	// at the viewer's size rather than Rex's default geometry.
	if becameLeader && opts.Cols > 0 && opts.Rows > 0 && (opts.Cols != info.Cols || opts.Rows != info.Rows) {
		if c.resizeBlock(ctx, terminal, opts.Cols, opts.Rows, nil) == nil {
			s.mu.Lock()
			s.term.Cols = opts.Cols
			s.term.Rows = opts.Rows
			s.mu.Unlock()
			c.mu.Lock()
			if m := c.meta[terminal]; m != nil {
				m.cols = opts.Cols
				m.rows = opts.Rows
			}
			c.mu.Unlock()
		}
	}

	return s, nil
}

// isLeader reports whether this viewer is the single controlling viewer for its
// block. Only the leader forwards automatic terminal query replies and resize
// requests to Rex so multiple attached viewers never duplicate replies.
func (s *AttachStream) isLeader() bool {
	if s.observe {
		return false
	}
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	list := s.client.leaders[s.blockID]
	return len(list) > 0 && list[0] == s
}

func (s *AttachStream) triggerWake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// Terminal returns the latest known terminal metadata.
func (s *AttachStream) Terminal() herdr.Terminal {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.term
}

// ReadLoop streams VT screen snapshots on change and notifies on block exit.
func (s *AttachStream) ReadLoop(ctx context.Context, onEvent func(herdr.StreamEvent) error) error {
	// Best-effort live event watcher for instant wakeups on Rex status/exit events.
	evCtx, evCancel := context.WithCancel(ctx)
	defer evCancel()
	if s.sessionID != "" {
		go s.watchEvents(evCtx, s.triggerWake)
	}

	var lastVT []byte
	first := true
	lastLeader := s.isLeader()

	emitOnce := func() (done bool, err error) {
		vt, capErr := s.captureVT(ctx)
		if capErr != nil {
			info, gerr := s.client.Get(ctx, s.blockID)
			if gerr != nil {
				return true, gerr
			}
			if info.State != "live" {
				reason := herdr.CloseReason{Reason: "exited", ExitCode: info.ExitCode}
				return true, onEvent(herdr.StreamEvent{Closed: true, Reason: reason})
			}
			return false, nil
		}
		leader := s.isLeader()
		if first || !bytes.Equal(vt, lastVT) || leader != lastLeader {
			changedVT := first || !bytes.Equal(vt, lastVT)
			lastVT = append(lastVT[:0], vt...)
			lastLeader = leader
			var payload []byte
			if changedVT {
				payload = vt
				if !first {
					// Clear and home cursor before painting the refreshed VT snapshot.
					payload = append([]byte("\x1b[H\x1b[2J"), vt...)
				}
			}
			t := s.Terminal()
			ev := herdr.StreamEvent{
				Data:    payload,
				Restart: first,
				HasSize: first && t.Cols > 0 && t.Rows > 0,
				Cols:    t.Cols,
				Rows:    t.Rows,
				Leader:  leader,
			}
			first = false
			if err := onEvent(ev); err != nil {
				return true, err
			}
		}
		return false, nil
	}

	if done, err := emitOnce(); done || err != nil {
		return err
	}

	tick := time.NewTicker(attachPollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.closeCh:
			return nil
		case <-s.wakeCh:
		case <-tick.C:
		}
		if done, err := emitOnce(); done || err != nil {
			return err
		}
	}
}

func (s *AttachStream) watchEvents(ctx context.Context, onWake func()) {
	bin, err := s.client.resolveBin()
	if err != nil {
		return
	}
	cmd := exec.CommandContext(ctx, bin, s.client.baseArgs("events", "-s", s.sessionID, "--json")...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 16<<10), 1<<20)
	for sc.Scan() {
		var ev struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			onWake()
		}
	}
}

// Write forwards raw keystrokes/paste bytes into the Rex block via `rex send`.
// When automatic is true (terminal emulator query reply such as DA/DSR/OSC),
// only the single controlling leader viewer forwards the reply to avoid
// duplicating replies when multiple viewers are attached.
func (s *AttachStream) Write(data []byte, automatic bool) error {
	if s.observe || len(data) == 0 {
		return nil
	}
	if automatic && !s.isLeader() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.client.execRex(ctx, data, "send", "-b", s.blockID)
	return err
}

// captureVT reads the current terminal VT state via Rex's `format` block method
// (preserving cursor position & SGR styling), falling back to `rex capture --format=vt`.
func (s *AttachStream) captureVT(ctx context.Context) ([]byte, error) {
	out, err := s.client.execRex(ctx, nil, "block", "call", "-b", s.blockID, "format", `{"format":"vt","extra_cursor":true,"extra_style":true}`)
	if err == nil {
		var resp struct {
			Content string `json:"content"`
		}
		if json.Unmarshal(bytes.TrimSpace(out), &resp) == nil {
			return []byte(resp.Content), nil
		}
	}
	return s.client.execRex(ctx, nil, "capture", "-b", s.blockID, "--format=vt")
}

// Resize forwards terminal geometry changes from the controlling viewer to Rex
// via `rex block call -b <block> resize '{"columns":...,"rows":...}'`.
func (s *AttachStream) Resize(cols, rows int) error {
	return s.resizeWithCell(cols, rows, nil)
}

func (s *AttachStream) resizeWithCell(cols, rows int, cell *[2]int) error {
	if cols <= 0 || rows <= 0 || s.observe || !s.isLeader() {
		return nil
	}
	s.mu.Lock()
	s.term.Cols = cols
	s.term.Rows = rows
	s.mu.Unlock()

	s.client.mu.Lock()
	if m := s.client.meta[s.blockID]; m != nil {
		m.cols = cols
		m.rows = rows
	}
	s.client.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.client.resizeBlock(ctx, s.blockID, cols, rows, cell)
}

// Focus is a no-op for Rex blocks (pane focus is managed by Rex clients).
func (s *AttachStream) Focus(bool) error { return nil }

// SendFacts forwards display dimensions and cell pixel geometry without
// overriding Rex client color themes.
func (s *AttachStream) SendFacts(disp herdr.Display, cols, rows int) error {
	return s.resizeWithCell(cols, rows, disp.Cell)
}

// Close detaches the viewer without terminating the underlying Rex block.
func (s *AttachStream) Close() error {
	s.closeRun.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()

		var promoted *AttachStream
		if !s.observe {
			s.client.mu.Lock()
			list := s.client.leaders[s.blockID]
			for i, item := range list {
				if item == s {
					list = append(list[:i], list[i+1:]...)
					if i == 0 && len(list) > 0 {
						promoted = list[0]
					}
					break
				}
			}
			if len(list) == 0 {
				delete(s.client.leaders, s.blockID)
			} else {
				s.client.leaders[s.blockID] = list
			}
			s.client.mu.Unlock()
		}
		if promoted != nil {
			promoted.triggerWake()
		}
		close(s.closeCh)
	})
	return nil
}
