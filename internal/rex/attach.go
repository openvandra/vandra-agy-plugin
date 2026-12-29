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
// using `rex capture --format=vt`, `rex events --json`, and `rex send`.
type AttachStream struct {
	client    *Client
	blockID   string
	sessionID string
	observe   bool

	mu       sync.Mutex
	term     herdr.Terminal
	closed   bool
	closeCh  chan struct{}
	closeRun sync.Once
}

// Attach opens a live stream onto a Rex terminal block.
func (c *Client) Attach(ctx context.Context, terminal string, opts herdr.AttachOptions) (*AttachStream, error) {
	info, err := c.Get(ctx, terminal)
	if err != nil {
		return nil, err
	}
	if opts.Cols > 0 && opts.Rows > 0 {
		if info.Cols <= 0 {
			info.Cols = opts.Cols
		}
		if info.Rows <= 0 {
			info.Rows = opts.Rows
		}
	}
	if info.Cols <= 0 || info.Rows <= 0 {
		info.Cols, info.Rows = 120, 40
	}

	c.mu.Lock()
	var sessID string
	if m := c.meta[terminal]; m != nil {
		sessID = m.sessionID
	}
	c.mu.Unlock()

	return &AttachStream{
		client:    c,
		blockID:   terminal,
		sessionID: sessID,
		observe:   opts.Observe,
		term:      info,
		closeCh:   make(chan struct{}),
	}, nil
}

// Terminal returns the latest known terminal metadata.
func (s *AttachStream) Terminal() herdr.Terminal {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.term
}

// ReadLoop streams VT screen snapshots on change and notifies on block exit.
func (s *AttachStream) ReadLoop(ctx context.Context, onEvent func(herdr.StreamEvent) error) error {
	wake := make(chan struct{}, 1)
	trigger := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}

	// Best-effort live event watcher for instant wakeups on Rex status/exit events.
	evCtx, evCancel := context.WithCancel(ctx)
	defer evCancel()
	if s.sessionID != "" {
		go s.watchEvents(evCtx, trigger)
	}

	var lastVT []byte
	first := true

	emitOnce := func() (done bool, err error) {
		vt, capErr := s.client.execRex(ctx, nil, "capture", "-b", s.blockID, "--format=vt")
		if capErr != nil {
			info, gerr := s.client.Get(ctx, s.blockID)
			if gerr != nil || info.State != "live" {
				reason := herdr.CloseReason{Reason: "exited", ExitCode: info.ExitCode}
				return true, onEvent(herdr.StreamEvent{Closed: true, Reason: reason})
			}
			return false, nil
		}
		if first || !bytes.Equal(vt, lastVT) {
			lastVT = append(lastVT[:0], vt...)
			payload := vt
			if !first {
				// Clear and home cursor before painting the refreshed VT snapshot.
				payload = append([]byte("\x1b[H\x1b[2J"), vt...)
			}
			t := s.Terminal()
			ev := herdr.StreamEvent{
				Data:    payload,
				Restart: first,
				HasSize: first && t.Cols > 0 && t.Rows > 0,
				Cols:    t.Cols,
				Rows:    t.Rows,
				Leader:  !s.observe,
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
		case <-wake:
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
func (s *AttachStream) Write(data []byte, _ bool) error {
	if s.observe || len(data) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.client.execRex(ctx, data, "send", "-b", s.blockID)
	return err
}

// Resize records the requested dimensions; Rex manages live pane geometry natively.
func (s *AttachStream) Resize(cols, rows int) error {
	if cols > 0 && rows > 0 {
		s.mu.Lock()
		s.term.Cols = cols
		s.term.Rows = rows
		s.mu.Unlock()
	}
	return nil
}

// Focus is a no-op for Rex blocks (pane focus is managed by Rex clients).
func (s *AttachStream) Focus(bool) error { return nil }

// SendFacts records display dimensions without disturbing Rex client palettes.
func (s *AttachStream) SendFacts(_ herdr.Display, cols, rows int) error {
	return s.Resize(cols, rows)
}

// Close detaches the viewer without terminating the underlying Rex block.
func (s *AttachStream) Close() error {
	s.closeRun.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.closeCh)
	})
	return nil
}
