package agy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

const (
	MaxTerminalInput      = 16 << 10
	MaxTerminalOutput     = 64 << 10
	MaxTerminalDimension  = 1000
	MaxTerminalHistory    = 10000
	MaxTerminalCellPixels = 1000
	MaxTerminalPutBytes   = 8 << 20
)

type terminalViewer struct {
	sessionID  string
	termAddr   string
	stream     TerminalAttachStream
	observe    bool
	mu         sync.Mutex
	typing     bool
	prevCols   int
	prevRows   int
	hasPrevSz  bool
}

type pluginTerminalAttach struct {
	Out     string           `json:"out"`
	Session sessionRef       `json:"session"`
	Cols    int              `json:"cols"`
	Rows    int              `json:"rows"`
	Observe bool             `json:"observe"`
	History int              `json:"history"`
	Resumed bool             `json:"resumed"`
	Display *terminalDisplay `json:"display"`
}

type terminalDisplay struct {
	FG         string `json:"fg"`
	BG         string `json:"bg"`
	Cursor     string `json:"cursor"`
	CellWidth  int    `json:"cellWidth"`
	CellHeight int    `json:"cellHeight"`
}

func toHerdrDisplay(d *terminalDisplay) herdr.Display {
	if d == nil {
		return herdr.Display{}
	}
	out := herdr.Display{
		FG:     d.FG,
		BG:     d.BG,
		Cursor: d.Cursor,
	}
	if d.CellWidth > 0 && d.CellHeight > 0 {
		cell := [2]int{d.CellWidth, d.CellHeight}
		out.Cell = &cell
	}
	return out
}

func (p *Plugin) handleTerminalAttach(ctx context.Context, params json.RawMessage) (any, error) {
	var in pluginTerminalAttach
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	if in.Out == "" || in.Cols < 0 || in.Rows < 0 || in.Cols > MaxTerminalDimension || in.Rows > MaxTerminalDimension || (in.Cols == 0) != (in.Rows == 0) {
		return nil, fmt.Errorf("%w: invalid terminal attach params", rpc.ErrParams)
	}
	if in.History < 0 || in.History > MaxTerminalHistory {
		return nil, fmt.Errorf("%w: invalid terminal history", rpc.ErrParams)
	}

	sess, err := p.ensureTerminal(ctx, in.Session, in.Cols, in.Rows, toHerdrDisplay(in.Display))
	if err != nil {
		return nil, err
	}

	stream, err := p.backend.Attach(ctx, sess.termAddr, herdr.AttachOptions{
		Cols:    in.Cols,
		Rows:    in.Rows,
		History: in.History,
		Observe: in.Observe,
		Resumed: in.Resumed,
		Display: toHerdrDisplay(in.Display),
	})
	if err != nil {
		return nil, err
	}
	tv := &terminalViewer{
		sessionID: in.Session.ID,
		termAddr:  sess.termAddr,
		stream:    stream,
		observe:   in.Observe,
	}
	if _, loaded := p.viewers.LoadOrStore(in.Out, tv); loaded {
		_ = stream.Close()
		return nil, fmt.Errorf("terminal %q already attached", in.Out)
	}
	defer func() {
		p.viewers.Delete(in.Out)
		_ = stream.Close()
	}()

	shellName := "agy"
	err = stream.ReadLoop(ctx, func(ev herdr.StreamEvent) error {
		if ev.Closed {
			p.markTerminalClosed(tv.termAddr)
			msg := map[string]any{
				"out":     in.Out,
				"running": false,
				"shell":   shellName,
			}
			if ev.Reason.Reason != "" {
				msg["reason"] = ev.Reason.Reason
			}
			if ev.Reason.ExitCode != nil {
				msg["exitCode"] = *ev.Reason.ExitCode
			}
			if ev.Reason.Signal != nil {
				msg["signal"] = *ev.Reason.Signal
			}
			return p.conn.Call(ctx, "output/terminal", msg, nil)
		}
		return p.sendTerminalChunks(ctx, in.Out, shellName, ev)
	})
	return rpc.Empty{}, err
}

func (p *Plugin) sendTerminalChunks(ctx context.Context, out, shell string, ev herdr.StreamEvent) error {
	data := ev.Data
	if len(data) <= MaxTerminalOutput {
		msg := map[string]any{
			"out":     out,
			"running": true,
			"shell":   shell,
		}
		if len(data) > 0 {
			msg["data"] = base64.StdEncoding.EncodeToString(data)
		}
		if ev.Restart {
			msg["restart"] = true
		}
		if ev.HasSize && ev.Cols > 0 && ev.Rows > 0 {
			msg["cols"] = ev.Cols
			msg["rows"] = ev.Rows
			msg["leader"] = ev.Leader
		}
		return p.conn.Call(ctx, "output/terminal", msg, nil)
	}
	restart := ev.Restart
	hasSize, cols, rows, leader := ev.HasSize, ev.Cols, ev.Rows, ev.Leader
	for len(data) > 0 {
		n := min(len(data), MaxTerminalOutput)
		msg := map[string]any{
			"out":     out,
			"data":    base64.StdEncoding.EncodeToString(data[:n]),
			"running": true,
			"shell":   shell,
		}
		if restart {
			msg["restart"] = true
		}
		if hasSize && cols > 0 && rows > 0 {
			msg["cols"] = cols
			msg["rows"] = rows
			msg["leader"] = leader
		}
		if err := p.conn.Call(ctx, "output/terminal", msg, nil); err != nil {
			return err
		}
		restart, hasSize = false, false
		data = data[n:]
	}
	return nil
}

func (p *Plugin) loadViewer(out string) (*terminalViewer, error) {
	v, ok := p.viewers.Load(out)
	if !ok {
		return nil, fmt.Errorf("no terminal open as %q", out)
	}
	return v.(*terminalViewer), nil
}

func (p *Plugin) handleTerminalInput(_ context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Out       string `json:"out"`
		Data      string `json:"data"`
		Automatic bool   `json:"automatic"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(in.Data)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 data", rpc.ErrParams)
	}
	if len(raw) > MaxTerminalInput {
		return nil, errors.New("terminal input too large")
	}
	tv, err := p.loadViewer(in.Out)
	if err != nil {
		return nil, err
	}
	if tv.observe {
		return nil, errors.New("terminal is in observe mode")
	}
	return rpc.Empty{}, tv.stream.Write(raw, in.Automatic)
}

func (p *Plugin) handleTerminalResize(_ context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Out    string `json:"out"`
		Cols   int    `json:"cols"`
		Rows   int    `json:"rows"`
		Typing bool   `json:"typing"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	if in.Cols < 1 || in.Rows < 1 || in.Cols > MaxTerminalDimension || in.Rows > MaxTerminalDimension {
		return nil, fmt.Errorf("%w: invalid terminal size", rpc.ErrParams)
	}
	tv, err := p.loadViewer(in.Out)
	if err != nil {
		return nil, err
	}
	if tv.observe {
		return nil, errors.New("terminal is in observe mode")
	}
	tv.mu.Lock()
	if in.Typing && !tv.typing {
		t := tv.stream.Terminal()
		if t.Cols > 0 && t.Rows > 0 {
			tv.prevCols, tv.prevRows, tv.hasPrevSz = t.Cols, t.Rows, true
		}
	}
	tv.typing = in.Typing
	tv.mu.Unlock()
	return rpc.Empty{}, tv.stream.Resize(in.Cols, in.Rows)
}

func (p *Plugin) handleTerminalRelease(_ context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Out string `json:"out"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	tv, err := p.loadViewer(in.Out)
	if err != nil {
		return nil, err
	}
	if tv.observe {
		return nil, errors.New("terminal is in observe mode")
	}
	tv.mu.Lock()
	restore := tv.typing && tv.hasPrevSz
	cols, rows := tv.prevCols, tv.prevRows
	tv.typing = false
	tv.hasPrevSz = false
	tv.mu.Unlock()
	if restore && cols > 0 && rows > 0 {
		return rpc.Empty{}, tv.stream.Resize(cols, rows)
	}
	return rpc.Empty{}, nil
}

func (p *Plugin) handleTerminalFocus(_ context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Out     string `json:"out"`
		Focused bool   `json:"focused"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	tv, err := p.loadViewer(in.Out)
	if err != nil {
		return nil, err
	}
	if tv.observe {
		return nil, errors.New("terminal is in observe mode")
	}
	return rpc.Empty{}, tv.stream.Focus(in.Focused)
}

func (p *Plugin) handleTerminalFacts(_ context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Out     string           `json:"out"`
		Display *terminalDisplay `json:"display"`
		Cols    int              `json:"cols"`
		Rows    int              `json:"rows"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	if in.Cols < 0 || in.Rows < 0 || in.Cols > MaxTerminalDimension || in.Rows > MaxTerminalDimension || (in.Cols == 0) != (in.Rows == 0) {
		return nil, fmt.Errorf("%w: invalid terminal size", rpc.ErrParams)
	}
	tv, err := p.loadViewer(in.Out)
	if err != nil {
		return nil, err
	}
	if tv.observe {
		return nil, errors.New("terminal is in observe mode")
	}
	return rpc.Empty{}, tv.stream.SendFacts(toHerdrDisplay(in.Display), in.Cols, in.Rows)
}

func (p *Plugin) handleTerminalPut(ctx context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Out       string    `json:"out"`
		Path      string    `json:"path"`
		Name      string    `json:"name"`
		MediaType string    `json:"mediaType"`
		Size      rpc.Int64 `json:"size"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(in.Path) || in.Name == "" || int64(in.Size) < 0 || int64(in.Size) > MaxTerminalPutBytes {
		return nil, fmt.Errorf("%w: invalid terminal put", rpc.ErrParams)
	}
	tv, err := p.loadViewer(in.Out)
	if err != nil {
		return nil, err
	}
	if tv.observe {
		return nil, errors.New("terminal is in observe mode")
	}
	data, err := os.ReadFile(in.Path)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxTerminalPutBytes {
		return nil, errors.New("file exceeds 8 MiB limit")
	}
	landed, err := p.backend.Put(ctx, tv.termAddr, in.Name, data)
	if err != nil {
		return nil, err
	}
	// Paste the landed path into the terminal wrapped in bracketed paste so
	// interactive CLIs (agy / Claude Code / Codex) ingest it cleanly.
	pasted := "\x1b[200~" + landed + " \x1b[201~"
	return rpc.Empty{}, tv.stream.Write([]byte(pasted), false)
}

func (p *Plugin) handleTerminalStop(ctx context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Out string `json:"out"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	tv, err := p.loadViewer(in.Out)
	if err != nil {
		return nil, err
	}
	if tv.observe {
		return nil, errors.New("terminal is in observe mode")
	}
	if err := p.backend.Kill(ctx, tv.termAddr); err != nil {
		return rpc.Empty{}, err
	}
	p.markTerminalClosed(tv.termAddr)
	return rpc.Empty{}, nil
}
