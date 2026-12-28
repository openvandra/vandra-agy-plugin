// Package rpc implements Vandra's agent/3 JSON-RPC 2.0 line protocol over
// stdin/stdout, including concurrent bidirectional calls, $/cancel with
// detached distinction, stream/credit backpressure, and structured error kinds.
package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
)

const (
	// Protocol is the Vandra agent plugin protocol version spoken here.
	Protocol = 3
	// MaxLine bounds one JSON-RPC line (64 MiB per agent_plugin.proto).
	MaxLine = 64 << 20
	// MaxWindow bounds in-flight stream/chunk notifications granted by the Node.
	MaxWindow = 4
)

var (
	ErrNoMethod = errors.New("no such method")
	ErrParams   = errors.New("invalid params")
	ErrStopped  = errors.New("the Node closed the connection")
	ErrDetached = errors.New("the Node detached")
)

// KindError carries a Vandra agent/3 structured error kind (e.g. "no_turn",
// "turn_stopped", "transient", "signed_out").
type KindError struct {
	Kind      string
	Message   string
	SignedOut bool
}

func (e *KindError) Error() string { return e.Message }

// Empty answers JSON-RPC methods with no result fields as "{}".
type Empty struct{}

// Int64 unmarshals either a JSON number (123) or a protobuf JSON string ("123").
type Int64 int64

func (n *Int64) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*n = 0
		return nil
	}
	if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
		v, err := strconv.ParseInt(string(b[1:len(b)-1]), 10, 64)
		if err != nil {
			return err
		}
		*n = Int64(v)
		return nil
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return err
	}
	*n = Int64(v)
	return nil
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *wireError      `json:"error,omitempty"`
}

type wireError struct {
	Code    int        `json:"code"`
	Message string     `json:"message"`
	Data    *errorData `json:"data,omitempty"`
}

type errorData struct {
	Kind      string `json:"kind,omitempty"`
	SignedOut bool   `json:"signed_out,omitempty"`
}

func (e *wireError) Error() string { return e.Message }

// Handler answers one inbound JSON-RPC call from the Node.
type Handler func(ctx context.Context, id int64, method string, params json.RawMessage) (any, error)

// Conn speaks Vandra agent/3 over an io.Reader / io.Writer pair.
type Conn struct {
	in     *bufio.Reader
	handle Handler

	writing sync.Mutex
	out     io.Writer

	mu      sync.Mutex
	next    int64
	pending map[int64]chan *message
	serving map[int64]context.CancelCauseFunc
	credits map[int64]chan struct{}
	calls   sync.WaitGroup
}

// NewConn creates a bidirectional agent/3 JSON-RPC connection.
func NewConn(in io.Reader, out io.Writer, handle Handler) *Conn {
	return &Conn{
		in:      bufio.NewReaderSize(in, 64<<10),
		out:     out,
		handle:  handle,
		pending: make(map[int64]chan *message),
		serving: make(map[int64]context.CancelCauseFunc),
		credits: make(map[int64]chan struct{}),
	}
}

// Run reads messages until EOF, cancels active handlers, and waits for them to exit.
func (c *Conn) Run() error {
	ctx, stop := context.WithCancel(context.Background())
	defer func() {
		stop()
		c.failPending()
		c.calls.Wait()
	}()
	for {
		line, err := readLine(c.in)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(line) == 0 {
			continue
		}
		var m message
		if err := json.Unmarshal(line, &m); err != nil {
			return err
		}
		c.take(ctx, &m)
	}
}

func (c *Conn) failPending() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- &message{Error: &wireError{Code: -32000, Message: ErrStopped.Error()}}
	}
}

func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > MaxLine {
			return nil, errors.New("message too long")
		}
		line = append(line, part...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return bytes.TrimSpace(line), err
		}
	}
}

func (c *Conn) take(ctx context.Context, m *message) {
	switch {
	case m.Method == "$/cancel":
		var in struct {
			ID       Int64 `json:"id"`
			Detached bool  `json:"detached"`
		}
		if json.Unmarshal(m.Params, &in) != nil {
			return
		}
		c.mu.Lock()
		cancel := c.serving[int64(in.ID)]
		c.mu.Unlock()
		if cancel != nil {
			if in.Detached {
				cancel(ErrDetached)
			} else {
				cancel(context.Canceled)
			}
		}
	case m.Method == "stream/credit":
		var in struct {
			Stream Int64 `json:"stream"`
			Chunks int   `json:"chunks"`
		}
		if json.Unmarshal(m.Params, &in) != nil {
			return
		}
		c.mu.Lock()
		room := c.credits[int64(in.Stream)]
		c.mu.Unlock()
		grant(room, in.Chunks)
	case m.Method != "" && m.ID != nil:
		c.serve(ctx, m)
	case m.Method == "" && m.ID != nil:
		c.mu.Lock()
		answer := c.pending[*m.ID]
		delete(c.pending, *m.ID)
		c.mu.Unlock()
		if answer != nil {
			answer <- m
		}
	}
}

func (c *Conn) serve(ctx context.Context, m *message) {
	callCtx, cancel := context.WithCancelCause(ctx)
	c.mu.Lock()
	c.serving[*m.ID] = cancel
	c.mu.Unlock()
	c.calls.Add(1)
	go func() {
		defer c.calls.Done()
		result, err := c.handle(callCtx, *m.ID, m.Method, m.Params)
		if result == nil {
			result = Empty{}
		}
		c.mu.Lock()
		delete(c.serving, *m.ID)
		c.mu.Unlock()
		cancel(nil)
		answer := &message{ID: m.ID}
		if err == nil {
			answer.Result, err = json.Marshal(result)
		}
		if err != nil {
			answer.Error = toWire(err)
		}
		_ = c.write(answer)
	}()
}

// Decode unmarshals JSON-RPC params into in, tagging parse errors as ErrParams.
func Decode(params json.RawMessage, in any) error {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil
	}
	if err := json.Unmarshal(params, in); err != nil {
		return fmt.Errorf("%w: %w", ErrParams, err)
	}
	return nil
}

func toWire(err error) *wireError {
	out := &wireError{Code: -32000, Message: err.Error()}
	var ke *KindError
	switch {
	case errors.Is(err, ErrNoMethod):
		out.Code = -32601
	case errors.Is(err, ErrParams):
		out.Code = -32602
	case errors.As(err, &ke):
		out.Data = &errorData{Kind: ke.Kind, SignedOut: ke.SignedOut}
	case errors.Is(err, context.Canceled) || errors.Is(err, ErrDetached):
		out.Data = &errorData{Kind: "canceled"}
	}
	return out
}

// Call invokes a method on the Node and waits for its response.
func (c *Conn) Call(ctx context.Context, method string, in, out any) error {
	if in == nil {
		in = Empty{}
	}
	params, err := json.Marshal(in)
	if err != nil {
		return err
	}
	answer := make(chan *message, 1)
	c.mu.Lock()
	c.next++
	id := c.next
	c.pending[id] = answer
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()
	if err := c.write(&message{ID: &id, Method: method, Params: params}); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		c.Notify("$/cancel", map[string]any{"id": strconv.FormatInt(id, 10)})
		return context.Cause(ctx)
	case m := <-answer:
		if m.Error != nil {
			return m.Error
		}
		if out == nil || len(m.Result) == 0 {
			return nil
		}
		return json.Unmarshal(m.Result, out)
	}
}

// Notify sends a JSON-RPC notification without expecting an answer.
func (c *Conn) Notify(method string, in any) {
	if in == nil {
		in = Empty{}
	}
	if params, err := json.Marshal(in); err == nil {
		_ = c.write(&message{Method: method, Params: params})
	}
}

func (c *Conn) write(m *message) error {
	m.JSONRPC = "2.0"
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.writing.Lock()
	defer c.writing.Unlock()
	if _, err := c.out.Write(append(b, '\n')); err != nil {
		return ErrStopped
	}
	return nil
}

// Room returns a credit channel for a stream call with initial window credits.
func (c *Conn) Room(id int64, window int) (room <-chan struct{}, done func()) {
	ch := make(chan struct{}, MaxWindow)
	grant(ch, window)
	c.mu.Lock()
	c.credits[id] = ch
	c.mu.Unlock()
	return ch, func() {
		c.mu.Lock()
		delete(c.credits, id)
		c.mu.Unlock()
	}
}

func grant(room chan struct{}, chunks int) {
	if room == nil {
		return
	}
	for range min(chunks, MaxWindow) {
		select {
		case room <- struct{}{}:
		default:
		}
	}
}
