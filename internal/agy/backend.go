package agy

import (
	"context"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
)

// TerminalAttachStream abstracts a live interactive terminal attachment
// (implemented by *herdr.AttachStream and *rex.AttachStream).
type TerminalAttachStream interface {
	Terminal() herdr.Terminal
	ReadLoop(ctx context.Context, onEvent func(herdr.StreamEvent) error) error
	Write(data []byte, automatic bool) error
	Resize(cols, rows int) error
	Focus(focused bool) error
	SendFacts(display herdr.Display, cols, rows int) error
	Close() error
}

// TerminalBackend abstracts the terminal multiplexer hosting agy sessions
// (herdr-core by default, or Superlogical Rex via --backend=rex).
type TerminalBackend interface {
	Run(ctx context.Context, opts herdr.RunOptions) (herdr.Terminal, error)
	List(ctx context.Context, all bool, labels map[string]string) ([]herdr.Terminal, error)
	Get(ctx context.Context, terminal string) (herdr.Terminal, error)
	Read(ctx context.Context, terminal string, lines int) (string, error)
	Send(ctx context.Context, terminal, text string) error
	SendForce(ctx context.Context, terminal, text string) error
	Keys(ctx context.Context, terminal string, keys ...string) error
	Interrupt(ctx context.Context, terminal string, timeoutSec float64) error
	Kill(ctx context.Context, terminal string) error
	Put(ctx context.Context, terminal, name string, data []byte) (string, error)
	Attach(ctx context.Context, terminal string, opts herdr.AttachOptions) (TerminalAttachStream, error)
}

type herdrBackend struct {
	*herdr.Client
}

func (h herdrBackend) Attach(ctx context.Context, terminal string, opts herdr.AttachOptions) (TerminalAttachStream, error) {
	return h.Client.Attach(ctx, terminal, opts)
}
