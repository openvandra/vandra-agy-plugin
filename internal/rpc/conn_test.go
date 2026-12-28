package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"
)

func TestConnBidirectionalAndDetachedCancel(t *testing.T) {
	aToBR, aToBW := io.Pipe()
	bToAR, bToAW := io.Pipe()

	canceled := make(chan error, 1)
	started := make(chan struct{})
	srv := NewConn(aToBR, bToAW, func(ctx context.Context, _ int64, method string, params json.RawMessage) (any, error) {
		switch method {
		case "echo":
			var in map[string]string
			if err := Decode(params, &in); err != nil {
				return nil, err
			}
			return in, nil
		case "wait":
			close(started)
			<-ctx.Done()
			err := context.Cause(ctx)
			canceled <- err
			return nil, err
		default:
			return nil, ErrNoMethod
		}
	})
	go func() { _ = srv.Run() }()

	cli := NewConn(bToAR, aToBW, func(context.Context, int64, string, json.RawMessage) (any, error) {
		return nil, ErrNoMethod
	})
	go func() { _ = cli.Run() }()
	t.Cleanup(func() {
		_ = aToBW.Close()
		_ = bToAW.Close()
		_ = aToBR.Close()
		_ = bToAR.Close()
	})

	var out map[string]string
	if err := cli.Call(t.Context(), "echo", map[string]string{"k": "v"}, &out); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if out["k"] != "v" {
		t.Fatalf("got %v, want v", out)
	}

	// Detached cancellation passes ErrDetached as context cause.
	done := make(chan error, 1)
	go func() {
		done <- cli.Call(t.Context(), "wait", Empty{}, nil)
	}()
	<-started
	cli.Notify("$/cancel", map[string]any{"id": "2", "detached": true})
	select {
	case cause := <-canceled:
		if !errors.Is(cause, ErrDetached) {
			t.Fatalf("cancel cause = %v, want ErrDetached", cause)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for detached cancel")
	}
	if err := <-done; err == nil {
		t.Fatal("expected canceled error from wait")
	}
}
