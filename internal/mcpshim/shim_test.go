package mcpshim

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"
)

func TestBrokerAndShimRoundTripAndIsolation(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "mcp.sock")
	broker, err := NewBroker(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = broker.Close() }()

	tools := []Tool{{
		Name:        "session_list",
		Description: "List sessions",
		Schema:      json.RawMessage(`"{\"type\":\"object\",\"properties\":{\"limit\":{\"type\":\"integer\"}}}"`),
	}}
	token, release := broker.BindTurn(t.Context(), "s1", tools, func(_ context.Context, _, tool string, args json.RawMessage) (string, error) {
		return tool + ":" + string(args), nil
	})
	defer release()

	// 1. Authenticated shim lists and invokes Vandra tools.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	env := map[string]string{EnvSocket: broker.Socket(), EnvSession: "s1", EnvToken: token}
	go func() {
		_ = RunShim(inR, outW, func(k string) string { return env[k] })
		_ = outW.Close()
	}()
	sc := bufio.NewScanner(outR)
	send := func(line string) map[string]any {
		t.Helper()
		if _, err := inW.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		if !sc.Scan() {
			t.Fatalf("unexpected EOF: %v", sc.Err())
		}
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	initRes := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if initRes["result"] == nil {
		t.Fatalf("initialize = %v", initRes)
	}
	listRes := send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	resObj := listRes["result"].(map[string]any)
	gotTools := resObj["tools"].([]any)
	if len(gotTools) != 1 || gotTools[0].(map[string]any)["name"] != "session_list" {
		t.Fatalf("tools/list = %v", gotTools)
	}
	callRes := send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session_list","arguments":{"limit":5}}}`)
	content := callRes["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if content != `session_list:{"limit":5}` {
		t.Fatalf("tools/call = %q", content)
	}
	_ = inW.Close()

	// 2. Outside Vandra (empty env), shim returns empty tools cleanly.
	inR2, inW2 := io.Pipe()
	outR2, outW2 := io.Pipe()
	go func() {
		_ = RunShim(inR2, outW2, func(string) string { return "" })
		_ = outW2.Close()
	}()
	sc2 := bufio.NewScanner(outR2)
	_, _ = inW2.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"))
	if !sc2.Scan() {
		t.Fatal("standalone shim EOF")
	}
	var standalone map[string]any
	_ = json.Unmarshal(sc2.Bytes(), &standalone)
	if len(standalone["result"].(map[string]any)["tools"].([]any)) != 0 {
		t.Fatalf("standalone shim returned tools: %v", standalone)
	}
	_ = inW2.Close()
}

func TestBrokerCancelsInFlightCallOnTurnCancel(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "mcp.sock")
	broker, err := NewBroker(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = broker.Close() }()

	turnCtx, cancelTurn := context.WithCancel(t.Context())
	started := make(chan struct{})
	token, release := broker.BindTurn(turnCtx, "s-cancel", []Tool{{Name: "slow_tool"}}, func(callCtx context.Context, _, _ string, _ json.RawMessage) (string, error) {
		close(started)
		<-callCtx.Done()
		return "", callCtx.Err()
	})
	defer release()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	env := map[string]string{EnvSocket: broker.Socket(), EnvSession: "s-cancel", EnvToken: token}
	go func() {
		_ = RunShim(inR, outW, func(k string) string { return env[k] })
		_ = outW.Close()
	}()
	sc := bufio.NewScanner(outR)
	_, _ = inW.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow_tool","arguments":{}}}` + "\n"))
	<-started
	cancelTurn()

	if !sc.Scan() {
		t.Fatalf("expected error reply after turn cancel, got EOF: %v", sc.Err())
	}
	var resp map[string]any
	if err := json.Unmarshal(sc.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	res := resp["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("expected isError=true on canceled tool call, got %+v", res)
	}
	_ = inW.Close()
}
