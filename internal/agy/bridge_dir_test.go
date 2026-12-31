package agy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/openvandra/vandra-agy-plugin/internal/mcpshim"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

func TestDefaultBridgeDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ANTIGRAVITY_GEMINI_DIR", "")
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", "")
	t.Setenv("JETSKI_APP_DATA_DIR", "")
	shared := filepath.Join(home, ".gemini")
	if err := mcpshim.EnsureAGYPluginConfigAt(shared, "/other/plugin"); err != nil {
		t.Fatal(err)
	}
	settings := []string{"config/mcp_config.json", "config/plugins/personal", "GEMINI.md", "AGENTS.md"}
	for _, name := range settings {
		if err := os.WriteFile(filepath.Join(shared, name), []byte("personal"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	params, err := json.Marshal(map[string]any{"protocol": rpc.Protocol, "dir": dir, "program": "agy"})
	if err != nil {
		t.Fatal(err)
	}
	for _, binary := range []string{"/one/plugin", "/two/plugin", "/one/plugin"} {
		p := New(nil, binary)
		if _, err := p.handleInitialize(params); err != nil {
			t.Fatal(err)
		}
		env := p.defaultSessionEnv()
		p.Close()
		if env["ANTIGRAVITY_APP_DATA_DIR"] != filepath.Join(shared, "antigravity-cli") {
			t.Fatal("CLI data directory changed")
		}
		bridge := env["ANTIGRAVITY_GEMINI_DIR"]
		for _, name := range settings {
			target, err := os.Readlink(filepath.Join(bridge, name))
			if err != nil || target != filepath.Join(shared, name) {
				t.Fatalf("missing user setting %s: %v", name, err)
			}
		}
		if _, err := os.Stat(filepath.Join(bridge, "config", "plugins", "vandra-bridge", "mcp_config.json")); err != nil {
			t.Fatal(err)
		}
		if err := mcpshim.EnsureAGYPluginConfigAt(bridge, binary); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ANTIGRAVITY_GEMINI_DIR", shared)
	p := New(nil, "/one/plugin")
	defer p.Close()
	if _, err := p.handleInitialize(params); err == nil {
		t.Fatal("explicit bridge conflict was ignored")
	}
	if err := mcpshim.EnsureAGYPluginConfigAt(shared, "/other/plugin"); err != nil {
		t.Fatal(err)
	}
}
