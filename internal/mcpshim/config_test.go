package mcpshim

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBridgeReusesOnlyMatchingConfiguration(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 2; i++ {
		if err := EnsureAGYPluginConfigAt(root, "/fixture/plugin"); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, "config/plugins/vandra-bridge/mcp_config.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureAGYPluginConfigAt(root, "/fixture/other"); !errors.Is(err, errBridgeConflict) {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing bridge changed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := EnsureAGYPluginConfigAt(root, "/fixture/plugin"); !errors.Is(err, errBridgeConflict) {
		t.Fatal("accepted incomplete bridge")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recreated missing file")
	}
}
