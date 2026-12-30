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

func TestBridgeConcurrentFirstInstallAfterFailedWrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config/plugins"), 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := installBridge(root, map[string][]byte{"missing/file": nil}); err == nil {
		t.Fatal("expected write failure")
	}
	if _, err := root.Lstat(bridgeDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published partial bridge")
	}
	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- EnsureAGYPluginConfigAt(dir, "/fixture/plugin") }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "config"))
	if err != nil || len(entries) != 1 {
		t.Fatal("staging directory leaked")
	}
}

func TestPublishPreservesCompetingEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"staging", "vandra-bridge"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := publishBridge(parent, "staging", parent); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing directory, got %v", err)
	}
}
