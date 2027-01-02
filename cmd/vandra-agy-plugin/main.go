// Command vandra-agy-plugin is a Vandra agent/3 plugin for Antigravity CLI
// (agy) backed by herdr-core, providing live terminal passthrough
// (terminal_stream), transcript projection, multi-account isolation, and
// Vandra MCP tool callbacks.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/openvandra/vandra-agy-plugin/internal/agy"
	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/mcpshim"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

const version = "0.1.1"

func main() {
	log.SetFlags(0)
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "--version", "-v":
			fmt.Printf("vandra-agy-plugin %s\n", version)
			return
		case "mcp-shim":
			if err := mcpshim.RunShim(os.Stdin, os.Stdout, os.Getenv); err != nil {
				log.Fatalf("mcp-shim: %v", err)
			}
			return
		}
	}

	defaultBackend := strings.TrimSpace(os.Getenv("VANDRA_AGY_BACKEND"))
	if defaultBackend == "" {
		defaultBackend = "herdr"
	}
	backendName := flag.String("backend", defaultBackend, "terminal backend: herdr (env: VANDRA_AGY_BACKEND)")
	flag.Parse()

	self, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}

	switch strings.ToLower(strings.TrimSpace(*backendName)) {
	case "", "herdr", "herdr-core":
	default:
		log.Fatalf("unknown --backend %q (expected herdr)", *backendName)
	}
	plugin := agy.New(herdr.NewClient("", ""), self)
	defer plugin.Close()
	conn := rpc.NewConn(os.Stdin, os.Stdout, plugin.Handle)
	plugin.AttachConn(conn)
	if err := conn.Run(); err != nil {
		log.Fatal(err)
	}
}
