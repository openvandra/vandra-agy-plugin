// Command vandra-agy-plugin is a Vandra agent/3 plugin for Antigravity CLI
// (agy) backed by herdr-core (default) or Superlogical Rex (--backend=rex),
// providing live terminal passthrough (terminal_stream), transcript
// projection, multi-account isolation, and Vandra MCP tool callbacks.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/openvandra/vandra-agy-plugin/internal/agy"
	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/mcpshim"
	"github.com/openvandra/vandra-agy-plugin/internal/rex"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

const version = "0.1.0"

type rexBackend struct {
	*rex.Client
}

func (r rexBackend) Attach(ctx context.Context, terminal string, opts herdr.AttachOptions) (agy.TerminalAttachStream, error) {
	return r.Client.Attach(ctx, terminal, opts)
}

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
	var (
		backendName = flag.String("backend", defaultBackend, "terminal backend: herdr or rex (env: VANDRA_AGY_BACKEND)")
		rexBin      = flag.String("rex-bin", "", "path to rex CLI binary (env: REX_BIN)")
		rexServer   = flag.String("rex-server", "", "Rex server address (env: REX_SERVER)")
		rexHost     = flag.String("rex-host", "", "Rex remote host label/ID (env: REX_HOST)")
		rexSession  = flag.String("rex-session", "", "optional shared Rex session label/ID (env: REX_VANDRA_SESSION)")
	)
	flag.Parse()

	self, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}

	var plugin *agy.Plugin
	switch strings.ToLower(strings.TrimSpace(*backendName)) {
	case "", "herdr", "herdr-core":
		plugin = agy.New(herdr.NewClient("", ""), self)
	case "rex":
		rc := rex.NewClient(rex.Options{
			Binary:  *rexBin,
			Server:  *rexServer,
			Host:    *rexHost,
			Session: *rexSession,
		})
		plugin = agy.NewWithBackend(rexBackend{Client: rc}, self)
	default:
		log.Fatalf("unknown --backend %q (expected herdr or rex)", *backendName)
	}
	defer plugin.Close()
	conn := rpc.NewConn(os.Stdin, os.Stdout, plugin.Handle)
	plugin.AttachConn(conn)
	if err := conn.Run(); err != nil {
		log.Fatal(err)
	}
}
