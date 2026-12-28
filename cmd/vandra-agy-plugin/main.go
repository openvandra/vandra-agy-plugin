// Command vandra-agy-plugin is a Vandra agent/3 plugin for Antigravity CLI
// (agy) backed by herdr-core, providing full live terminal passthrough
// (terminal_stream), transcript projection, and Vandra MCP tool callbacks.
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/openvandra/vandra-agy-plugin/internal/agy"
	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/mcpshim"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

const version = "0.1.0"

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

	self, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	plugin := agy.New(herdr.NewClient("", ""), self)
	defer plugin.Close()
	conn := rpc.NewConn(os.Stdin, os.Stdout, plugin.Handle)
	plugin.AttachConn(conn)
	if err := conn.Run(); err != nil {
		log.Fatal(err)
	}
}
