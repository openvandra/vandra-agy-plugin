package mcpshim

import (
	"golang.org/x/sys/unix"
	"os"
)

func publishBridge(config *os.File, staging string, plugins *os.File) error {
	return unix.RenameatxNp(int(config.Fd()), staging, int(plugins.Fd()), "vandra-bridge", unix.RENAME_EXCL)
}
