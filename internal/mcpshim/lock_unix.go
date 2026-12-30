//go:build darwin || linux

package mcpshim

import (
	"os"
	"path/filepath"
	"syscall"
)

func lockBridgeConfig(geminiDir string) (func(), error) {
	if err := os.MkdirAll(filepath.Join(geminiDir, "config"), 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(geminiDir, "config/.vandra-bridge.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN); _ = file.Close() }, nil
}
