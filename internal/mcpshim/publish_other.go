//go:build !darwin && !linux

package mcpshim

import (
	"errors"
	"os"
)

func publishBridge(config *os.File, staging string, plugins *os.File) error {
	return errors.New("unsupported bridge platform")
}
