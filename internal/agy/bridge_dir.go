package agy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Keep config and plugins local to the bridge. Link individual user entries
// so edits to shared settings remain visible without copying their contents.
func linkGeminiSettings(private string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	shared := filepath.Join(home, ".gemini")
	root, err := os.OpenRoot(private)
	if err != nil {
		return err
	}
	defer root.Close()
	link := func(rel string) error {
		source := filepath.Join(shared, rel)
		err := root.Symlink(source, rel)
		if errors.Is(err, os.ErrExist) {
			if dest, readErr := root.Readlink(rel); readErr == nil && dest == source {
				return nil
			}
			return fmt.Errorf("private Gemini settings conflict at %s", rel)
		}
		return err
	}
	for _, name := range []string{"GEMINI.md", "AGENTS.md"} {
		if _, err := os.Lstat(filepath.Join(shared, name)); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := link(name); err != nil {
			return err
		}
	}
	for _, group := range []struct{ dir, reserved string }{{"config", "plugins"}, {filepath.Join("config", "plugins"), "vandra-bridge"}} {
		entries, err := os.ReadDir(filepath.Join(shared, group.dir))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if strings.EqualFold(entry.Name(), group.reserved) {
				continue
			}
			if err := link(filepath.Join(group.dir, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
