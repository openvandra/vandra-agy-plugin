//go:build !darwin && !linux

package mcpshim

func lockBridgeConfig(string) (func(), error) { return func() {}, nil }
