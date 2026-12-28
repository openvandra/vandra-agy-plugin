//go:build !linux && !darwin

package agy

import (
	"context"
	"encoding/json"

	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

func (p *Plugin) handleAccountTransfer(context.Context, json.RawMessage) error {
	return rpc.ErrNoMethod
}

func (p *Plugin) handleAccountTransferFinish(context.Context, json.RawMessage) error {
	return rpc.ErrNoMethod
}

func (p *Plugin) recoverAllTransfers() {}

func (p *Plugin) discardDeletedAccountTransfers(context.Context, string) {}
