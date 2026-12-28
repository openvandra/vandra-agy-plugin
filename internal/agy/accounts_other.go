//go:build !linux && !darwin

package agy

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

func supportsAgentAccounts() bool { return false }

func (p *Plugin) accountDataDir(string) string { return p.appDataDir }

func (p *Plugin) recoverAllAccountTokens() {}

func (p *Plugin) handleAccount(context.Context) (any, error) {
	acct, restr := accountInfoFor(p.appDataDir, os.Environ(), "")
	return map[string]any{"account": acct, "restrictions": restr}, nil
}

func (p *Plugin) handleAccountProbe(context.Context, json.RawMessage) (any, error) {
	return nil, rpc.ErrNoMethod
}

func (p *Plugin) handleAccountSignIn(context.Context, json.RawMessage) (any, error) {
	return nil, rpc.ErrNoMethod
}

func (p *Plugin) handleAccountDelete(context.Context, json.RawMessage) error {
	return rpc.ErrNoMethod
}

func (p *Plugin) handleAccountModels(ctx context.Context, params json.RawMessage) (any, error) {
	return p.handleModels(ctx, false)
}

func (p *Plugin) handlePlanLimits(ctx context.Context, _ json.RawMessage) (any, error) {
	return map[string]any{"windows": FetchPlanLimits(ctx, p.program)}, nil
}

func (p *Plugin) beginAccountRead(context.Context, string, bool) (*os.File, bool, error) {
	return nil, false, errors.New("agy: local agent accounts are unsupported on this platform")
}

func releaseAccount(*os.File) {}

func (p *Plugin) prepareAccountHome(string) (string, string, string, string, error) {
	return "", "", "", "", errors.New("agy: local agent accounts are unsupported on this platform")
}

func (p *Plugin) accountEnvMap(string, string) map[string]string { return nil }
