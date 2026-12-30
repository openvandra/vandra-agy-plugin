//go:build linux || darwin

package agy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

func writeFakeAgy(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "fake-agy")
	script := `#!/bin/sh
set -eu
DATA="${ANTIGRAVITY_APP_DATA_DIR:-$HOME/.gemini/antigravity-cli}"
TOKEN_UNIFIED="$DATA/antigravity-oauth-token-unified"
TOKEN_LEGACY="$DATA/antigravity-oauth-token"
TOKEN=""
if [ -s "$TOKEN_UNIFIED" ]; then
  TOKEN="$TOKEN_UNIFIED"
elif [ -s "$TOKEN_LEGACY" ]; then
  TOKEN="$TOKEN_LEGACY"
fi

case "${1:-}" in
  login)
    shift
    case "${1:-}" in
      --status)
        if [ -n "$TOKEN" ]; then
          EMAIL=$(cat "$TOKEN")
          printf 'Signed in as %s (Google OAuth).\n' "$EMAIL"
          exit 0
        fi
        printf 'Not signed in.\n'
        exit 1
        ;;
      --no-browser)
        printf 'Open this URL to sign in: https://accounts.google.com/o/oauth2/v2/auth?client_id=test&state=abc123\n'
        IFS= read -r CODE || exit 1
        if [ "$CODE" = "VERIFY_CODE" ]; then
          printf 'Account verification is required: https://accounts.google.com/verify/challenge?id=999\n' >&2
          exit 1
        fi
        if [ "$CODE" = "BAD_CODE" ]; then
          printf 'error: invalid_grant authorization code is expired\n' >&2
          exit 1
        fi
        if [ "$CODE" = "MUTATE_DEFAULT" ] && [ -n "${FAKE_DEFAULT_TOKEN:-}" ]; then
          printf 'mutated@example.com\n' > "$FAKE_DEFAULT_TOKEN"
        fi
        EMAIL="${CODE}"
        case "$EMAIL" in
          *@*) ;;
          *) EMAIL="alice@example.com" ;;
        esac
        mkdir -p "$DATA"
        printf '%s\n' "$EMAIL" > "$TOKEN_UNIFIED"
        chmod 600 "$TOKEN_UNIFIED"
        exit 0
        ;;
    esac
    ;;
  models)
    if [ -n "$TOKEN" ]; then
      EMAIL=$(cat "$TOKEN")
      printf 'Fetching available models...\n'
      printf 'gemini-4-neon-high\tGemini Neon (High)\n'
      printf 'gemini-4-neon-medium\tGemini Neon (Medium)\n'
      if [ "$EMAIL" = "pro@example.com" ]; then
        printf 'claude-opus-5-5-high\tClaude Opus 5.5 (High)\n'
      fi
      exit 0
    fi
    exit 1
    ;;
  usage)
    if [ -n "$TOKEN" ]; then
      EMAIL=$(cat "$TOKEN")
      REM="0.75"
      if [ "$EMAIL" = "pro@example.com" ]; then
        REM="0.20"
      fi
      printf '{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"w1","window":"weekly","remaining_fraction":%s,"reset_time":"2026-12-31T00:00:00Z"}]}]}}}\n' "$REM"
      exit 0
    fi
    exit 1
    ;;
esac
exit 1
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

func localAccountProvider(id string) *ProviderRef {
	return &ProviderRef{
		ID:   id,
		Kind: json.RawMessage(`"PROVIDER_KIND_AGENT_ACCOUNT"`),
	}
}

func TestMultiAccountSignInProbeModelsLimitsDeleteAndRecovery(t *testing.T) {
	tmp := t.TempDir()
	realHome := filepath.Join(tmp, "realhome")
	t.Setenv("HOME", realHome)
	t.Setenv("ANTIGRAVITY_GEMINI_DIR", filepath.Join(realHome, ".gemini"))
	defaultData := filepath.Join(realHome, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(defaultData, 0o700); err != nil {
		t.Fatal(err)
	}
	defaultToken := filepath.Join(defaultData, unifiedTokenFile)
	if err := os.WriteFile(defaultToken, []byte("default@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeAgy := writeFakeAgy(t, tmp)
	pluginDir := filepath.Join(tmp, "plugin")

	var challengeCode string
	var sawURL string
	n2pR, n2pW := io.Pipe()
	p2nR, p2nW := io.Pipe()
	p := New(herdr.NewClient(filepath.Join(tmp, "unused.sock"), ""), fakeAgy)
	p.appDataDir = defaultData
	p.realHome = realHome
	p.baseEnv = append(os.Environ(),
		"HOME="+realHome,
		"ANTIGRAVITY_APP_DATA_DIR="+defaultData,
		"GEMINI_API_KEY=should-be-stripped",
		"FAKE_DEFAULT_TOKEN="+defaultToken,
	)
	srv := rpc.NewConn(n2pR, p2nW, p.Handle)
	p.AttachConn(srv)
	go func() { _ = srv.Run() }()

	node := rpc.NewConn(p2nR, n2pW, func(_ context.Context, _ int64, method string, params json.RawMessage) (any, error) {
		if method == "output/account-sign-in" {
			var m struct {
				Out string `json:"out"`
				URL string `json:"url"`
			}
			_ = json.Unmarshal(params, &m)
			sawURL = m.URL
			return map[string]any{"code": challengeCode}, nil
		}
		return rpc.Empty{}, nil
	})
	go func() { _ = node.Run() }()
	t.Cleanup(func() {
		p.Close()
		_ = n2pW.Close()
		_ = p2nW.Close()
		_ = n2pR.Close()
		_ = p2nR.Close()
	})

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	// 1. Initialize declares agent_accounts + agent_account_switch + account + restricts + session_models.
	var initRes struct {
		Capabilities       []string `json:"capabilities"`
		AgentAccounts      bool     `json:"agentAccounts"`
		AgentAccountSwitch bool     `json:"agentAccountSwitch"`
	}
	if err := node.Call(ctx, "initialize", map[string]any{
		"protocol": rpc.Protocol,
		"dir":      pluginDir,
		"program":  fakeAgy,
	}, &initRes); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if !initRes.AgentAccounts || !initRes.AgentAccountSwitch {
		t.Fatalf("expected agentAccounts & agentAccountSwitch true, got %+v", initRes)
	}
	hasCap := func(want string) bool {
		for _, c := range initRes.Capabilities {
			if c == want {
				return true
			}
		}
		return false
	}
	for _, capName := range []string{"account", "restricts", "session_models", "agent_accounts", "agent_account_switch"} {
		if !hasCap(capName) {
			t.Fatalf("missing capability %q in %v", capName, initRes.Capabilities)
		}
	}

	// 2. Default account RPC returns default@example.com with personal Google restrictions.
	var defAcct struct {
		Account      AgentAccount      `json:"account"`
		Restrictions AgentRestrictions `json:"restrictions"`
	}
	if err := node.Call(ctx, "account", rpc.Empty{}, &defAcct); err != nil {
		t.Fatalf("account: %v", err)
	}
	if defAcct.Account.Email != "default@example.com" || !defAcct.Restrictions.Restricted {
		t.Fatalf("default account = %+v", defAcct)
	}

	// 3. Probing a brand-new account returns signedOut=true and leaves no directory behind.
	var probe AccountProbeResult
	if err := node.Call(ctx, "account-probe", map[string]any{"provider": "acctA", "discover": true}, &probe); err != nil {
		t.Fatalf("probe unsigned: %v", err)
	}
	if !probe.SignedOut {
		t.Fatalf("expected signedOut=true, got %+v", probe)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "accounts", "acctA")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("probe should not create account dir, err=%v", err)
	}

	// 4. Sign in acctA as alice@example.com via headless OAuth challenge.
	challengeCode = "alice@example.com"
	var signIn AccountSignInResult
	if err := node.Call(ctx, "account-sign-in", map[string]any{"out": "si-1", "provider": "acctA"}, &signIn); err != nil {
		t.Fatalf("account-sign-in acctA: %v", err)
	}
	if !signIn.SignedIn || signIn.Account == nil || signIn.Account.Email != "alice@example.com" || len(signIn.Models) == 0 {
		t.Fatalf("signIn acctA = %+v", signIn)
	}
	if !strings.HasPrefix(sawURL, "https://accounts.google.com/") {
		t.Fatalf("unexpected OAuth URL: %q", sawURL)
	}
	// Both unified and legacy token names must be present (hard-linked).
	acctAData := filepath.Join(pluginDir, "accounts", "acctA", "home", ".gemini", "antigravity-cli")
	for _, name := range tokenNames {
		fi, err := os.Lstat(filepath.Join(acctAData, name))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			t.Fatalf("missing token %s: %v", name, err)
		}
	}

	// 5. Sign in acctB as pro@example.com and verify account-specific models + plan limits.
	challengeCode = "pro@example.com"
	var signInB AccountSignInResult
	if err := node.Call(ctx, "account-sign-in", map[string]any{"out": "si-2", "provider": "acctB"}, &signInB); err != nil {
		t.Fatalf("account-sign-in acctB: %v", err)
	}
	if !signInB.SignedIn || len(signInB.Models) != 2 {
		t.Fatalf("signIn acctB = %+v", signInB)
	}
	var modelsB struct {
		Models []Model `json:"models"`
	}
	if err := node.Call(ctx, "account-models", map[string]any{"provider": "acctB"}, &modelsB); err != nil {
		t.Fatalf("account-models acctB: %v", err)
	}
	if len(modelsB.Models) != 2 {
		t.Fatalf("account-models acctB = %+v, want 2 models", modelsB.Models)
	}
	var limA, limB struct {
		Windows []LimitWindow `json:"windows"`
	}
	if err := node.Call(ctx, "plan-limits", map[string]any{"provider": localAccountProvider("acctA")}, &limA); err != nil {
		t.Fatalf("plan-limits acctA: %v", err)
	}
	if err := node.Call(ctx, "plan-limits", map[string]any{"provider": localAccountProvider("acctB")}, &limB); err != nil {
		t.Fatalf("plan-limits acctB: %v", err)
	}
	if len(limA.Windows) != 1 || len(limB.Windows) != 1 || *limA.Windows[0].UsedFraction == *limB.Windows[0].UsedFraction {
		t.Fatalf("expected distinct per-account usage: A=%+v B=%+v", limA.Windows, limB.Windows)
	}

	// 6. Re-login guards: missing expectedEmail, wrong email, verification URL, rejected code, default mutated.
	challengeCode = "other@example.com"
	var relogMissing AccountSignInResult
	if err := node.Call(ctx, "account-sign-in", map[string]any{"out": "si-3", "provider": "acctA"}, &relogMissing); err != nil {
		t.Fatalf("relogin missing email: %v", err)
	}
	if relogMissing.SignedIn || relogMissing.Problem != errSignInMissingEmail {
		t.Fatalf("relogin missing email = %+v", relogMissing)
	}

	var relogWrong AccountSignInResult
	if err := node.Call(ctx, "account-sign-in", map[string]any{"out": "si-4", "provider": "acctA", "expectedEmail": "alice@example.com"}, &relogWrong); err != nil {
		t.Fatalf("relogin wrong email: %v", err)
	}
	if relogWrong.SignedIn || relogWrong.Problem != errSignInDifferentEmail {
		t.Fatalf("relogin wrong email = %+v", relogWrong)
	}

	challengeCode = "VERIFY_CODE"
	var verifyRes AccountSignInResult
	if err := node.Call(ctx, "account-sign-in", map[string]any{"out": "si-5", "provider": "acctC"}, &verifyRes); err != nil {
		t.Fatalf("verify sign-in: %v", err)
	}
	if verifyRes.Problem != errSignInVerification || verifyRes.VerificationURL != "https://accounts.google.com/verify/challenge?id=999" {
		t.Fatalf("verifyRes = %+v", verifyRes)
	}

	challengeCode = "BAD_CODE"
	var badRes AccountSignInResult
	if err := node.Call(ctx, "account-sign-in", map[string]any{"out": "si-6", "provider": "acctC"}, &badRes); err != nil {
		t.Fatalf("bad code sign-in: %v", err)
	}
	if badRes.Problem != errSignInRejectedCode {
		t.Fatalf("badRes = %+v", badRes)
	}

	challengeCode = "MUTATE_DEFAULT"
	var mutateRes AccountSignInResult
	if err := node.Call(ctx, "account-sign-in", map[string]any{"out": "si-7", "provider": "acctC"}, &mutateRes); err != nil {
		t.Fatalf("mutate default sign-in: %v", err)
	}
	if mutateRes.Problem != errSignInDefaultChanged {
		t.Fatalf("mutateRes = %+v", mutateRes)
	}
	// Restore default token for remaining assertions.
	if err := os.WriteFile(defaultToken, []byte("default@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 7. Crash recovery: simulate interrupted token swap leaving .login-prev on acctA.
	if err := os.Mkdir(filepath.Join(acctAData, previousTokens), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(acctAData, unifiedTokenFile), filepath.Join(acctAData, previousTokens, unifiedTokenFile)); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(acctAData, oauthTokenFile))
	if err := os.WriteFile(filepath.Join(acctAData, unifiedTokenFile), []byte("corrupted@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var recoveredProbe AccountProbeResult
	if err := node.Call(ctx, "account-probe", map[string]any{"provider": "acctA", "discover": false}, &recoveredProbe); err != nil {
		t.Fatalf("probe after interrupted swap: %v", err)
	}
	if recoveredProbe.SignedOut || recoveredProbe.Account == nil || recoveredProbe.Account.Email != "alice@example.com" {
		t.Fatalf("expected crash recovery to restore alice@example.com, got %+v", recoveredProbe)
	}

	// 8. Delete acctB cleanly and verify it is gone while acctA and default remain intact.
	if err := node.Call(ctx, "account-delete", map[string]any{"provider": "acctB"}, nil); err != nil {
		t.Fatalf("account-delete acctB: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "accounts", "acctB")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("acctB dir still exists after delete: %v", err)
	}
	var probeB AccountProbeResult
	if err := node.Call(ctx, "account-probe", map[string]any{"provider": "acctB"}, &probeB); err != nil || !probeB.SignedOut {
		t.Fatalf("probe deleted acctB = (%+v, %v)", probeB, err)
	}
}

func TestAccountEnvIsolationAndDarwinWrappers(t *testing.T) {
	tmp := t.TempDir()
	realHome := filepath.Join(tmp, "realhome")
	fakeBin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(filepath.Join(realHome, ".config", "git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realHome, ".gemini"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fakeBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realHome, ".gitconfig"), []byte("[user]\n\tname = Test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeGit := filepath.Join(fakeBin, "git")
	if err := os.WriteFile(fakeGit, []byte("#!/bin/sh\nprintf 'HOME=%s XDG=%s\\n' \"$HOME\" \"${XDG_CONFIG_HOME:-unset}\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	p := New(nil, "/usr/local/bin/vandra-agy-plugin")
	p.dir = filepath.Join(tmp, "plugin")
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p.realHome = realHome
	p.wrapOS = "darwin"
	p.baseEnv = []string{
		"HOME=" + realHome,
		"PATH=" + fakeBin + ":/usr/bin:/bin",
		"GEMINI_API_KEY=secret-key",
		"XDG_CONFIG_HOME=" + filepath.Join(realHome, ".xdg-cfg"),
	}

	_, acctHome, _, wrapperBin, err := p.prepareAccountHome("acct1")
	if err != nil {
		t.Fatalf("prepareAccountHome: %v", err)
	}
	// .gemini must NEVER be symlinked to realHome.
	if fi, err := os.Lstat(filepath.Join(acctHome, ".gemini")); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf(".gemini must be a real directory, got (%v, %v)", fi, err)
	}
	// vandra-bridge MCP config must be installed inside the isolated account home.
	if _, err := os.Stat(filepath.Join(acctHome, ".gemini", "config", "plugins", "vandra-bridge", "mcp_config.json")); err != nil {
		t.Fatalf("missing isolated vandra-bridge mcp_config.json: %v", err)
	}
	// GIT_CONFIG_GLOBAL must NOT be set when darwin git wrapper is present (#58).
	envMap := p.accountEnvMap(acctHome, wrapperBin)
	if envMap["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] != "1" || envMap["HOME"] != acctHome || envMap["GEMINI_API_KEY"] != "" {
		t.Fatalf("unexpected accountEnvMap: %+v", envMap)
	}
	if _, hasGitGlobal := envMap["GIT_CONFIG_GLOBAL"]; hasGitGlobal {
		t.Fatalf("GIT_CONFIG_GLOBAL must not be set when macOS git wrapper exists")
	}
	// Wrapped git restores realHome when HOME == acctHome.
	cmd := exec.Command(filepath.Join(wrapperBin, "git"))
	cmd.Env = []string{"HOME=" + acctHome, "XDG_CONFIG_HOME=" + filepath.Join(acctHome, ".config")}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "HOME="+realHome) {
		t.Fatalf("wrapped git (acctHome) = (%q, %v)", string(out), err)
	}
	// Wrapped git preserves a custom HOME set by a hook/test script.
	customHome := filepath.Join(tmp, "custom-home")
	cmd2 := exec.Command(filepath.Join(wrapperBin, "git"))
	cmd2.Env = []string{"HOME=" + customHome, "XDG_CONFIG_HOME=" + filepath.Join(customHome, ".config")}
	out2, err := cmd2.CombinedOutput()
	if err != nil || !strings.Contains(string(out2), "HOME="+customHome) {
		t.Fatalf("wrapped git (customHome) = (%q, %v)", string(out2), err)
	}
}

func TestAccountTransferRoundTripConflictAndRecovery(t *testing.T) {
	tmp := t.TempDir()
	defaultData := filepath.Join(tmp, "default-data")
	pluginDir := filepath.Join(tmp, "plugin")
	if err := os.MkdirAll(defaultData, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}

	p := New(nil, "")
	p.dir = pluginDir
	p.appDataDir = defaultData

	native := "conv-0001"
	cliA, err := ensureDirChain(pluginDir, "accounts", "acctA", "home", ".gemini", "antigravity-cli")
	if err != nil {
		t.Fatal(err)
	}
	cliB, err := ensureDirChain(pluginDir, "accounts", "acctB", "home", ".gemini", "antigravity-cli")
	if err != nil {
		t.Fatal(err)
	}
	// Seed SQLite DB (in WAL mode if sqlite3 is present), annotations, and brain transcript on acctA.
	if err := os.MkdirAll(filepath.Join(cliA, "conversations"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cliA, "annotations"), 0o700); err != nil {
		t.Fatal(err)
	}
	brainLogsA := filepath.Join(cliA, "brain", native, ".system_generated", "logs")
	if err := os.MkdirAll(brainLogsA, 0o700); err != nil {
		t.Fatal(err)
	}
	dbA := filepath.Join(cliA, "conversations", native+".db")
	if sqliteBin, lookErr := exec.LookPath("sqlite3"); lookErr == nil {
		sqlCmd := exec.Command(sqliteBin, dbA, "PRAGMA journal_mode=WAL; CREATE TABLE steps(id INT, body TEXT); INSERT INTO steps VALUES(1, 'from-acctA');")
		if out, err := sqlCmd.CombinedOutput(); err != nil {
			t.Fatalf("seed sqlite: %v (%s)", err, string(out))
		}
	} else {
		if err := os.WriteFile(dbA, []byte("mock-db-v1"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cliA, "annotations", native+".pbtxt"), []byte("note: alpha\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brainLogsA, "transcript.jsonl"), []byte(`{"step_index":0,"type":"USER_INPUT","content":"hello"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()

	// 1. Transfer acctA -> acctB and commit finish.
	if err := p.accountTransfer(ctx, native, "acctA", "acctB"); err != nil {
		t.Fatalf("transfer A->B: %v", err)
	}
	if err := p.accountTransferFinish(ctx, native, "acctA", "acctB", true); err != nil {
		t.Fatalf("transfer finish A->B: %v", err)
	}
	// Verify DB, annotation, and transcript arrived on acctB.
	dbB := filepath.Join(cliB, "conversations", native+".db")
	if sqliteBin, lookErr := exec.LookPath("sqlite3"); lookErr == nil {
		out, err := exec.Command(sqliteBin, dbB, "SELECT body FROM steps WHERE id=1;").CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "from-acctA" {
			t.Fatalf("sqlite on acctB = (%q, %v)", string(out), err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(cliB, "brain", native, ".system_generated", "logs", "transcript.jsonl")); err != nil || !strings.Contains(string(b), "hello") {
		t.Fatalf("transcript on acctB = (%q, %v)", string(b), err)
	}
	// Stage dirs must be cleaned up after commit.
	if entries, _ := os.ReadDir(cliB); len(entries) > 0 {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), transferStagePrefix) {
				t.Fatalf("leftover stage dir %q on acctB", e.Name())
			}
		}
	}

	// 2. Continue conversation on acctB (append new step) and transfer B -> A cleanly.
	if sqliteBin, lookErr := exec.LookPath("sqlite3"); lookErr == nil {
		if out, err := exec.Command(sqliteBin, dbB, "INSERT INTO steps VALUES(2, 'from-acctB');").CombinedOutput(); err != nil {
			t.Fatalf("update acctB sqlite: %v (%s)", err, string(out))
		}
	}
	if err := p.accountTransfer(ctx, native, "acctB", "acctA"); err != nil {
		t.Fatalf("transfer B->A: %v", err)
	}
	if err := p.accountTransferFinish(ctx, native, "acctB", "acctA", true); err != nil {
		t.Fatalf("transfer finish B->A: %v", err)
	}
	if sqliteBin, lookErr := exec.LookPath("sqlite3"); lookErr == nil {
		out, err := exec.Command(sqliteBin, dbA, "SELECT body FROM steps WHERE id=2;").CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "from-acctB" {
			t.Fatalf("sqlite back on acctA = (%q, %v)", string(out), err)
		}
	}

	// 3. External modification on target acctB must cause A -> B transfer to refuse overwriting.
	if err := os.WriteFile(filepath.Join(cliB, "annotations", native+".pbtxt"), []byte("external-edit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.accountTransfer(ctx, native, "acctA", "acctB"); err == nil || !strings.Contains(err.Error(), "modified since last transfer") {
		t.Fatalf("expected conflict error on modified target, got: %v", err)
	}
}

func TestEnsureTerminalAccountIsolationAndRespawnOnSwitch(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "hc-acct-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "hc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	type runCall struct {
		argv   []string
		env    map[string]string
		labels map[string]string
	}
	var mu sync.Mutex
	var runs []runCall
	live := map[string]runCall{}
	var killed []string
	seq := 0

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				line, err := br.ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct {
					ID     int64          `json:"id"`
					Method string         `json:"method"`
					Params map[string]any `json:"params"`
				}
				if json.Unmarshal(line, &req) != nil {
					return
				}
				reply := func(res any) {
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
					_, _ = conn.Write(append(b, '\n'))
				}
				switch req.Method {
				case "terminal.run":
					rc := runCall{env: map[string]string{}, labels: map[string]string{}}
					for _, a := range req.Params["argv"].([]any) {
						rc.argv = append(rc.argv, a.(string))
					}
					if em, ok := req.Params["env"].(map[string]any); ok {
						for k, v := range em {
							rc.env[k] = v.(string)
						}
					}
					if lm, ok := req.Params["labels"].(map[string]any); ok {
						for k, v := range lm {
							rc.labels[k] = v.(string)
						}
					}
					mu.Lock()
					seq++
					addr := "t" + string(rune('0'+seq))
					runs = append(runs, rc)
					live[addr] = rc
					mu.Unlock()
					reply(map[string]any{"address": addr, "pid": 1000 + seq, "state": "live", "argv": rc.argv, "labels": rc.labels})
				case "terminal.get":
					addr := req.Params["terminal"].(string)
					mu.Lock()
					rc, ok := live[addr]
					mu.Unlock()
					if !ok {
						reply(map[string]any{"address": addr, "state": "finished"})
					} else {
						reply(map[string]any{"address": addr, "state": "live", "argv": rc.argv, "labels": rc.labels})
					}
				case "terminal.list":
					wantLabels := map[string]string{}
					if lm, ok := req.Params["labels"].(map[string]any); ok {
						for k, v := range lm {
							wantLabels[k] = v.(string)
						}
					}
					mu.Lock()
					var out []map[string]any
					for addr, rc := range live {
						match := true
						for k, v := range wantLabels {
							if rc.labels[k] != v {
								match = false
								break
							}
						}
						if match {
							out = append(out, map[string]any{"address": addr, "pid": 1001, "state": "live", "argv": rc.argv, "labels": rc.labels})
						}
					}
					mu.Unlock()
					reply(map[string]any{"terminals": out})
				case "terminal.kill":
					addr := req.Params["terminal"].(string)
					mu.Lock()
					delete(live, addr)
					killed = append(killed, addr)
					mu.Unlock()
					reply(map[string]any{})
				default:
					reply(map[string]any{})
				}
			}(c)
		}
	}()

	tmp := t.TempDir()
	p := New(herdr.NewClient(sock, ""), "")
	p.dir = filepath.Join(tmp, "plugin")
	p.program = "agy"
	p.realHome = filepath.Join(tmp, "realhome")
	if err := os.MkdirAll(filepath.Join(p.dir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Seed valid tokens for acctA and acctB.
	for _, id := range []string{"acctA", "acctB"} {
		d, err := ensureDirChain(p.dir, "accounts", id, "home", ".gemini", "antigravity-cli")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, unifiedTokenFile), []byte(id+"@example.com\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ctx := t.Context()

	// 1. Launching on unsigned acctC returns oauth_expired with SignedOut=false.
	_, err = p.ensureTerminal(ctx, sessionRef{ID: "s-unsigned", Cwd: tmp, Provider: localAccountProvider("acctC")}, 100, 32, herdr.Display{})
	var ke *rpc.KindError
	if !errors.As(err, &ke) || ke.Kind != "oauth_expired" || ke.SignedOut {
		t.Fatalf("unsigned account err = %#v, want oauth_expired with SignedOut=false", err)
	}

	// 2. Launch on acctA: isolated HOME, AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1, vandra_account=acctA.
	stA, err := p.ensureTerminal(ctx, sessionRef{ID: "s1", Cwd: tmp, Native: "conv-9", Provider: localAccountProvider("acctA")}, 100, 32, herdr.Display{})
	if err != nil || stA.accountID != "acctA" {
		t.Fatalf("ensureTerminal acctA = (%+v, %v)", stA, err)
	}
	// Deleting acctA while terminal is live must reject busy!
	if err := p.accountDelete(ctx, "acctA"); !errors.Is(err, errAccountBusy) {
		t.Fatalf("accountDelete while terminal live = %v, want errAccountBusy", err)
	}
	// processes reports provider=acctA.
	procsRes, err := p.handleProcesses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	procs := procsRes.(map[string]any)["processes"].([]map[string]any)
	if len(procs) != 1 || procs[0]["provider"] != "acctA" {
		t.Fatalf("processes = %+v, want provider=acctA", procs)
	}

	// 3. Switching s1 to acctB kills acctA terminal and respawns in acctB isolated HOME with --conversation conv-9.
	stB, err := p.ensureTerminal(ctx, sessionRef{ID: "s1", Cwd: tmp, Native: "conv-9", Provider: localAccountProvider("acctB")}, 100, 32, herdr.Display{})
	if err != nil || stB.accountID != "acctB" {
		t.Fatalf("ensureTerminal acctB = (%+v, %v)", stB, err)
	}
	mu.Lock()
	runCount := len(runs)
	runA, runB := runs[0], runs[1]
	killedCount := len(killed)
	mu.Unlock()
	if runCount != 2 || killedCount != 1 {
		t.Fatalf("runs=%d killed=%d, want 2/1", runCount, killedCount)
	}
	if !strings.Contains(runA.env["HOME"], "accounts/acctA/home") || !strings.Contains(runB.env["HOME"], "accounts/acctB/home") {
		t.Fatalf("isolated HOME mismatch: A=%q B=%q", runA.env["HOME"], runB.env["HOME"])
	}
	if runB.labels[labelAccount] != "acctB" || !strings.Contains(strings.Join(runB.argv, " "), "--conversation conv-9") {
		t.Fatalf("respawned runB = %+v", runB)
	}

	// 4. handleTranscript locates acctB transcript even when provider is omitted.
	tpB := TranscriptPath(p.accountDataDir("acctB"), "conv-9")
	if err := os.MkdirAll(filepath.Dir(tpB), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tpB, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(sessionRef{ID: "s-other", Native: "conv-9"})
	trRes, err := p.handleTranscript(params)
	if err != nil || trRes.(map[string]any)["path"] != tpB {
		t.Fatalf("handleTranscript fallback = (%+v, %v), want %q", trRes, err, tpB)
	}
}
