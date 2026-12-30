//go:build linux || darwin

package agy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/mcpshim"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

const (
	maxStatusOutput = 32 << 10

	errSignInCanceled        = "sign-in canceled"
	errSignInTimeout         = "sign-in timed out"
	errSignInFailed          = "sign-in failed"
	errSignInRollbackFailed  = "sign-in failed and restoring the previous login failed; sign in again or recreate this account"
	errSignInInvalidURL      = "invalid sign-in URL"
	errSignInAlreadyIsolated = "isolated home is already signed in"
	errSignInNoCredFile      = "sign-in did not write an isolated credential file"
	errSignInDefaultChanged  = "default sign-in changed during login; aborted to avoid overwriting it"
	errSignInDifferentEmail  = "signed in with a different email; keeping the existing login"
	errSignInMissingEmail    = "re-login requires a known email; delete and recreate this account"
	errSignInInvalidCode     = "invalid authorization code"
)

var xdgVars = []string{
	"XDG_CONFIG_HOME",
	"XDG_DATA_HOME",
	"XDG_CACHE_HOME",
	"XDG_STATE_HOME",
}

// homeSymlinks are top-level entries from the real home symlinked into an
// added account's isolated HOME when present. Never includes .gemini or Library.
var homeSymlinks = []string{
	".ssh", ".gitconfig", ".git-credentials", ".gitignore_global", ".gnupg",
	".npmrc", ".yarnrc", ".yarnrc.yml", ".bunfig.toml", ".nvm", ".fnm", ".volta", ".bun",
	".netrc", ".pypirc", ".curlrc", ".docker", ".kube", ".aws", ".m2", ".gradle",
	".cargo", ".rustup", ".asdf", ".tool-versions",
}

// configSymlinks are subdirectories under ~/.config symlinked into an added
// account's isolated ~/.config when present. Never includes gemini, antigravity,
// google*, gcloud, or vandra.
var configSymlinks = []string{
	"git", "gh", "npm", "pnpm", "yarn", "pip", "uv", "mise", "go", "nix", "jj",
}

func supportsAgentAccounts() bool { return true }

func (p *Plugin) effectiveWrapOS() string {
	if p.wrapOS != "" {
		return p.wrapOS
	}
	return runtime.GOOS
}

func (p *Plugin) effectiveRealHome() string {
	if p.realHome != "" {
		return p.realHome
	}
	h, _ := os.UserHomeDir()
	return h
}

func (p *Plugin) effectiveBaseEnv() []string {
	if p.baseEnv != nil {
		return p.baseEnv
	}
	return os.Environ()
}

func (p *Plugin) accountDataDir(accountID string) string {
	if accountID == "" {
		return p.appDataDir
	}
	if p.dir == "" {
		return ""
	}
	return filepath.Join(p.dir, "accounts", accountID, "home", ".gemini", "antigravity-cli")
}

// handleAccount serves the "account" RPC for the default (host) agy login.
func (p *Plugin) handleAccount(ctx context.Context) (any, error) {
	env := p.effectiveBaseEnv()
	email, signedIn, err := p.runStatus(ctx, p.dir, env)
	if err != nil {
		acct, restr := accountInfoFor(p.appDataDir, env, "")
		return map[string]any{"account": acct, "restrictions": restr}, nil
	}
	if !signedIn {
		acct, restr := accountInfoFor(p.appDataDir, env, "")
		return map[string]any{"account": acct, "restrictions": restr}, nil
	}
	acct, restr := accountInfoFor(p.appDataDir, env, email)
	return map[string]any{"account": acct, "restrictions": restr}, nil
}

// handleAccountProbe serves "account-probe" for an isolated local account.
func (p *Plugin) handleAccountProbe(ctx context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Provider string `json:"provider"`
		Discover bool   `json:"discover"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	return p.accountProbe(ctx, in.Provider, in.Discover)
}

func (p *Plugin) accountProbe(ctx context.Context, id string, discover bool) (*AccountProbeResult, error) {
	lock, ready, err := p.beginAccountRead(ctx, id, false)
	if err != nil {
		return nil, err
	}
	defer releaseAccount(lock)
	if !ready {
		return p.signedOutProbe(id), nil
	}
	return p.probeLocked(ctx, id, lock, discover)
}

func (p *Plugin) signedOutProbe(id string) *AccountProbeResult {
	p.mu.Lock()
	delete(p.acctModels, id)
	p.mu.Unlock()
	return &AccountProbeResult{SignedOut: true}
}

func (p *Plugin) probeLocked(ctx context.Context, id string, lock *os.File, discover bool) (*AccountProbeResult, error) {
	dir := lock.Name()
	acctHome := filepath.Join(dir, "home")
	settingsDir := filepath.Join(acctHome, ".gemini", "antigravity-cli")
	env := p.accountEnv(acctHome, "")
	email, signedIn, err := p.runStatus(ctx, dir, env, lock)
	if err != nil {
		return nil, err
	}
	if !signedIn {
		return p.signedOutProbe(id), nil
	}
	acct, restr := accountInfoFor(settingsDir, env, email)

	var models []Model
	if discover {
		fetched, merr := FetchModelsEnv(ctx, p.program, env, dir)
		if merr == nil && len(fetched) > 0 {
			models = fetched
			p.mu.Lock()
			p.acctModels[id] = fetched
			p.mu.Unlock()
		}
	}
	if len(models) == 0 {
		p.mu.Lock()
		models = append([]Model(nil), p.acctModels[id]...)
		p.mu.Unlock()
	}
	return &AccountProbeResult{
		Account:      acct,
		Restrictions: restr,
		SignedOut:    false,
		Models:       models,
	}, nil
}

// handleAccountModels serves "account-models" for an isolated local account (or default when provider is empty).
func (p *Plugin) handleAccountModels(ctx context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Provider string `json:"provider"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	if in.Provider == "" {
		return p.handleModels(ctx, false)
	}
	lock, ready, err := p.beginAccountRead(ctx, in.Provider, false)
	if err != nil {
		return nil, err
	}
	defer releaseAccount(lock)
	if !ready {
		return map[string]any{"models": []Model{}}, nil
	}
	p.mu.Lock()
	cached := append([]Model(nil), p.acctModels[in.Provider]...)
	p.mu.Unlock()
	if len(cached) > 0 {
		return map[string]any{"models": cached}, nil
	}
	dir := lock.Name()
	env := p.accountEnv(filepath.Join(dir, "home"), "")
	models, err := FetchModelsEnv(ctx, p.program, env, dir)
	if err != nil {
		return map[string]any{"models": []Model{}}, nil
	}
	p.mu.Lock()
	p.acctModels[in.Provider] = models
	p.mu.Unlock()
	return map[string]any{"models": models}, nil
}

// handlePlanLimits serves "plan-limits" for both the default login and isolated accounts.
func (p *Plugin) handlePlanLimits(ctx context.Context, params json.RawMessage) (any, error) {
	var in struct {
		AfterTurn bool         `json:"afterTurn"`
		Provider  *ProviderRef `json:"provider"`
	}
	if len(params) > 0 && string(params) != "null" {
		if err := rpc.Decode(params, &in); err != nil {
			return nil, err
		}
	}
	id, err := accountIDOf(in.Provider)
	if err != nil {
		return nil, err
	}
	if id == "" {
		return map[string]any{"windows": FetchPlanLimitsEnv(ctx, p.program, p.effectiveBaseEnv(), p.dir)}, nil
	}
	lock, ready, err := p.beginAccountRead(ctx, id, false)
	if err != nil {
		return nil, err
	}
	defer releaseAccount(lock)
	if !ready {
		return map[string]any{"windows": []LimitWindow{}}, nil
	}
	dir := lock.Name()
	env := p.accountEnv(filepath.Join(dir, "home"), "")
	return map[string]any{"windows": FetchPlanLimitsEnv(ctx, p.program, env, dir)}, nil
}

// beginAccountRead acquires a shared lock on accounts/<id>, recovering any
// interrupted login first, and ensures both token filenames are hard-linked.
func (p *Plugin) beginAccountRead(ctx context.Context, id string, create bool) (*os.File, bool, error) {
	if !validAccountID(id) || p.dir == "" {
		return nil, false, errors.New("agy: invalid account directory")
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false, errors.New("agy: plugin is closed")
	}
	if p.deleting[id] || p.signing[id] != nil {
		p.mu.Unlock()
		return nil, false, errAccountBusy
	}
	var err error
	exists := true
	if create {
		_, err = ensureDirChain(p.dir, "accounts", id)
	} else {
		exists, err = verifyRealDirChain(p.dir, "accounts", id)
	}
	p.mu.Unlock()
	if err != nil || !exists {
		return nil, false, err
	}
	dir := filepath.Join(p.dir, "accounts", id)
	lock, err := lockAccountRead(ctx, dir)
	if err != nil {
		return nil, false, err
	}
	ready, err := prepareTokens(filepath.Join(dir, "home", ".gemini", "antigravity-cli"))
	if err != nil {
		_ = lock.Close()
		return nil, false, err
	}
	return lock, ready, nil
}

// handleAccountSignIn serves "account-sign-in" with headless OAuth challenge
// relayed over "output/account-sign-in".
func (p *Plugin) handleAccountSignIn(ctx context.Context, params json.RawMessage) (any, error) {
	var in struct {
		Out           string `json:"out"`
		Provider      string `json:"provider"`
		ExpectedEmail string `json:"expectedEmail"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	return p.accountSignIn(ctx, in.Provider, in.ExpectedEmail, func(chCtx context.Context, ch signInChallenge) (string, error) {
		req := map[string]any{
			"out": in.Out,
			"url": ch.URL,
		}
		if !ch.Expires.IsZero() {
			req["expiresMs"] = ch.Expires.UnixMilli()
		}
		var got struct {
			Code string `json:"code"`
		}
		if err := p.conn.Call(chCtx, "output/account-sign-in", req, &got); err != nil {
			return "", err
		}
		return got.Code, nil
	})
}

func (p *Plugin) accountSignIn(
	ctx context.Context,
	providerID, expectedEmail string,
	challenge func(context.Context, signInChallenge) (string, error),
) (*AccountSignInResult, error) {
	if !validAccountID(providerID) {
		return nil, errors.New("agy: invalid account id")
	}
	if p.dir == "" {
		return nil, errors.New("agy: plugin directory not configured")
	}
	if challenge == nil {
		return nil, errors.New("agy: sign-in challenge handler required")
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("agy: plugin is closed")
	}
	if p.signing[providerID] != nil || p.deleting[providerID] {
		p.mu.Unlock()
		return nil, errAccountBusy
	}
	signCtx, signCancel := context.WithCancel(ctx)
	p.signing[providerID] = signCancel
	p.mu.Unlock()
	defer func() {
		signCancel()
		p.mu.Lock()
		delete(p.signing, providerID)
		p.mu.Unlock()
	}()

	if signCtx.Err() != nil {
		return signInProblem(signCtx, nil), nil
	}
	acctDir, err := ensureDirChain(p.dir, "accounts", providerID)
	if err != nil {
		return &AccountSignInResult{Problem: errSignInFailed}, nil
	}
	lock, err := tryAccountLock(acctDir, syscall.LOCK_EX)
	if errors.Is(err, errAccountBusy) {
		return nil, err
	}
	if err != nil {
		return signInProblem(signCtx, err), nil
	}
	defer releaseAccount(lock)
	if p.accountInUse(signCtx, providerID) {
		return nil, errAccountBusy
	}

	settings, err := recoverLogin(lock)
	if err != nil {
		return &AccountSignInResult{Problem: errSignInFailed}, nil
	}
	wantEmail := strings.TrimSpace(expectedEmail)
	if settings != "" {
		existing, err := tokenFiles(settings)
		if err != nil {
			return &AccountSignInResult{Problem: errSignInFailed}, nil
		}
		if hasToken(existing) && wantEmail == "" {
			return &AccountSignInResult{Problem: errSignInMissingEmail}, nil
		}
	}

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return &AccountSignInResult{Problem: errSignInFailed}, nil
	}
	stagingName := ".login-" + hex.EncodeToString(rnd[:])
	stagingDir, err := ensureDirChain(acctDir, stagingName)
	if err != nil {
		return &AccountSignInResult{Problem: errSignInFailed}, nil
	}
	defer func() { _ = os.RemoveAll(stagingDir) }()

	stagingSettings, err := ensureDirChain(stagingDir, "home", ".gemini", "antigravity-cli")
	if err != nil {
		return &AccountSignInResult{Problem: errSignInFailed}, nil
	}
	if _, err := ensureDirChain(stagingDir, "home", ".config"); err != nil {
		return &AccountSignInResult{Problem: errSignInFailed}, nil
	}
	stagingHome := filepath.Join(stagingDir, "home")

	// Login and status commands NEVER get macOS git/gh PATH wrappers.
	stagingEnv := p.accountEnv(stagingHome, "")
	defaultEnv := p.effectiveBaseEnv()

	// Pre-check 1: record default login state before running login.
	defaultBeforeEmail, defaultBeforeSignedIn, err := p.runStatus(signCtx, p.dir, defaultEnv)
	if err != nil {
		return signInProblem(signCtx, err), nil
	}

	// Pre-check 2: fresh isolated HOME must not report signed in.
	_, isoSignedIn, err := p.runStatus(signCtx, stagingDir, stagingEnv, lock)
	if err != nil {
		return signInProblem(signCtx, err), nil
	}
	if isoSignedIn {
		return &AccountSignInResult{Problem: errSignInAlreadyIsolated}, nil
	}

	// Run headless `agy login --no-browser` in stagingDir.
	if failure := p.runSignInProcess(signCtx, stagingDir, stagingEnv, challenge, lock); failure != nil {
		return failure, nil
	}

	// Post-check 1: staging directory chain and regular credential file must exist.
	if !loginReady(stagingDir) {
		return &AccountSignInResult{Problem: errSignInNoCredFile}, nil
	}

	// Post-check 2: staging HOME must now report signed in.
	newEmail, stagingSignedIn, err := p.runStatus(signCtx, stagingDir, stagingEnv, lock)
	if err != nil {
		return signInProblem(signCtx, err), nil
	}
	if !stagingSignedIn {
		return &AccountSignInResult{Problem: errSignInFailed}, nil
	}

	// Post-check 3: default login must be unchanged.
	defaultAfterEmail, defaultAfterSignedIn, err := p.runStatus(signCtx, p.dir, defaultEnv)
	if err != nil {
		return signInProblem(signCtx, err), nil
	}
	if defaultAfterSignedIn != defaultBeforeSignedIn || !strings.EqualFold(defaultAfterEmail, defaultBeforeEmail) {
		return &AccountSignInResult{Problem: errSignInDefaultChanged}, nil
	}

	// Post-check 4: on re-login, email must match expectedEmail.
	if wantEmail != "" && (newEmail == "" || !strings.EqualFold(newEmail, wantEmail)) {
		return &AccountSignInResult{Problem: errSignInDifferentEmail}, nil
	}

	// Post-check 5 (before swap): discover models in staging HOME.
	if !loginReady(stagingDir) {
		return &AccountSignInResult{Problem: errSignInNoCredFile}, nil
	}
	stagedAcct, stagedRestr := accountInfoFor(stagingSettings, stagingEnv, newEmail)
	stagedModels, _ := FetchModelsEnv(signCtx, p.program, stagingEnv, stagingDir)
	if signCtx.Err() != nil {
		return signInProblem(signCtx, nil), nil
	}

	// Re-check busy/closed right before committing.
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return &AccountSignInResult{Problem: errSignInCanceled}, nil
	}
	p.mu.Unlock()
	if p.accountInUse(signCtx, providerID) {
		return nil, errAccountBusy
	}

	postRes, problem := p.installLogin(signCtx, providerID, lock, stagingName, newEmail)
	if problem != "" {
		return &AccountSignInResult{Problem: problem}, nil
	}
	if len(stagedModels) > 0 {
		p.mu.Lock()
		p.acctModels[providerID] = stagedModels
		p.mu.Unlock()
	}

	acct := stagedAcct
	if acct == nil {
		acct = postRes.Account
	} else if acct.Email == "" && postRes.Account != nil && postRes.Account.Email != "" {
		acct = &AgentAccount{Label: acct.Label, Email: postRes.Account.Email}
	}
	restr := stagedRestr
	if restr == nil {
		restr = postRes.Restrictions
	}
	models := stagedModels
	if len(models) == 0 {
		models = postRes.Models
	}
	return &AccountSignInResult{
		SignedIn:     true,
		Account:      acct,
		Restrictions: restr,
		Models:       models,
	}, nil
}

func loginReady(dir string) bool {
	if ok, err := verifyRealDirChain(dir, "home", ".gemini", "antigravity-cli"); err != nil || !ok {
		return false
	}
	ok, err := prepareTokens(filepath.Join(dir, "home", ".gemini", "antigravity-cli"))
	return err == nil && ok
}

func (p *Plugin) installLogin(ctx context.Context, id string, lock *os.File, staging, email string) (*AccountProbeResult, string) {
	dir := lock.Name()
	target, err := ensureDirChain(dir, "home", ".gemini", "antigravity-cli")
	if err != nil {
		return nil, errSignInFailed
	}
	old, err := tokenFiles(target)
	if err != nil {
		return nil, errSignInFailed
	}

	settings := filepath.Join("home", ".gemini", "antigravity-cli")
	from := filepath.Join(staging, settings)
	if ok, err := verifyRealDirChain(dir, staging, "home", ".gemini", "antigravity-cli"); err != nil || !ok {
		return nil, errSignInFailed
	}
	next, err := tokenFiles(filepath.Join(dir, from))
	if err != nil || !hasToken(next) {
		return nil, errSignInNoCredFile
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errSignInFailed
	}
	defer func() { _ = root.Close() }()
	live, err := root.OpenRoot(settings)
	if err != nil {
		return nil, errSignInFailed
	}
	defer func() { _ = live.Close() }()
	if err := backupTokens(live, old); err != nil {
		if restoreTokens(target) != nil {
			return nil, errSignInRollbackFailed
		}
		return nil, errSignInFailed
	}
	rollback := func() (*AccountProbeResult, string) {
		if checkBackup(live, old) != nil {
			_ = live.Remove(previousTokens)
			return nil, errSignInRollbackFailed
		}
		if restoreTokens(target) != nil {
			return nil, errSignInRollbackFailed
		}
		return nil, signInProblem(ctx, nil).Problem
	}
	for _, file := range next {
		src := filepath.Join(from, file.Name())
		if root.Chmod(src, 0o600) != nil || root.Rename(src, filepath.Join(settings, file.Name())) != nil {
			return rollback()
		}
	}
	if ctx.Err() != nil || !loginReady(dir) {
		return rollback()
	}
	result, err := p.probeLocked(ctx, id, lock, false)
	if err != nil || result.SignedOut || result.Account == nil || !strings.EqualFold(email, result.Account.Email) || ctx.Err() != nil {
		return rollback()
	}
	if checkBackup(live, old) != nil || live.Rename(previousTokens, discardedTokens) != nil {
		return rollback()
	}
	_ = live.RemoveAll(discardedTokens)
	return result, ""
}

// handleAccountDelete serves "account-delete" for an isolated local account.
func (p *Plugin) handleAccountDelete(ctx context.Context, params json.RawMessage) error {
	var in struct {
		Provider string `json:"provider"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return err
	}
	return p.accountDelete(ctx, in.Provider)
}

func (p *Plugin) accountDelete(ctx context.Context, providerID string) error {
	if !validAccountID(providerID) {
		return errors.New("agy: invalid account id")
	}
	if p.dir == "" {
		return errors.New("agy: plugin directory not configured")
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return errors.New("agy: plugin is closed")
	}
	if p.signing[providerID] != nil || p.deleting[providerID] {
		p.mu.Unlock()
		return errAccountBusy
	}
	p.deleting[providerID] = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.deleting, providerID)
		p.mu.Unlock()
	}()

	if err := ctx.Err(); err != nil {
		return err
	}
	accountsDir := filepath.Join(p.dir, "accounts")
	exists, err := verifyRealDirChain(p.dir, "accounts")
	if err != nil {
		return err
	}
	var lock *os.File
	if exists {
		lock, err = tryAccountLock(filepath.Join(accountsDir, providerID), syscall.LOCK_EX)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		defer func() { releaseAccount(lock) }()
	}

	if p.accountInUse(ctx, providerID) {
		return errAccountBusy
	}
	p.mu.Lock()
	delete(p.acctModels, providerID)
	p.mu.Unlock()
	if lock == nil {
		return nil
	}

	root, err := os.OpenRoot(accountsDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.RemoveAll(providerID); err != nil {
		return err
	}
	releaseAccount(lock)
	lock = nil
	p.discardDeletedAccountTransfers(ctx, providerID)
	return nil
}

// accountInUse reports whether any session or live herdr-core terminal is
// actively using providerID.
func (p *Plugin) accountInUse(ctx context.Context, providerID string) bool {
	p.mu.Lock()
	for _, st := range p.sessions {
		if st.accountID == providerID && (st.turning || st.termAddr != "") {
			p.mu.Unlock()
			return true
		}
	}
	p.mu.Unlock()
	if p.backend != nil {
		if terms, err := p.backend.List(ctx, false, map[string]string{labelAgent: agentTag, labelAccount: providerID}); err == nil && len(terms) > 0 {
			return true
		}
	}
	return false
}

func (p *Plugin) recoverAllAccountTokens() {
	p.recoverAllTransfers()
	if p.dir == "" {
		return
	}
	if ok, err := verifyRealDirChain(p.dir, "accounts"); err != nil || !ok {
		return
	}
	accountsDir := filepath.Join(p.dir, "accounts")
	entries, err := os.ReadDir(accountsDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !validAccountID(entry.Name()) {
			continue
		}
		dir := filepath.Join(accountsDir, entry.Name())
		lock, err := tryAccountLock(dir, syscall.LOCK_EX)
		if err == nil {
			_, _ = recoverLogin(lock)
			_ = lock.Close()
		}
	}
}

func checkAccountRead(lock *os.File) error {
	if err := visitStaging(lock, func(string) error { return errRecoveryNeeded }); err != nil {
		return err
	}
	settings, err := accountSettings(lock.Name())
	if err != nil || settings == "" {
		return err
	}
	for _, name := range []string{movingTokens, previousTokens, discardedTokens, oauthTokenBackupFile} {
		if _, err := os.Lstat(filepath.Join(settings, name)); err == nil {
			return errRecoveryNeeded
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func recoverLogin(lock *os.File) (string, error) {
	if err := visitStaging(lock, os.RemoveAll); err != nil {
		return "", err
	}
	settings, err := accountSettings(lock.Name())
	if err != nil || settings == "" {
		return "", err
	}
	return settings, restoreTokens(settings)
}

func accountSettings(dir string) (string, error) {
	if ok, err := verifyRealDirChain(dir, "home", ".gemini", "antigravity-cli"); err != nil || !ok {
		return "", err
	}
	return filepath.Join(dir, "home", ".gemini", "antigravity-cli"), nil
}

func visitStaging(lock *os.File, visit func(string) error) error {
	for {
		entries, err := lock.ReadDir(16)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			suffix, ok := strings.CutPrefix(entry.Name(), ".login-")
			if !ok || !entry.IsDir() || len(suffix) != 32 {
				continue
			}
			if _, err := hex.DecodeString(suffix); err != nil {
				continue
			}
			if err := visit(filepath.Join(lock.Name(), entry.Name())); err != nil {
				return err
			}
		}
	}
}

func (p *Plugin) runStatus(ctx context.Context, dir string, env []string, extraFiles ...*os.File) (email string, signedIn bool, err error) {
	timeout := p.statusTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(p.program, "login", "--status")
	var out cappedBuffer
	out.max = maxStatusOutput
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = env
	cmd.ExtraFiles = extraFiles
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second

	if err := cmd.Start(); err != nil {
		return "", false, err
	}
	defer killProcessGroup(cmd)
	stop := context.AfterFunc(tctx, func() { killProcessGroup(cmd) })
	waitErr := cmd.Wait()
	if !stop() {
		return "", false, tctx.Err()
	}
	if out.over {
		return "", false, errors.New("agy: status output exceeded bound")
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return "", false, nil
		}
		return "", false, waitErr
	}
	email, signedIn = parseStatusOutput(out.buf.Bytes())
	return email, signedIn, nil
}

func (p *Plugin) prepareAccountHome(id string) (acctDir, acctHome, settingsDir, wrapperBin string, err error) {
	acctDir, err = ensureDirChain(p.dir, "accounts", id)
	if err != nil {
		return "", "", "", "", err
	}
	settingsDir, err = ensureDirChain(acctDir, "home", ".gemini", "antigravity-cli")
	if err != nil {
		return "", "", "", "", err
	}
	configDir, err := ensureDirChain(acctDir, "home", ".config")
	if err != nil {
		return "", "", "", "", err
	}
	acctHome = filepath.Join(acctDir, "home")

	realHome := p.effectiveRealHome()
	if realHome != "" {
		if err := syncSymlinkList(realHome, acctHome, homeSymlinks); err != nil {
			return "", "", "", "", err
		}
		realConfig := filepath.Join(realHome, ".config")
		if err := syncSymlinkList(realConfig, configDir, configSymlinks); err != nil {
			return "", "", "", "", err
		}
	}
	if p.selfBinary != "" {
		if err := mcpshim.EnsureAGYPluginConfigAt(filepath.Join(acctHome, ".gemini"), p.selfBinary); err != nil {
			return "", "", "", "", err
		}
	}
	if p.effectiveWrapOS() == "darwin" && realHome != "" {
		wrapperBin, err = p.prepareDarwinWrappers(acctDir, acctHome)
		if err != nil {
			return "", "", "", "", err
		}
	}
	return acctDir, acctHome, settingsDir, wrapperBin, nil
}

func (p *Plugin) accountEnvMap(acctHome, wrapperBin string) map[string]string {
	realHome := p.effectiveRealHome()
	wrapOS := p.effectiveWrapOS()
	baseEnv := p.effectiveBaseEnv()

	env := map[string]string{
		"HOME":                             acctHome,
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "1",
		"AGY_CLI_OSC7501":                  "on",
		"ANTIGRAVITY_APP_DATA_DIR":         filepath.Join(acctHome, ".gemini", "antigravity-cli"),
		"ANTIGRAVITY_GEMINI_DIR":           filepath.Join(acctHome, ".gemini"),
		"JETSKI_APP_DATA_DIR":              filepath.Join(acctHome, ".gemini", "antigravity-cli"),
		// Neutralize inherited API key and XDG variables in herdr-core's daemon env.
		"GEMINI_API_KEY":            "",
		"GOOGLE_API_KEY":            "",
		"GOOGLE_GEMINI_BASE_URL":    "",
		"GOOGLE_GENAI_USE_VERTEXAI": "",
		"XDG_CONFIG_HOME":           filepath.Join(acctHome, ".config"),
		"XDG_DATA_HOME":             filepath.Join(acctHome, ".local", "share"),
		"XDG_CACHE_HOME":            filepath.Join(acctHome, ".cache"),
		"XDG_STATE_HOME":            filepath.Join(acctHome, ".local", "state"),
	}
	if v, ok := envLookup(baseEnv, "AGY_CLI_OSC7501"); ok && v != "" {
		env["AGY_CLI_OSC7501"] = v
	}
	if v, ok := envLookup(baseEnv, "AGY_CLI_OSC7501_MESSAGES"); ok && v != "" {
		env["AGY_CLI_OSC7501_MESSAGES"] = v
	}
	if wrapOS == "linux" {
		env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/dev/null"
		env["GNOME_KEYRING_CONTROL"] = ""
		env["GNOME_KEYRING_PID"] = ""
	}
	setIfUnsetAndExists := func(key, target string) {
		if realHome == "" {
			return
		}
		if cur, ok := envLookup(baseEnv, key); ok && cur != "" {
			return
		}
		if _, err := os.Stat(target); err == nil {
			env[key] = target
		}
	}
	// Hooks may refuse GIT_CONFIG_GLOBAL; on macOS the wrapped git restores HOME
	// to find .gitconfig and .config/git naturally (matching vandra #58).
	if _, err := os.Stat(filepath.Join(wrapperBin, "git")); wrapperBin == "" || err != nil {
		setIfUnsetAndExists("GIT_CONFIG_GLOBAL", filepath.Join(realHome, ".gitconfig"))
	}
	setIfUnsetAndExists("NPM_CONFIG_USERCONFIG", filepath.Join(realHome, ".npmrc"))
	setIfUnsetAndExists("NPM_CONFIG_CACHE", filepath.Join(realHome, ".npm"))
	setIfUnsetAndExists("GOPATH", filepath.Join(realHome, "go"))
	setIfUnsetAndExists("GOMODCACHE", filepath.Join(realHome, "go", "pkg", "mod"))
	setIfUnsetAndExists("CARGO_HOME", filepath.Join(realHome, ".cargo"))
	setIfUnsetAndExists("RUSTUP_HOME", filepath.Join(realHome, ".rustup"))
	if wrapOS == "darwin" {
		setIfUnsetAndExists("GOCACHE", filepath.Join(realHome, "Library", "Caches", "go-build"))
		setIfUnsetAndExists("PIP_CACHE_DIR", filepath.Join(realHome, "Library", "Caches", "pip"))
		setIfUnsetAndExists("UV_CACHE_DIR", filepath.Join(realHome, "Library", "Caches", "uv"))
	} else {
		setIfUnsetAndExists("GOCACHE", filepath.Join(realHome, ".cache", "go-build"))
		setIfUnsetAndExists("PIP_CACHE_DIR", filepath.Join(realHome, ".cache", "pip"))
		setIfUnsetAndExists("UV_CACHE_DIR", filepath.Join(realHome, ".cache", "uv"))
	}
	if wrapperBin != "" {
		curPath := envValue(baseEnv, "PATH")
		if curPath != "" {
			env["PATH"] = wrapperBin + string(os.PathListSeparator) + curPath
		} else {
			env["PATH"] = wrapperBin
		}
	}
	return env
}

func (p *Plugin) accountEnv(acctHome, wrapperBin string) []string {
	type entry struct {
		key, val string
	}
	var entries []entry
	idx := map[string]int{}
	set := func(k, v string) {
		if i, ok := idx[k]; ok {
			entries[i].val = v
			return
		}
		idx[k] = len(entries)
		entries = append(entries, entry{key: k, val: v})
	}
	wrapOS := p.effectiveWrapOS()
	isStripped := func(k string) bool {
		switch k {
		case "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GEMINI_BASE_URL", "GOOGLE_GENAI_USE_VERTEXAI",
			"ANTIGRAVITY_APP_DATA_DIR", "ANTIGRAVITY_GEMINI_DIR", "JETSKI_APP_DATA_DIR",
			"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME":
			return true
		}
		if wrapOS == "linux" {
			if k == "GNOME_KEYRING_CONTROL" || k == "GNOME_KEYRING_PID" || strings.HasPrefix(k, "KWALLET_") {
				return true
			}
		}
		return false
	}
	baseEnv := p.effectiveBaseEnv()
	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || isStripped(k) {
			continue
		}
		set(k, v)
	}

	set("HOME", acctHome)
	set("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")
	set("ANTIGRAVITY_APP_DATA_DIR", filepath.Join(acctHome, ".gemini", "antigravity-cli"))
	set("ANTIGRAVITY_GEMINI_DIR", filepath.Join(acctHome, ".gemini"))
	set("JETSKI_APP_DATA_DIR", filepath.Join(acctHome, ".gemini", "antigravity-cli"))
	if wrapOS == "linux" {
		set("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
	}

	realHome := p.effectiveRealHome()
	setIfUnsetAndExists := func(key, target string) {
		if realHome == "" {
			return
		}
		if i, ok := idx[key]; ok && entries[i].val != "" {
			return
		}
		if _, err := os.Stat(target); err == nil {
			set(key, target)
		}
	}
	if _, err := os.Stat(filepath.Join(wrapperBin, "git")); wrapperBin == "" || err != nil {
		setIfUnsetAndExists("GIT_CONFIG_GLOBAL", filepath.Join(realHome, ".gitconfig"))
	}
	setIfUnsetAndExists("NPM_CONFIG_USERCONFIG", filepath.Join(realHome, ".npmrc"))
	setIfUnsetAndExists("NPM_CONFIG_CACHE", filepath.Join(realHome, ".npm"))
	setIfUnsetAndExists("GOPATH", filepath.Join(realHome, "go"))
	setIfUnsetAndExists("GOMODCACHE", filepath.Join(realHome, "go", "pkg", "mod"))
	setIfUnsetAndExists("CARGO_HOME", filepath.Join(realHome, ".cargo"))
	setIfUnsetAndExists("RUSTUP_HOME", filepath.Join(realHome, ".rustup"))
	if wrapOS == "darwin" {
		setIfUnsetAndExists("GOCACHE", filepath.Join(realHome, "Library", "Caches", "go-build"))
		setIfUnsetAndExists("PIP_CACHE_DIR", filepath.Join(realHome, "Library", "Caches", "pip"))
		setIfUnsetAndExists("UV_CACHE_DIR", filepath.Join(realHome, "Library", "Caches", "uv"))
	} else {
		setIfUnsetAndExists("GOCACHE", filepath.Join(realHome, ".cache", "go-build"))
		setIfUnsetAndExists("PIP_CACHE_DIR", filepath.Join(realHome, ".cache", "pip"))
		setIfUnsetAndExists("UV_CACHE_DIR", filepath.Join(realHome, ".cache", "uv"))
	}
	if wrapperBin != "" {
		curPath := ""
		if i, ok := idx["PATH"]; ok {
			curPath = entries[i].val
		}
		if curPath != "" {
			set("PATH", wrapperBin+string(os.PathListSeparator)+curPath)
		} else {
			set("PATH", wrapperBin)
		}
	}

	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.key + "=" + e.val
	}
	return out
}

func (p *Plugin) prepareDarwinWrappers(acctDir, acctHome string) (string, error) {
	binDir, err := ensureRealDirPath(acctDir, "bin")
	if err != nil {
		return "", err
	}
	realHome := p.effectiveRealHome()
	if strings.ContainsAny(realHome, "\x00\n\r") {
		return "", errors.New("agy: invalid home path")
	}
	baseEnv := p.effectiveBaseEnv()
	var xdgBlock strings.Builder
	for _, key := range xdgVars {
		val, ok := envLookup(baseEnv, key)
		if ok && !strings.ContainsAny(val, "\x00\n\r") {
			fmt.Fprintf(&xdgBlock, "export %s=%s\n", key, shellQuote(val))
		} else {
			fmt.Fprintf(&xdgBlock, "unset %s\n", key)
		}
	}
	accountsPrefix := filepath.Clean(filepath.Join(p.dir, "accounts"))
	pathEnv := envValue(baseEnv, "PATH")
	for _, tool := range []string{"git", "gh"} {
		wrapperPath := filepath.Join(binDir, tool)
		if fi, err := os.Lstat(wrapperPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			_ = os.Remove(wrapperPath)
		}
		realBin := lookPathExcluding(tool, pathEnv, accountsPrefix)
		if realBin == "" || strings.ContainsAny(realBin, "\x00\n\r") {
			_ = os.Remove(wrapperPath)
			continue
		}
		script := fmt.Sprintf(`#!/bin/sh
if [ "$HOME" = %s ]; then
export HOME=%s
%sfi
exec %s "$@"
`, shellQuote(acctHome), shellQuote(realHome), xdgBlock.String(), shellQuote(realBin))
		if err := writeExecutableFile(binDir, tool, wrapperPath, []byte(script)); err != nil {
			return "", err
		}
	}
	return binDir, nil
}

func ensureRealDir(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.Mkdir(path, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return mkErr
		}
		fi, err = os.Lstat(path)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("agy: account path is not a real directory")
	}
	return nil
}

func ensureRealDirPath(base, name string) (string, error) {
	p := filepath.Join(base, name)
	if err := ensureRealDir(p); err != nil {
		return "", err
	}
	return p, nil
}

func ensureDirChain(base string, parts ...string) (string, error) {
	cur := base
	for _, part := range parts {
		cur = filepath.Join(cur, part)
		if err := ensureRealDir(cur); err != nil {
			return "", err
		}
	}
	return cur, nil
}

func verifyRealDirChain(base string, parts ...string) (bool, error) {
	cur := base
	for _, part := range parts {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return false, errors.New("agy: account path is not a real directory")
		}
	}
	return true, nil
}

func syncSymlinkList(srcDir, dstDir string, names []string) error {
	for _, name := range names {
		src := filepath.Join(srcDir, name)
		dst := filepath.Join(dstDir, name)
		_, srcErr := os.Lstat(src)
		srcExists := srcErr == nil
		if srcErr != nil && !errors.Is(srcErr, os.ErrNotExist) {
			continue
		}
		fi, dstErr := os.Lstat(dst)
		if !srcExists {
			if dstErr == nil && fi.Mode()&os.ModeSymlink != 0 {
				_ = os.Remove(dst)
			}
			continue
		}
		if errors.Is(dstErr, os.ErrNotExist) {
			if err := os.Symlink(src, dst); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			continue
		}
		if dstErr != nil {
			return dstErr
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		target, err := os.Readlink(dst)
		if err != nil || target != src {
			if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := os.Symlink(src, dst); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		}
	}
	return nil
}

func writeExecutableFile(dir, tool, path string, content []byte) error {
	f, err := os.CreateTemp(dir, "."+tool+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o700); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func lookPathExcluding(name, pathEnv, excludePrefix string) string {
	resolvedExclude := excludePrefix
	if r, err := filepath.EvalSymlinks(excludePrefix); err == nil {
		resolvedExclude = filepath.Clean(r)
	}
	inExcluded := func(dir string) bool {
		clean := filepath.Clean(dir)
		if clean == excludePrefix || strings.HasPrefix(clean, excludePrefix+string(os.PathSeparator)) {
			return true
		}
		if r, err := filepath.EvalSymlinks(clean); err == nil {
			rc := filepath.Clean(r)
			if rc == resolvedExclude || strings.HasPrefix(rc, resolvedExclude+string(os.PathSeparator)) {
				return true
			}
		}
		return false
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" || inExcluded(dir) {
			continue
		}
		cand := filepath.Join(dir, name)
		fi, err := os.Stat(cand)
		if err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(cand); err == nil {
			if inExcluded(filepath.Dir(resolved)) {
				continue
			}
		}
		abs, err := filepath.Abs(cand)
		if err != nil {
			continue
		}
		return abs
	}
	return ""
}
