//go:build linux || darwin

package agy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	maxSignInCode   = 4 << 10
	maxSignInOutput = 64 << 10

	errSignInVerification = "account verification required"
	errSignInRejectedCode = "authorization code is invalid or expired"
	errSignInStart        = "could not start sign-in. Try again"
	errSignInExchange     = "could not complete authorization. Request a new code and try again"
)

var (
	reSignInANSI         = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))`)
	reVerifyRequired     = regexp.MustCompile(`(?i)\baccount\s+verification\s+is\s+required\b`)
	reRejectedSignInCode = regexp.MustCompile(`(?i)\b(?:invalid_grant|code (?:is |has )?(?:invalid|expired)|(?:invalid|expired) (?:authorization )?code)\b`)
)

// signInChallenge carries the headless Google OAuth URL for output/account-sign-in.
type signInChallenge struct {
	URL     string
	Expires time.Time
}

// loginFailure maps stderr to an allowlisted fixed problem string. Only a
// validated Google verification URL following the verification prompt may
// leave the plugin.
func loginFailure(stderr *cappedBuffer, fallback, submitted string) *AccountSignInResult {
	res := &AccountSignInResult{Problem: fallback}
	if stderr.over {
		return res
	}
	message := reSignInANSI.ReplaceAllString(stderr.buf.String(), "")
	if loc := reVerifyRequired.FindStringIndex(message); loc != nil {
		res.Problem = errSignInVerification
		for _, field := range strings.Fields(message[loc[1]:]) {
			if candidate := trimURLField(field); validProviderVerificationURL(candidate, submitted) {
				res.VerificationURL = strings.Clone(candidate)
				break
			}
		}
	} else if reRejectedSignInCode.MatchString(message) {
		res.Problem = errSignInRejectedCode
	}
	return res
}

func signInProblem(ctx context.Context, err error) *AccountSignInResult {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return &AccountSignInResult{Problem: errSignInCanceled}
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return &AccountSignInResult{Problem: errSignInTimeout}
	default:
		return &AccountSignInResult{Problem: errSignInFailed}
	}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	_ = cmd.Process.Kill()
}

func (p *Plugin) runSignInProcess(
	ctx context.Context,
	stagingDir string,
	stagingEnv []string,
	challenge func(context.Context, signInChallenge) (string, error),
	extraFiles ...*os.File,
) *AccountSignInResult {
	timeout := p.signInTimeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	lctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(p.program, "login", "--no-browser")
	cmd.Dir = stagingDir
	cmd.Env = stagingEnv
	cmd.ExtraFiles = extraFiles
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr := &cappedBuffer{max: maxSignInOutput}
	cmd.Stderr = stderr
	cmd.WaitDelay = time.Second

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return &AccountSignInResult{Problem: errSignInStart}
	}
	pr, pw := io.Pipe()
	cmd.Stdout = pw

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = pr.Close()
		_ = pw.Close()
		return &AccountSignInResult{Problem: errSignInStart}
	}
	stop := context.AfterFunc(lctx, func() { killProcessGroup(cmd) })
	defer stop()

	waitCh := make(chan bool, 1)
	go func() { waitCh <- cmd.Wait() == nil }()

	type urlEvent struct {
		url     string
		problem string
	}
	urlCh := make(chan urlEvent, 1)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		authURL, problem := readSignInURL(pr)
		urlCh <- urlEvent{url: authURL, problem: problem}
		_, _ = io.Copy(io.Discard, pr)
	}()

	finish := func(waited bool) {
		_ = stdin.Close()
		killProcessGroup(cmd)
		if !waited {
			<-waitCh
		}
		_ = pw.Close()
		<-readDone
		_ = pr.Close()
	}

	var code string
	failed := func(fallback string) *AccountSignInResult {
		if lctx.Err() != nil {
			return signInProblem(lctx, nil)
		}
		if fallback == errSignInInvalidURL {
			return &AccountSignInResult{Problem: fallback}
		}
		return loginFailure(stderr, fallback, code)
	}

	var authURL string
	select {
	case ev := <-urlCh:
		if ev.problem != "" {
			finish(false)
			return failed(ev.problem)
		}
		authURL = ev.url
	case <-waitCh:
		finish(true)
		if ev := <-urlCh; ev.problem != "" {
			return failed(ev.problem)
		}
		return failed(errSignInStart)
	case <-lctx.Done():
		finish(false)
		return signInProblem(lctx, nil)
	}

	chCtx, chCancel := context.WithCancel(lctx)
	type codeEvent struct {
		code string
		err  error
	}
	codeCh := make(chan codeEvent, 1)
	go func() {
		deadline, _ := lctx.Deadline()
		c, cerr := challenge(chCtx, signInChallenge{URL: authURL, Expires: deadline})
		codeCh <- codeEvent{code: c, err: cerr}
	}()

	var rawCode string
	select {
	case ce := <-codeCh:
		chCancel()
		if ce.err != nil {
			finish(false)
			if lctx.Err() != nil {
				return signInProblem(lctx, nil)
			}
			return &AccountSignInResult{Problem: errSignInCanceled}
		}
		rawCode = ce.code
	case <-waitCh:
		chCancel()
		<-codeCh
		finish(true)
		return failed(errSignInStart)
	case <-lctx.Done():
		chCancel()
		<-codeCh
		finish(false)
		return signInProblem(lctx, nil)
	}

	code, ok := sanitizeSignInCode(rawCode)
	if !ok {
		finish(false)
		return &AccountSignInResult{Problem: errSignInInvalidCode}
	}
	if _, err := io.WriteString(stdin, code+"\n"); err != nil {
		finish(false)
		return failed(errSignInExchange)
	}
	_ = stdin.Close()

	succeeded := <-waitCh
	finish(true)
	if !stop() || !succeeded {
		return failed(errSignInExchange)
	}
	return nil
}

func readSignInURL(r io.Reader) (authURL, problem string) {
	br := bufio.NewReader(io.LimitReader(r, maxSignInOutput))
	for {
		line, err := br.ReadString('\n')
		for _, field := range strings.Fields(reSignInANSI.ReplaceAllString(line, "")) {
			candidate := trimURLField(field)
			lower := strings.ToLower(candidate)
			if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
				continue
			}
			if !validProviderSignInURL(candidate) {
				return "", errSignInInvalidURL
			}
			return candidate, ""
		}
		if err != nil {
			return "", errSignInStart
		}
	}
}

func trimURLField(field string) string {
	return strings.TrimRight(strings.TrimLeft(field, `(<[{"'`), `.,;:!?)]}>"'`)
}

func sanitizeSignInCode(raw string) (string, bool) {
	code := strings.TrimSpace(raw)
	if code == "" || len(code) > maxSignInCode {
		return "", false
	}
	for _, r := range code {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return code, true
}
