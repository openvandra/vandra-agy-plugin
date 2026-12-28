package agy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxSettingsBytes = 1 << 20
	maxSignInURL     = 4 << 10
)

var (
	errAccountBusy = errors.New("agy: account is busy")
	errTransferBusy = errors.New("agy: account transfer is busy")

	fieldSeparators = strings.NewReplacer("_", "", "-", "")
	callbackCode    = regexp.MustCompile(`(?i)[?#&]code=([^&#]*)`)
	escapedOctet    = regexp.MustCompile(`%[[:xdigit:]]{2}`)
)

// ProviderRef matches vandra.app.v1.PluginProvider JSON representation.
type ProviderRef struct {
	ID            string          `json:"id,omitempty"`
	Name          string          `json:"name,omitempty"`
	Kind          json.RawMessage `json:"kind,omitempty"`
	Dialect       string          `json:"dialect,omitempty"`
	BaseURL       string          `json:"baseUrl,omitempty"`
	SecretFile    string          `json:"secretFile,omitempty"`
	Models        []string        `json:"models,omitempty"`
	ContextWindow int64           `json:"contextWindow,omitempty"`
	Bridged       bool            `json:"bridged,omitempty"`
}

// IsLocalAgentAccount reports whether p names a Node-local agent account
// (PROVIDER_KIND_AGENT_ACCOUNT = 4).
func (p *ProviderRef) IsLocalAgentAccount() bool {
	if p == nil || len(p.Kind) == 0 {
		return false
	}
	var s string
	if json.Unmarshal(p.Kind, &s) == nil {
		return s == "PROVIDER_KIND_AGENT_ACCOUNT"
	}
	var n int
	if json.Unmarshal(p.Kind, &n) == nil {
		return n == 4
	}
	return false
}

// AgentAccount matches vandra.app.v1.AgentAccount JSON representation.
type AgentAccount struct {
	Label string `json:"label,omitempty"`
	Email string `json:"email,omitempty"`
}

// AgentRestrictions matches vandra.app.v1.AgentRestrictions JSON representation.
type AgentRestrictions struct {
	Restricted bool     `json:"restricted,omitempty"`
	Allowed    []string `json:"allowed,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

// AccountProbeResult matches vandra.app.v1.PluginAccountProbeResult.
type AccountProbeResult struct {
	Account      *AgentAccount      `json:"account,omitempty"`
	Restrictions *AgentRestrictions `json:"restrictions,omitempty"`
	SignedOut    bool               `json:"signedOut,omitempty"`
	Models       []Model            `json:"models,omitempty"`
}

// AccountSignInResult matches vandra.app.v1.PluginAccountSignInResult.
type AccountSignInResult struct {
	SignedIn        bool               `json:"signedIn,omitempty"`
	Problem         string             `json:"problem,omitempty"`
	Account         *AgentAccount      `json:"account,omitempty"`
	Restrictions    *AgentRestrictions `json:"restrictions,omitempty"`
	Models          []Model            `json:"models,omitempty"`
	VerificationURL string             `json:"verificationUrl,omitempty"`
}

// AccountKind describes how an AGY home is signed in without reading credentials.
type AccountKind int

const (
	AccountKindUnknown AccountKind = iota
	AccountKindGoogle
	AccountKindEnterprise
	AccountKindAPIKey
	AccountKindPlatform
)

type agySettings struct {
	ModelProvider string          `json:"modelProvider"`
	GCP           json.RawMessage `json:"gcp"`
}

func readAgySettings(path string) (agySettings, bool) {
	var s agySettings
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, true
	}
	if err != nil {
		return s, false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSettingsBytes+1))
	if err != nil || len(b) > maxSettingsBytes {
		return s, false
	}
	b = bytes.TrimPrefix(b, []byte("\uFEFF"))
	if len(strings.TrimSpace(string(b))) == 0 {
		return s, true
	}
	return s, json.Unmarshal(b, &s) == nil
}

func hasGeminiKey(env []string) bool {
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok && (k == "GEMINI_API_KEY" || k == "GOOGLE_API_KEY") && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func classifyAccount(s agySettings, readable, keySet bool) AccountKind {
	if !readable {
		return AccountKindUnknown
	}
	switch s.ModelProvider {
	case "gemini":
		if keySet {
			return AccountKindAPIKey
		}
		return AccountKindUnknown
	case "":
	default:
		return AccountKindUnknown
	}
	if len(s.GCP) > 0 && string(s.GCP) != "null" {
		return AccountKindPlatform
	}
	return AccountKindGoogle
}

func accountInfoFor(settingsDir string, env []string, email string) (*AgentAccount, *AgentRestrictions) {
	s, readable := readAgySettings(filepath.Join(settingsDir, "settings.json"))
	kind := classifyAccount(s, readable, hasGeminiKey(env))
	return formatAccount(kind, email), restrictionsFor(kind)
}

func formatAccount(k AccountKind, email string) *AgentAccount {
	switch k {
	case AccountKindGoogle:
		return &AgentAccount{Label: "Google account", Email: email}
	case AccountKindEnterprise:
		return &AgentAccount{Label: "Gemini Enterprise", Email: email}
	case AccountKindAPIKey:
		return &AgentAccount{Label: "Gemini API key"}
	case AccountKindPlatform:
		return &AgentAccount{Label: "Gemini Enterprise Agent Platform"}
	default:
		return &AgentAccount{Label: "Unknown sign-in"}
	}
}

func restrictionsFor(k AccountKind) *AgentRestrictions {
	switch k {
	case AccountKindGoogle:
		return &AgentRestrictions{
			Restricted: true,
			Allowed: []string{
				"AGENT_USE_PERSON",
				"AGENT_USE_AGENT",
				"AGENT_USE_SCHEDULED",
			},
			Reason: "Antigravity signed in with a personal Google account cannot be shared with guests or bridged.",
		}
	case AccountKindEnterprise, AccountKindAPIKey, AccountKindPlatform:
		return &AgentRestrictions{}
	default:
		return &AgentRestrictions{
			Restricted: true,
			Reason:     "Antigravity sign-in could not be determined.",
		}
	}
}

func parseStatusOutput(stdout []byte) (email string, signedIn bool) {
	for _, raw := range strings.Split(string(stdout), "\n") {
		line := strings.TrimSpace(raw)
		rest, ok := strings.CutPrefix(line, "Signed in as ")
		if !ok {
			continue
		}
		if fields := strings.Fields(rest); len(fields) > 0 {
			cand := strings.TrimRight(fields[0], ".,;:)")
			if validEmail(cand) {
				return cand, true
			}
		}
		return "", true
	}
	return "", false
}

func validEmail(s string) bool {
	if s == "" || len(s) > 256 || !strings.Contains(s, "@") {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// validAccountID matches Vandra's uri.ValidID rule: non-empty lowercase
// base32/alphanumeric ID (plus '-'/'_') with no path separators or dots.
func validAccountID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i, r := range id {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || (i > 0 && (r == '-' || r == '_'))
		if !ok {
			return false
		}
	}
	return true
}

func accountIDOf(p *ProviderRef) (string, error) {
	if p == nil {
		return "", nil
	}
	if !p.IsLocalAgentAccount() {
		return "", fmt.Errorf("agy: unsupported provider kind")
	}
	if !validAccountID(p.ID) {
		return "", errors.New("agy: invalid account id")
	}
	return p.ID, nil
}

// validProviderSignInURL validates a headless Google OAuth URL printed by agy.
func validProviderSignInURL(raw string) bool {
	return validProviderVerificationURL(raw, "")
}

// validProviderVerificationURL validates an https://accounts.google.com/... URL
// while ensuring no credential, token, or echoed authorization code leaks out.
func validProviderVerificationURL(raw, submitted string) bool {
	if len(raw) > maxSignInURL || !strings.HasPrefix(raw, "https://accounts.google.com/") || !utf8.ValidString(raw) {
		return false
	}
	for _, r := range raw {
		if r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	if _, err := url.Parse(raw); err != nil {
		return false
	}
	if match := callbackCode.FindStringSubmatch(submitted); match != nil {
		submitted = match[1]
	} else if strings.Contains(submitted, "://") {
		return false
	}
	code, err := url.PathUnescape(submitted)
	if err != nil {
		return false
	}
	for range 4 {
		if code != "" && (strings.Contains(raw, code) || strings.Contains(raw, submitted)) {
			return false
		}
		for _, field := range strings.FieldsFunc(raw, func(r rune) bool { return strings.ContainsRune("?#&;", r) }) {
			name, _, _ := strings.Cut(field, "=")
			switch fieldSeparators.Replace(strings.ToLower(name)) {
			case "code", "authcode", "authorizationcode", "devicecode", "usercode", "codeverifier",
				"token", "accesstoken", "refreshtoken", "idtoken", "oauthtoken", "authtoken",
				"bearertoken", "sessiontoken", "clientsecret", "apikey", "password", "passwd":
				return false
			}
		}
		if !escapedOctet.MatchString(raw) {
			return true
		}
		raw, err = url.PathUnescape(raw)
		if err != nil {
			return false
		}
	}
	return false
}

type cappedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.over || c.buf.Len()+len(p) > c.max {
		c.over = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

func envLookup(env []string, key string) (string, bool) {
	for i := len(env) - 1; i >= 0; i-- {
		k, v, ok := strings.Cut(env[i], "=")
		if ok && k == key {
			return v, true
		}
	}
	return "", false
}

func envValue(env []string, key string) string {
	v, _ := envLookup(env, key)
	return v
}
