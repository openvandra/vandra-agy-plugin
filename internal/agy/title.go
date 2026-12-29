package agy

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/herdr"
	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

const maxSyncedTitleRunes = 200

// cleanTitle normalizes a live OSC 7501 or summary-DB title to a bounded single line.
func cleanTitle(raw string) string {
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if r := []rune(t); len(r) > maxSyncedTitleRunes {
			return string(r[:maxSyncedTitleRunes-1]) + "…"
		}
		return t
	}
	return ""
}

// recordStatusTitle caches the latest non-empty OSC 7501 title reported by AGY
// on st and by native conversation ID.
func (p *Plugin) recordStatusTitle(st *sessionState, nativeID string, status *herdr.Status) {
	if status == nil {
		return
	}
	title := cleanTitle(status.Title)
	if title == "" {
		return
	}
	p.mu.Lock()
	if st != nil {
		st.title = title
		if nativeID == "" {
			nativeID = st.native
		}
	}
	if nativeID != "" {
		p.titles[nativeID] = title
	}
	p.mu.Unlock()
}

// conversationFromTranscriptPath extracts the AGY conversation ID and appDataDir
// from "<appDataDir>/brain/<native>/.system_generated/logs/transcript.jsonl".
func conversationFromTranscriptPath(path string) (appDataDir, native string) {
	clean := filepath.Clean(path)
	if filepath.Base(clean) != "transcript.jsonl" {
		return "", ""
	}
	logsDir := filepath.Dir(clean)
	if filepath.Base(logsDir) != "logs" {
		return "", ""
	}
	sysGen := filepath.Dir(logsDir)
	if filepath.Base(sysGen) != ".system_generated" {
		return "", ""
	}
	convDir := filepath.Dir(sysGen)
	convID := filepath.Base(convDir)
	brainDir := filepath.Dir(convDir)
	if filepath.Base(brainDir) != "brain" || !validAccountID(convID) {
		return "", ""
	}
	return filepath.Dir(brainDir), convID
}

// markTerminalClosed marks the terminal inactive and evicts any cached live
// OSC 7501 title so future reads fall back to AGY's conversation_summaries.db.
// It avoids mutating st.termAddr so concurrent turns reading st.termAddr never race.
func (p *Plugin) markTerminalClosed(termAddr string) {
	if termAddr == "" {
		return
	}
	p.mu.Lock()
	for _, st := range p.sessions {
		if st.termAddr == termAddr {
			st.termClosed = true
			st.title = ""
			if st.native != "" {
				delete(p.titles, st.native)
			}
		}
	}
	p.mu.Unlock()
}

// liveTitleForNative returns the cached live OSC 7501 title for native only
// while an active terminal session for native exists in memory. Otherwise it
// evicts any stale cached entry and returns "".
func (p *Plugin) liveTitleForNative(native string) string {
	if native == "" {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var active *sessionState
	for _, st := range p.sessions {
		if st.native == native && st.termAddr != "" && !st.termClosed {
			active = st
			break
		}
	}
	if active == nil {
		delete(p.titles, native)
		return ""
	}
	if t := p.titles[native]; t != "" {
		return t
	}
	return active.title
}

// liveTitleForTranscript returns the in-memory live OSC 7501 title for a
// transcript path without touching SQLite.
func (p *Plugin) liveTitleForTranscript(path string) string {
	_, native := conversationFromTranscriptPath(path)
	return p.liveTitleForNative(native)
}

// dbTitleForTranscript queries AGY's conversation_summaries.db for a transcript path.
func (p *Plugin) dbTitleForTranscript(path string) string {
	appDir, native := conversationFromTranscriptPath(path)
	if native == "" {
		return ""
	}
	if appDir == "" {
		appDir = p.appDataDir
	}
	return lookupSummaryDBTitle(context.Background(), appDir, native)
}

// resolveTitleForTranscript returns the best known title for a transcript path,
// preferring live OSC 7501 titles from active terminals over AGY's
// conversation_summaries.db.
func (p *Plugin) resolveTitleForTranscript(path string) string {
	if title := p.liveTitleForTranscript(path); title != "" {
		return title
	}
	return p.dbTitleForTranscript(path)
}

func (p *Plugin) handleTerminalTitle(ctx context.Context, params json.RawMessage) (any, error) {
	var in struct {
		PID          int    `json:"pid"`
		Conversation string `json:"conversation"`
	}
	if err := rpc.Decode(params, &in); err != nil {
		return nil, err
	}
	conv := strings.TrimSpace(in.Conversation)
	var title string
	var accountID string
	listedLive := false
	matchedLive := false
	convLive := false

	// Snapshot active sessions for conv before listing so a session started
	// concurrently while List is in flight is never marked closed.
	var preAddrs map[*sessionState]string
	if conv != "" {
		p.mu.Lock()
		for _, st := range p.sessions {
			if st.native == conv && st.termAddr != "" && !st.termClosed {
				if preAddrs == nil {
					preAddrs = make(map[*sessionState]string)
				}
				preAddrs[st] = st.termAddr
			}
		}
		p.mu.Unlock()
	}

	// 1. Check live backend terminals by PID and/or conversation for instant OSC 7501 title.
	if p.backend != nil && (in.PID > 0 || conv != "") {
		if terms, err := p.backend.List(ctx, false, map[string]string{labelAgent: agentTag}); err == nil {
			listedLive = true
			for _, t := range terms {
				sid := t.Labels[labelSession]
				var stNative string
				p.mu.Lock()
				if st := p.sessions[sid]; st != nil {
					stNative = st.native
				}
				p.mu.Unlock()
				if conv != "" && stNative == conv {
					convLive = true
				}
				matchPID := in.PID <= 0 || t.PID == in.PID || (t.Foreground != nil && t.Foreground.PID == in.PID)
				matchConv := conv == "" || stNative == conv
				if !matchPID || !matchConv {
					continue
				}
				matchedLive = true
				convLive = true
				if conv == "" && stNative != "" {
					conv = stNative
				}
				accountID = t.Labels[labelAccount]
				if t.Status != nil {
					if ct := cleanTitle(t.Status.Title); ct != "" {
						title = ct
						if conv != "" {
							p.mu.Lock()
							p.titles[conv] = ct
							p.mu.Unlock()
						}
						break
					}
				}
			}
		}
	}

	// If both PID and conversation were supplied and a live terminal exists for
	// conv with a different PID, do not invalidate the live session or return a
	// mismatched title.
	if in.PID > 0 && conv != "" && listedLive && !matchedLive && convLive {
		return map[string]any{
			"conversation": conv,
			"title":        "",
		}, nil
	}

	// 2. Check in-memory OSC 7501 title cache (only if still live) and session account mapping.
	if conv != "" {
		p.mu.Lock()
		if listedLive && !convLive {
			newerLive := false
			for _, st := range p.sessions {
				if st.native != conv || st.termAddr == "" || st.termClosed {
					continue
				}
				if preAddr, existed := preAddrs[st]; !existed || preAddr != st.termAddr {
					newerLive = true
					continue
				}
				st.termClosed = true
				st.title = ""
			}
			if !newerLive {
				delete(p.titles, conv)
			}
		}
		if accountID == "" {
			for _, st := range p.sessions {
				if st.native == conv && st.accountID != "" {
					accountID = st.accountID
					break
				}
			}
		}
		p.mu.Unlock()
		if title == "" {
			title = p.liveTitleForNative(conv)
		}
	}

	// 3. Fall back to AGY's conversation_summaries.db in the session's app data dir,
	// default appDataDir, and any isolated account directories.
	if title == "" && conv != "" && validAccountID(conv) {
		if dataDir := p.accountDataDir(accountID); dataDir != "" {
			title = lookupSummaryDBTitle(ctx, dataDir, conv)
		}
		if title == "" && accountID != "" && p.appDataDir != "" {
			title = lookupSummaryDBTitle(ctx, p.appDataDir, conv)
		}
		if title == "" && p.dir != "" {
			if entries, err := os.ReadDir(filepath.Join(p.dir, "accounts")); err == nil {
				for _, e := range entries {
					if !e.IsDir() || !validAccountID(e.Name()) || e.Name() == accountID {
						continue
					}
					if t := lookupSummaryDBTitle(ctx, p.accountDataDir(e.Name()), conv); t != "" {
						title = t
						break
					}
				}
			}
		}
	}

	return map[string]any{
		"conversation": conv,
		"title":        title,
	}, nil
}

func lookupSummaryDBTitle(ctx context.Context, appDataDir, conversationID string) string {
	if appDataDir == "" || !validAccountID(conversationID) {
		return ""
	}
	dbPath := filepath.Join(appDataDir, "conversation_summaries.db")
	sqliteBin, err := exec.LookPath("sqlite3")
	if err != nil {
		return ""
	}
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// conversationID is validated by validAccountID ([A-Za-z0-9_-] only).
	query := "SELECT title FROM conversation_summaries WHERE conversation_id = '" + conversationID + "' LIMIT 1;"
	out, err := exec.CommandContext(qCtx, sqliteBin, "-readonly", dbPath, query).Output()
	if err != nil {
		return ""
	}
	return cleanTitle(string(out))
}
