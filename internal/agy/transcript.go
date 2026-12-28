// Package agy implements a Vandra agent/3 plugin for Antigravity CLI (agy)
// hosted inside herdr-core terminals, with full transcript projection,
// live terminal_stream passthrough, and MCP tool callback bridging.
package agy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openvandra/vandra-agy-plugin/internal/rpc"
)

var (
	reUserRequest = regexp.MustCompile(`(?s)<USER_REQUEST>\r?\n?(.*?)\r?\n?</USER_REQUEST>`)
	reMetaBlocks  = regexp.MustCompile(`(?s)<(ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>.*?(?:</(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>|$)`)
	reTruncMarker = regexp.MustCompile(`<truncated \d+ bytes>`)
)

// AppDataDir returns Antigravity CLI's app data directory (~/.gemini/antigravity-cli).
func AppDataDir() string {
	if d := os.Getenv("ANTIGRAVITY_APP_DATA_DIR"); d != "" {
		return d
	}
	if d := os.Getenv("JETSKI_APP_DATA_DIR"); d != "" {
		return d
	}
	gemini := os.Getenv("ANTIGRAVITY_GEMINI_DIR")
	if gemini == "" {
		home, _ := os.UserHomeDir()
		if home != "" {
			gemini = filepath.Join(home, ".gemini")
		}
	}
	if gemini == "" {
		return ""
	}
	return filepath.Join(gemini, "antigravity-cli")
}

// TranscriptPath returns the transcript.jsonl path for an AGY conversation ID.
func TranscriptPath(appDataDir, conversationID string) string {
	if appDataDir == "" || conversationID == "" {
		return ""
	}
	return filepath.Join(appDataDir, "brain", conversationID, ".system_generated", "logs", "transcript.jsonl")
}

// RawStep is one JSONL line in AGY's transcript.jsonl.
type RawStep struct {
	StepIndex       int             `json:"step_index"`
	Type            string          `json:"type"`
	CreatedAt       string          `json:"created_at"`
	Content         string          `json:"content"`
	Thinking        string          `json:"thinking"`
	Error           string          `json:"error"`
	Model           string          `json:"model"`
	InputTokens     int64           `json:"input_tokens"`
	OutputTokens    int64           `json:"output_tokens"`
	CacheReadTokens int64           `json:"cache_read_tokens"`
	ExitCode        *int            `json:"exit_code"`
	Status          string          `json:"status"`
	ToolCallID      string          `json:"tool_call_id"`
	CallID          string          `json:"call_id"`
	ToolCalls       []RawToolCall   `json:"tool_calls"`
	TruncatedFields json.RawMessage `json:"truncated_fields"`
}

// RawToolCall is one tool invocation recorded in PLANNER_RESPONSE.
type RawToolCall struct {
	ID   string          `json:"id"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

// CleanUserText extracts the visible user request from an AGY USER_INPUT step.
func CleanUserText(raw string) string {
	if m := reUserRequest.FindStringSubmatch(raw); m != nil {
		return strings.TrimSpace(m[1])
	}
	cleaned := reMetaBlocks.ReplaceAllString(raw, "")
	return strings.TrimSpace(cleaned)
}

func parseTimeMs(ts string) int64 {
	if ts == "" {
		return 0
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, ts); err == nil {
			return t.UnixMilli()
		}
	}
	return 0
}

func classifyToolKind(name string) rpc.ToolKind {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "read_file") || strings.Contains(n, "read_resource") || strings.Contains(n, "list_"):
		return rpc.ToolKindRead
	case strings.Contains(n, "edit_file") || strings.Contains(n, "write_file"):
		return rpc.ToolKindEdit
	case strings.Contains(n, "search") || strings.Contains(n, "grep") || strings.Contains(n, "find"):
		return rpc.ToolKindSearch
	case strings.Contains(n, "run_command") || strings.Contains(n, "command") || strings.Contains(n, "bash"):
		return rpc.ToolKindExecute
	case strings.Contains(n, "web") || strings.Contains(n, "fetch") || strings.Contains(n, "browser"):
		return rpc.ToolKindFetch
	case strings.Contains(n, "subagent") || strings.Contains(n, "swarm") || strings.Contains(n, "workflow"):
		return rpc.ToolKindDelegate
	default:
		return rpc.ToolKindUnspecified
	}
}

func toolTitle(name string, args json.RawMessage) string {
	var m map[string]any
	if json.Unmarshal(args, &m) == nil {
		for _, k := range []string{"toolSummary", "CommandLine", "Path", "query", "Description", "Role", "ToolName"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				s = strings.TrimSpace(s)
				if len(s) > 120 {
					return s[:120] + "…"
				}
				return s
			}
		}
	}
	return name
}

func loadFullStep(transcriptPath string, stepIndex int) *RawStep {
	if transcriptPath == "" {
		return nil
	}
	fullPath := filepath.Join(filepath.Dir(transcriptPath), "transcript_full.jsonl")
	f, err := os.Open(fullPath)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	var found *RawStep
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.Contains(line, []byte(fmt.Sprintf(`"step_index":%d`, stepIndex))) &&
			!bytes.Contains(line, []byte(fmt.Sprintf(`"step_index": %d`, stepIndex))) {
			continue
		}
		var st RawStep
		if json.Unmarshal(line, &st) == nil && st.StepIndex == stepIndex {
			cp := st
			found = &cp
		}
	}
	return found
}

// ProjectLine projects one raw JSONL line from transcript.jsonl into Vandra
// LineRead (items + linewise usage). If transcriptPath is non-empty and the
// step has truncated fields, transcript_full.jsonl is consulted.
func ProjectLine(raw []byte, transcriptPath string, project, meter bool) rpc.LineRead {
	lr := rpc.LineRead{Size: int64(len(raw))}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return lr
	}
	var st RawStep
	if err := json.Unmarshal(trimmed, &st); err != nil || st.Type == "" {
		return lr
	}
	if transcriptPath != "" && (len(st.TruncatedFields) > 2 || reTruncMarker.MatchString(st.Content)) {
		if full := loadFullStep(transcriptPath, st.StepIndex); full != nil {
			st = *full
		}
	}
	atMs := parseTimeMs(st.CreatedAt)
	baseID := fmt.Sprintf("agy:%d", st.StepIndex)

	if meter && st.Type == "PLANNER_RESPONSE" && (st.InputTokens > 0 || st.OutputTokens > 0 || st.CacheReadTokens > 0) {
		lr.Usage = append(lr.Usage, rpc.Usage{
			ID:        baseID,
			AtMs:      atMs,
			Provider:  "antigravity",
			Model:     st.Model,
			Input:     st.InputTokens,
			CacheRead: st.CacheReadTokens,
			Output:    st.OutputTokens,
		})
	}
	if !project {
		return lr
	}

	switch st.Type {
	case "USER_INPUT":
		text := CleanUserText(st.Content)
		if text != "" {
			lr.Items = append(lr.Items, rpc.Item{
				ID:       baseID,
				AtMs:     atMs,
				UserText: &text,
			})
		}
	case "PLANNER_RESPONSE":
		if thinking := strings.TrimSpace(st.Thinking); thinking != "" {
			lr.Items = append(lr.Items, rpc.Item{
				ID:        baseID + ":thinking",
				AtMs:      atMs,
				Reasoning: &thinking,
			})
		}
		if text := strings.TrimSpace(st.Content); text != "" {
			lr.Items = append(lr.Items, rpc.Item{
				ID:        baseID,
				AtMs:      atMs,
				AgentText: &text,
			})
		}
		for i, tc := range st.ToolCalls {
			callID := tc.ID
			if callID == "" {
				callID = baseID + ":" + strconv.Itoa(i)
			}
			input := string(tc.Args)
			truncated := false
			if len(input) > 32<<10 {
				input = input[:32<<10]
				truncated = true
			}
			lr.Items = append(lr.Items, rpc.Item{
				ID:   baseID + ":call:" + strconv.Itoa(i),
				AtMs: atMs,
				ToolCall: &rpc.ToolCall{
					CallID:         callID,
					Tool:           tc.Name,
					Title:          toolTitle(tc.Name, tc.Args),
					Kind:           classifyToolKind(tc.Name),
					Input:          input,
					InputTruncated: truncated,
				},
			})
		}
	case "GENERIC":
		output := st.Content
		truncated := false
		if len(output) > 32<<10 {
			output = output[:32<<10]
			truncated = true
		}
		isErr := (st.ExitCode != nil && *st.ExitCode != 0) || strings.EqualFold(st.Status, "ERROR")
		callID := st.ToolCallID
		if callID == "" {
			callID = st.CallID
		}
		if callID == "" {
			callID = baseID
		}
		lr.Items = append(lr.Items, rpc.Item{
			ID:   baseID + ":result",
			AtMs: atMs,
			ToolResult: &rpc.ToolResult{
				CallID:          callID,
				Error:           isErr,
				Output:          output,
				OutputTruncated: truncated,
			},
		})
	case "ERROR_MESSAGE":
		msg := strings.TrimSpace(st.Error)
		if msg == "" {
			msg = strings.TrimSpace(st.Content)
		}
		if msg != "" {
			lr.Items = append(lr.Items, rpc.Item{
				ID:     baseID,
				AtMs:   atMs,
				Notice: &rpc.Notice{Text: msg, Error: true},
			})
		}
	case "CHECKPOINT":
		summary := strings.TrimSpace(st.Content)
		if summary == "" {
			summary = "Context compacted"
		}
		lr.Items = append(lr.Items, rpc.Item{
			ID:         baseID,
			AtMs:       atMs,
			Compaction: &summary,
		})
	}
	return lr
}

// ReadRange reads complete lines from path starting at byte offset `from` up to
// `to` (or EOF if to <= 0), bounded by maxLines and maxBytes.
func ReadRange(path string, from, to int64, maxLines int, maxBytes int64, project, meter bool) ([]rpc.LineRead, int64, error) {
	if maxLines <= 0 || maxLines > 2048 {
		maxLines = 2048
	}
	if maxBytes <= 0 || maxBytes > 4<<20 {
		maxBytes = 4 << 20
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, from, nil
		}
		return nil, from, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, from, err
	}
	end := info.Size()
	if to > 0 && to < end {
		end = to
	}
	if from < 0 {
		from = 0
	}
	if from >= end {
		return nil, from, nil
	}
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return nil, from, err
	}
	r := bufio.NewReaderSize(io.LimitReader(f, end-from), 64<<10)
	var out []rpc.LineRead
	var readBytes int64
	pos := from
	for len(out) < maxLines && readBytes < maxBytes {
		line, err := r.ReadBytes('\n')
		if len(line) == 0 {
			break
		}
		// Leave incomplete trailing line unread.
		if line[len(line)-1] != '\n' {
			break
		}
		out = append(out, ProjectLine(line, path, project, meter))
		readBytes += int64(len(line))
		pos += int64(len(line))
		if err != nil {
			break
		}
	}
	return out, pos, nil
}

// PastSession is one entry returned by the agent/3 history method.
type PastSession struct {
	Native    string `json:"native"`
	Cwd       string `json:"cwd,omitempty"`
	Title     string `json:"title,omitempty"`
	UpdatedMs int64  `json:"updatedMs,omitempty"`
}

// ListHistory scans AGY's brain directory for recent conversations, newest first.
func ListHistory(appDataDir string, limit int) []PastSession {
	if appDataDir == "" {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	brain := filepath.Join(appDataDir, "brain")
	entries, err := os.ReadDir(brain)
	if err != nil {
		return nil
	}
	type candidate struct {
		id    string
		path  string
		mtime int64
	}
	var cands []candidate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		tp := TranscriptPath(appDataDir, e.Name())
		if fi, err := os.Stat(tp); err == nil && fi.Size() > 0 {
			cands = append(cands, candidate{id: e.Name(), path: tp, mtime: fi.ModTime().UnixMilli()})
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mtime > cands[j].mtime })
	if len(cands) > limit {
		cands = cands[:limit]
	}
	out := make([]PastSession, 0, len(cands))
	for _, c := range cands {
		title := firstUserTitle(c.path)
		out = append(out, PastSession{
			Native:    c.id,
			Title:     title,
			UpdatedMs: c.mtime,
		})
	}
	return out
}

func firstUserTitle(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 2<<20)
	for range 8 {
		if !sc.Scan() {
			break
		}
		var st RawStep
		if json.Unmarshal(sc.Bytes(), &st) == nil && st.Type == "USER_INPUT" {
			t := CleanUserText(st.Content)
			if i := strings.IndexByte(t, '\n'); i >= 0 {
				t = t[:i]
			}
			t = strings.TrimSpace(t)
			if len(t) > 120 {
				t = t[:120] + "…"
			}
			return t
		}
	}
	return ""
}
