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
	"net/url"
	"os"
	"os/exec"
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

const (
	maxToolInputBytes  = 32 << 10
	maxToolOutputBytes = 64 << 10
	maxToolDiffBytes   = 128 << 10
)

// TranscriptState tracks pending tool call IDs across consecutive lines so
// AGY's sequential GENERIC tool results pair 1-to-1 with PLANNER_RESPONSE
// tool_calls (which omit per-call IDs in AGY's transcript.jsonl).
type TranscriptState struct {
	pending []string
}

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
	case n == "search_web" || n == "read_url_content" || strings.Contains(n, "web") || strings.Contains(n, "fetch") || strings.Contains(n, "browser"):
		return rpc.ToolKindFetch
	case n == "read_file" || n == "view_file" || n == "view_file_outline" || n == "view_code_item" || n == "list_dir" || strings.Contains(n, "read_resource") || strings.Contains(n, "list_"):
		return rpc.ToolKindRead
	case n == "edit_file" || n == "write_file" || n == "write_to_file" || n == "replace_file_content" || n == "multi_replace_file_content" || n == "apply_patch":
		return rpc.ToolKindEdit
	case n == "grep_search" || n == "find_by_name" || n == "glob" || strings.Contains(n, "grep") || strings.Contains(n, "find") || strings.Contains(n, "search"):
		return rpc.ToolKindSearch
	case n == "run_command" || n == "command_status" || n == "bash" || n == "exec" || strings.Contains(n, "command"):
		return rpc.ToolKindExecute
	case strings.Contains(n, "subagent") || strings.Contains(n, "swarm") || strings.Contains(n, "workflow"):
		return rpc.ToolKindDelegate
	default:
		return rpc.ToolKindUnspecified
	}
}

// decodeArgMap normalizes AGY's tool_calls[].args, where each map value is
// stored as a JSON-encoded string (e.g. `"Path":"\"/a/b\""`, `"Edits":"[...]"`),
// while also accepting standard native JSON object arguments.
func decodeArgMap(raw json.RawMessage) (map[string]any, string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, ""
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return nil, string(trimmed)
	}
	allStrings := len(rawMap) > 0
	hasNestedJSON := false
	strVals := make(map[string]string, len(rawMap))
	for k, v := range rawMap {
		var s string
		if json.Unmarshal(v, &s) != nil {
			allStrings = false
			break
		}
		strVals[k] = s
		if looksJSONEncoded(s) {
			var probe any
			if json.Unmarshal([]byte(s), &probe) == nil {
				hasNestedJSON = true
			}
		}
	}
	decoded := make(map[string]any, len(rawMap))
	if allStrings && hasNestedJSON {
		for k, s := range strVals {
			var nested any
			if json.Unmarshal([]byte(s), &nested) == nil {
				decoded[k] = nested
			} else {
				decoded[k] = s
			}
		}
	} else {
		if err := json.Unmarshal(trimmed, &decoded); err != nil {
			return nil, string(trimmed)
		}
	}
	clean, err := json.Marshal(decoded)
	if err != nil {
		return decoded, string(trimmed)
	}
	return decoded, string(clean)
}

func looksJSONEncoded(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) == 0 {
		return false
	}
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '{' && s[len(s)-1] == '}') || (s[0] == '[' && s[len(s)-1] == ']')) {
		return true
	}
	return s == "true" || s == "false" || s == "null"
}

func argString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok {
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func truncateString(s string, maxLen int) (string, bool) {
	if len(s) <= maxLen {
		return s, false
	}
	// Avoid splitting a multi-byte UTF-8 rune.
	cut := maxLen
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut], true
}

func toolTitle(name string, m map[string]any) string {
	if m == nil {
		return name
	}
	var candidate string
	switch strings.ToLower(name) {
	case "run_command", "bash", "exec":
		candidate = argString(m, "CommandLine", "command", "toolSummary")
	case "read_file", "view_file", "view_file_outline", "view_code_item", "edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content":
		candidate = argString(m, "Path", "TargetFile", "AbsolutePath", "file_path", "path")
	case "read_resource", "list_resources":
		candidate = argString(m, "Uri", "ServerName")
	case "grep_search", "find_by_name", "glob":
		candidate = argString(m, "Query", "Pattern", "query", "pattern")
	case "search_web", "read_url_content", "web_fetch":
		candidate = argString(m, "query", "Query", "Url", "url")
	case "call_mcp_tool":
		srv := argString(m, "ServerName")
		tn := argString(m, "ToolName")
		if srv != "" && tn != "" {
			candidate = srv + ": " + tn
		} else {
			candidate = argString(m, "ToolName", "ServerName")
		}
	case "invoke_subagent":
		candidate = argString(m, "Role", "TypeName", "Prompt")
	case "manage_task":
		act := argString(m, "Action")
		tid := argString(m, "TaskId")
		if act != "" && tid != "" {
			candidate = act + " " + tid
		} else {
			candidate = act
		}
	default:
		candidate = argString(m, "CommandLine", "Path", "TargetFile", "query", "Query", "toolSummary", "Description", "Role", "ToolName", "Prompt")
	}
	if candidate == "" {
		return name
	}
	if i := strings.IndexAny(candidate, "\r\n"); i >= 0 {
		candidate = strings.TrimSpace(candidate[:i])
	}
	if len(candidate) > 120 {
		s, _ := truncateString(candidate, 120)
		return s + "…"
	}
	return candidate
}

func buildFileChanges(name string, m map[string]any) []rpc.FileChange {
	if m == nil {
		return nil
	}
	path := argString(m, "Path", "TargetFile", "AbsolutePath", "file_path", "path")
	if path == "" {
		return nil
	}
	switch strings.ToLower(name) {
	case "write_file", "write_to_file":
		content, _ := m["Content"].(string)
		if content == "" {
			content, _ = m["CodeContent"].(string)
		}
		diff, trunc := truncateString(content, maxToolDiffBytes)
		return []rpc.FileChange{{
			Path:          path,
			Kind:          rpc.FileChangeKindAdd,
			Diff:          diff,
			DiffTruncated: trunc,
		}}
	case "edit_file", "replace_file_content", "multi_replace_file_content":
		type editPair struct {
			target      string
			replacement string
		}
		var pairs []editPair
		if rawEdits, ok := m["Edits"].([]any); ok {
			for _, item := range rawEdits {
				if em, ok := item.(map[string]any); ok {
					t, _ := em["Target"].(string)
					r, _ := em["Replacement"].(string)
					if t != "" || r != "" {
						pairs = append(pairs, editPair{target: t, replacement: r})
					}
				}
			}
		} else if rawChunks, ok := m["ReplacementChunks"].([]any); ok {
			for _, item := range rawChunks {
				if em, ok := item.(map[string]any); ok {
					t, _ := em["TargetContent"].(string)
					r, _ := em["ReplacementContent"].(string)
					if t != "" || r != "" {
						pairs = append(pairs, editPair{target: t, replacement: r})
					}
				}
			}
		} else {
			t, _ := m["Target"].(string)
			r, _ := m["Replacement"].(string)
			if t == "" && r == "" {
				t, _ = m["TargetContent"].(string)
				r, _ = m["ReplacementContent"].(string)
			}
			if t != "" || r != "" {
				pairs = append(pairs, editPair{target: t, replacement: r})
			}
		}
		var sb strings.Builder
		if len(pairs) > 0 {
			sb.WriteString("--- a/" + path + "\n")
			sb.WriteString("+++ b/" + path + "\n")
			for _, p := range pairs {
				oldLines := splitDiffLines(p.target)
				newLines := splitDiffLines(p.replacement)
				fmt.Fprintf(&sb, "@@ -1,%d +1,%d @@\n", len(oldLines), len(newLines))
				for _, l := range oldLines {
					sb.WriteByte('-')
					sb.WriteString(l)
					sb.WriteByte('\n')
				}
				for _, l := range newLines {
					sb.WriteByte('+')
					sb.WriteString(l)
					sb.WriteByte('\n')
				}
			}
		}
		diff, trunc := truncateString(sb.String(), maxToolDiffBytes)
		return []rpc.FileChange{{
			Path:          path,
			Kind:          rpc.FileChangeKindUpdate,
			Diff:          diff,
			DiffTruncated: trunc,
		}}
	}
	return nil
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

func buildToolCall(baseID string, idx int, tc RawToolCall) *rpc.ToolCall {
	callID := tc.ID
	if callID == "" {
		callID = baseID + ":" + strconv.Itoa(idx)
	}
	decoded, cleanInput := decodeArgMap(tc.Args)
	toolName := tc.Name
	title := toolTitle(tc.Name, decoded)
	kind := classifyToolKind(tc.Name)
	var nodeTool string

	// Map Vandra's own MCP tools so Vandra Web UI renders dedicated NodeTool cards.
	if strings.EqualFold(tc.Name, "call_mcp_tool") && decoded != nil {
		srv := argString(decoded, "ServerName")
		tn := argString(decoded, "ToolName")
		if isVandraMCPServer(srv) && tn != "" {
			nodeTool = tn
			toolName = "mcp__" + srv + "__" + tn
			title = tn
			if argsVal, ok := decoded["Arguments"]; ok && argsVal != nil {
				if b, err := json.Marshal(argsVal); err == nil {
					cleanInput = string(b)
				}
			}
		}
	} else if name, ok := strings.CutPrefix(tc.Name, "mcp__vandra__"); ok && name != "" {
		nodeTool = name
		title = name
	}

	input, truncated := truncateString(cleanInput, maxToolInputBytes)
	var changes []rpc.FileChange
	if kind == rpc.ToolKindEdit {
		changes = buildFileChanges(tc.Name, decoded)
	}
	return &rpc.ToolCall{
		CallID:         callID,
		Tool:           toolName,
		Title:          title,
		Kind:           kind,
		Input:          input,
		InputTruncated: truncated,
		Changes:        changes,
		NodeTool:       nodeTool,
	}
}

func isVandraMCPServer(server string) bool {
	s := strings.ToLower(strings.TrimSpace(server))
	return s == "vandra" || strings.HasPrefix(s, "vandra_") || strings.HasPrefix(s, "vandra-")
}

// cleanGenericOutput strips AGY's leading "Created At: ..." / "Completed At: ..."
// metadata headers from GENERIC tool result content.
func cleanGenericOutput(s string) string {
	for {
		line, rest, hasNL := strings.Cut(s, "\n")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Created At:") || strings.HasPrefix(trimmed, "Completed At:") {
			if !hasNL {
				return ""
			}
			s = rest
			continue
		}
		break
	}
	return s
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
	return ProjectLineStateful(raw, transcriptPath, project, meter, nil)
}

// ProjectLineStateful projects one raw JSONL line while maintaining pending
// tool call IDs across lines so sequential GENERIC steps attach to their calls.
func ProjectLineStateful(raw []byte, transcriptPath string, project, meter bool, state *TranscriptState) rpc.LineRead {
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
		if state != nil {
			advanceTranscriptState(state, st, baseID)
		}
		return lr
	}

	switch st.Type {
	case "USER_INPUT":
		if state != nil {
			state.pending = nil
		}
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
		var newPending []string
		for i, tc := range st.ToolCalls {
			call := buildToolCall(baseID, i, tc)
			newPending = append(newPending, call.CallID)
			lr.Items = append(lr.Items, rpc.Item{
				ID:       baseID + ":call:" + strconv.Itoa(i),
				AtMs:     atMs,
				ToolCall: call,
			})
		}
		if state != nil {
			state.pending = newPending
		}
	case "GENERIC":
		output, truncated := truncateString(cleanGenericOutput(st.Content), maxToolOutputBytes)
		isErr := (st.ExitCode != nil && *st.ExitCode != 0) || strings.EqualFold(st.Status, "ERROR")
		callID := st.ToolCallID
		if callID == "" {
			callID = st.CallID
		}
		if callID == "" && state != nil && len(state.pending) > 0 {
			callID = state.pending[0]
			state.pending = state.pending[1:]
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
				Running:         strings.EqualFold(st.Status, "RUNNING"),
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

func advanceTranscriptState(state *TranscriptState, st RawStep, baseID string) {
	switch st.Type {
	case "USER_INPUT":
		state.pending = nil
	case "PLANNER_RESPONSE":
		pending := make([]string, 0, len(st.ToolCalls))
		for i, tc := range st.ToolCalls {
			id := tc.ID
			if id == "" {
				id = baseID + ":" + strconv.Itoa(i)
			}
			pending = append(pending, id)
		}
		state.pending = pending
	case "GENERIC":
		if st.ToolCallID == "" && st.CallID == "" && len(state.pending) > 0 {
			state.pending = state.pending[1:]
		}
	}
}

func seedTranscriptState(f *os.File, upTo int64) *TranscriptState {
	state := &TranscriptState{}
	if upTo <= 0 {
		return state
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return state
	}
	r := bufio.NewReaderSize(io.LimitReader(f, upTo), 64<<10)
	type lightStep struct {
		StepIndex  int    `json:"step_index"`
		Type       string `json:"type"`
		ToolCallID string `json:"tool_call_id"`
		CallID     string `json:"call_id"`
		ToolCalls  []struct {
			ID string `json:"id"`
		} `json:"tool_calls"`
	}
	for {
		line, err := r.ReadBytes('\n')
		if len(line) == 0 {
			break
		}
		if line[len(line)-1] != '\n' {
			break
		}
		var ls lightStep
		if json.Unmarshal(bytes.TrimSpace(line), &ls) == nil && ls.Type != "" {
			switch ls.Type {
			case "USER_INPUT":
				state.pending = nil
			case "PLANNER_RESPONSE":
				baseID := fmt.Sprintf("agy:%d", ls.StepIndex)
				pending := make([]string, 0, len(ls.ToolCalls))
				for i, tc := range ls.ToolCalls {
					id := tc.ID
					if id == "" {
						id = baseID + ":" + strconv.Itoa(i)
					}
					pending = append(pending, id)
				}
				state.pending = pending
			case "GENERIC":
				if ls.ToolCallID == "" && ls.CallID == "" && len(state.pending) > 0 {
					state.pending = state.pending[1:]
				}
			}
		}
		if err != nil {
			break
		}
	}
	return state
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
	var state *TranscriptState
	if project {
		state = seedTranscriptState(f, from)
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
		out = append(out, ProjectLineStateful(line, path, project, meter, state))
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

// ListHistory reads recent top-level AGY conversations from
// conversation_summaries.db (filtering out subagent conversations and including
// workspace CWD, matching Alma's AgyPastSessions), falling back to scanning the
// brain directory if sqlite3 or the database is unavailable.
func ListHistory(appDataDir string, limit int) []PastSession {
	if appDataDir == "" {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	if fromDB := listHistoryFromDB(appDataDir, limit); len(fromDB) > 0 {
		return fromDB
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

func listHistoryFromDB(appDataDir string, limit int) []PastSession {
	dbPath := filepath.Join(appDataDir, "conversation_summaries.db")
	if _, err := os.Stat(dbPath); err != nil {
		return nil
	}
	sqliteBin, err := exec.LookPath("sqlite3")
	if err != nil {
		return nil
	}
	query := fmt.Sprintf(
		`SELECT conversation_id, title, preview, workspace_uris, CAST((julianday(last_modified_time) - 2440587.5) * 86400000 AS INTEGER) AS updated_ms FROM conversation_summaries WHERE parent_conversation_id = '' AND nesting_depth = 0 AND step_count > 0 ORDER BY updated_ms DESC LIMIT %d;`,
		limit,
	)
	outBytes, err := exec.Command(sqliteBin, "-readonly", "-json", dbPath, query).Output()
	if err != nil || len(bytes.TrimSpace(outBytes)) == 0 {
		return nil
	}
	var rows []struct {
		ConversationID string `json:"conversation_id"`
		Title          string `json:"title"`
		Preview        string `json:"preview"`
		WorkspaceURIs  string `json:"workspace_uris"`
		UpdatedMs      int64  `json:"updated_ms"`
	}
	if json.Unmarshal(outBytes, &rows) != nil {
		return nil
	}
	out := make([]PastSession, 0, len(rows))
	for _, r := range rows {
		if r.ConversationID == "" {
			continue
		}
		title := strings.TrimSpace(r.Title)
		if title == "" {
			title = strings.TrimSpace(r.Preview)
		}
		if i := strings.IndexByte(title, '\n'); i >= 0 {
			title = strings.TrimSpace(title[:i])
		}
		if len(title) > 120 {
			title, _ = truncateString(title, 120)
			title += "…"
		}
		out = append(out, PastSession{
			Native:    r.ConversationID,
			Cwd:       firstWorkspacePath(r.WorkspaceURIs),
			Title:     title,
			UpdatedMs: r.UpdatedMs,
		})
	}
	return out
}

func firstWorkspacePath(rawURIs string) string {
	var uris []string
	if json.Unmarshal([]byte(rawURIs), &uris) != nil {
		return ""
	}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "file" || u.Path == "" {
			continue
		}
		p := u.Path
		if len(p) > 2 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		}
		return filepath.Clean(filepath.FromSlash(p))
	}
	return ""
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
