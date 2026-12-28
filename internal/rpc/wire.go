package rpc

import "encoding/binary"

// Minimal protobuf wire encoder for PluginLinesRead, PluginLineRead, Item, and
// PluginUsage as specified by Vandra's proto/vandra/app/v1/agent_plugin.proto
// and app.proto. Zero external protobuf dependency required.

// ToolKind matches vandra.app.v1.ToolKind.
type ToolKind uint64

const (
	ToolKindUnspecified ToolKind = 0
	ToolKindRead        ToolKind = 1
	ToolKindEdit        ToolKind = 2
	ToolKindSearch      ToolKind = 3
	ToolKindExecute     ToolKind = 4
	ToolKindFetch       ToolKind = 5
	ToolKindDelegate    ToolKind = 6
)

// Item represents one projected conversation item for both JSON (output/live)
// and binary protobuf (PluginLinesRead).
type Item struct {
	ID           string
	AtMs         int64
	UserText     *string
	AgentText    *string
	Reasoning    *string
	ToolCall     *ToolCall
	ToolResult   *ToolResult
	Compaction   *string
	Interruption bool
	Notice       *Notice
}

type ToolCall struct {
	CallID         string
	Tool           string
	Title          string
	Kind           ToolKind
	Input          string
	InputTruncated bool
	NodeTool       string
}

type ToolResult struct {
	CallID          string
	Error           bool
	Output          string
	OutputTruncated bool
}

type Notice struct {
	Text  string
	Error bool
}

// Usage matches vandra.app.v1.PluginUsage.
type Usage struct {
	ID         string
	AtMs       int64
	Provider   string
	Model      string
	Cwd        string
	Input      int64
	CacheRead  int64
	CacheWrite int64
	Output     int64
	Subagent   bool
	Compacted  bool
}

// LineRead matches vandra.app.v1.PluginLineRead.
type LineRead struct {
	Size  int64
	Items []Item
	Usage []Usage
	Title string
}

// LiveJSON converts Item to protobuf JSON form for output/live.
func (it Item) LiveJSON() map[string]any {
	m := map[string]any{"id": it.ID}
	if it.AtMs != 0 {
		m["atMs"] = it.AtMs
	}
	switch {
	case it.UserText != nil:
		m["user"] = map[string]any{"text": *it.UserText}
	case it.AgentText != nil:
		m["agent"] = map[string]any{"text": *it.AgentText}
	case it.Reasoning != nil:
		m["reasoning"] = map[string]any{"text": *it.Reasoning}
	case it.ToolCall != nil:
		tc := map[string]any{
			"callId": it.ToolCall.CallID,
			"tool":   it.ToolCall.Tool,
		}
		if it.ToolCall.Title != "" {
			tc["title"] = it.ToolCall.Title
		}
		if it.ToolCall.Kind != 0 {
			tc["kind"] = toolKindJSON(it.ToolCall.Kind)
		}
		if it.ToolCall.Input != "" {
			tc["input"] = it.ToolCall.Input
		}
		if it.ToolCall.InputTruncated {
			tc["inputTruncated"] = true
		}
		if it.ToolCall.NodeTool != "" {
			tc["nodeTool"] = it.ToolCall.NodeTool
		}
		m["toolCall"] = tc
	case it.ToolResult != nil:
		tr := map[string]any{"callId": it.ToolResult.CallID}
		if it.ToolResult.Error {
			tr["error"] = true
		}
		if it.ToolResult.Output != "" {
			tr["output"] = it.ToolResult.Output
		}
		if it.ToolResult.OutputTruncated {
			tr["outputTruncated"] = true
		}
		m["toolResult"] = tr
	case it.Compaction != nil:
		m["compaction"] = map[string]any{"summary": *it.Compaction}
	case it.Interruption:
		m["interruption"] = map[string]any{}
	case it.Notice != nil:
		n := map[string]any{"text": it.Notice.Text}
		if it.Notice.Error {
			n["error"] = true
		}
		m["notice"] = n
	}
	return m
}

func toolKindJSON(k ToolKind) string {
	switch k {
	case ToolKindRead:
		return "TOOL_KIND_READ"
	case ToolKindEdit:
		return "TOOL_KIND_EDIT"
	case ToolKindSearch:
		return "TOOL_KIND_SEARCH"
	case ToolKindExecute:
		return "TOOL_KIND_EXECUTE"
	case ToolKindFetch:
		return "TOOL_KIND_FETCH"
	case ToolKindDelegate:
		return "TOOL_KIND_DELEGATE"
	default:
		return "TOOL_KIND_UNSPECIFIED"
	}
}

// EncodeLinesRead marshals a slice of LineRead as vandra.app.v1.PluginLinesRead.
func EncodeLinesRead(lines []LineRead) []byte {
	out := []byte{}
	for _, lr := range lines {
		var row []byte
		if lr.Size != 0 {
			row = appendVarint(row, 1, uint64(lr.Size))
		}
		for _, it := range lr.Items {
			row = appendBytes(row, 2, encodeItem(it))
		}
		for _, u := range lr.Usage {
			row = appendBytes(row, 3, encodeUsage(u))
		}
		if lr.Title != "" {
			row = appendString(row, 4, lr.Title)
		}
		out = appendBytes(out, 1, row)
	}
	return out
}

func encodeItem(it Item) []byte {
	var b []byte
	if it.ID != "" {
		b = appendString(b, 1, it.ID)
	}
	switch {
	case it.UserText != nil:
		b = appendBytes(b, 2, appendString(nil, 1, *it.UserText))
	case it.AgentText != nil:
		b = appendBytes(b, 3, appendString(nil, 1, *it.AgentText))
	case it.Reasoning != nil:
		b = appendBytes(b, 4, appendString(nil, 1, *it.Reasoning))
	case it.ToolCall != nil:
		var tc []byte
		if it.ToolCall.CallID != "" {
			tc = appendString(tc, 1, it.ToolCall.CallID)
		}
		if it.ToolCall.Tool != "" {
			tc = appendString(tc, 2, it.ToolCall.Tool)
		}
		if it.ToolCall.Title != "" {
			tc = appendString(tc, 3, it.ToolCall.Title)
		}
		if it.ToolCall.Kind != 0 {
			tc = appendVarint(tc, 4, uint64(it.ToolCall.Kind))
		}
		if it.ToolCall.Input != "" {
			tc = appendString(tc, 5, it.ToolCall.Input)
		}
		if it.ToolCall.InputTruncated {
			tc = appendBool(tc, 6, true)
		}
		if it.ToolCall.NodeTool != "" {
			tc = appendString(tc, 8, it.ToolCall.NodeTool)
		}
		b = appendBytes(b, 5, tc)
	case it.ToolResult != nil:
		var tr []byte
		if it.ToolResult.CallID != "" {
			tr = appendString(tr, 1, it.ToolResult.CallID)
		}
		if it.ToolResult.Error {
			tr = appendBool(tr, 2, true)
		}
		if it.ToolResult.Output != "" {
			tr = appendString(tr, 3, it.ToolResult.Output)
		}
		if it.ToolResult.OutputTruncated {
			tr = appendBool(tr, 4, true)
		}
		b = appendBytes(b, 6, tr)
	case it.Compaction != nil:
		b = appendBytes(b, 7, appendString(nil, 1, *it.Compaction))
	case it.Interruption:
		b = appendBytes(b, 8, nil)
	case it.Notice != nil:
		var n []byte
		if it.Notice.Text != "" {
			n = appendString(n, 1, it.Notice.Text)
		}
		if it.Notice.Error {
			n = appendBool(n, 2, true)
		}
		b = appendBytes(b, 9, n)
	}
	if it.AtMs != 0 {
		b = appendVarint(b, 10, uint64(it.AtMs))
	}
	return b
}

func encodeUsage(u Usage) []byte {
	var b []byte
	if u.ID != "" {
		b = appendString(b, 1, u.ID)
	}
	if u.AtMs != 0 {
		b = appendVarint(b, 2, uint64(u.AtMs))
	}
	if u.Provider != "" {
		b = appendString(b, 3, u.Provider)
	}
	if u.Model != "" {
		b = appendString(b, 4, u.Model)
	}
	if u.Cwd != "" {
		b = appendString(b, 5, u.Cwd)
	}
	var tok []byte
	if u.Input > 0 {
		tok = appendVarint(tok, 1, uint64(u.Input))
	}
	if u.CacheRead > 0 {
		tok = appendVarint(tok, 2, uint64(u.CacheRead))
	}
	if u.CacheWrite > 0 {
		tok = appendVarint(tok, 3, uint64(u.CacheWrite))
	}
	if u.Output > 0 {
		tok = appendVarint(tok, 5, uint64(u.Output))
	}
	if len(tok) > 0 {
		b = appendBytes(b, 6, tok)
	}
	if u.Subagent {
		b = appendBool(b, 8, true)
	}
	if u.Compacted {
		b = appendBool(b, 11, true)
	}
	return b
}

func appendVarint(b []byte, field uint64, v uint64) []byte {
	b = binary.AppendUvarint(b, field<<3)
	return binary.AppendUvarint(b, v)
}

func appendBool(b []byte, field uint64, v bool) []byte {
	if !v {
		return b
	}
	return appendVarint(b, field, 1)
}

func appendBytes(b []byte, field uint64, v []byte) []byte {
	b = binary.AppendUvarint(b, field<<3|2)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

func appendString(b []byte, field uint64, v string) []byte {
	b = binary.AppendUvarint(b, field<<3|2)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}
