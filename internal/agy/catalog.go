package agy

import (
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Model matches vandra.app.v1.Model JSON representation.
type Model struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	Efforts       []Effort `json:"efforts,omitempty"`
	DefaultEffort string   `json:"defaultEffort,omitempty"`
}

// Effort matches vandra.app.v1.Effort JSON representation.
type Effort struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Command matches vandra.app.v1.Command JSON representation.
type Command struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	ArgumentHint string `json:"argumentHint,omitempty"`
}

// LimitWindow matches vandra.app.v1.LimitWindow JSON representation.
type LimitWindow struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Label        string   `json:"label"`
	Group        string   `json:"group,omitempty"`
	UsedFraction *float64 `json:"usedFraction,omitempty"`
	ResetsAtMs   int64    `json:"resetsAtMs,omitempty"`
	Status       string   `json:"status,omitempty"`
}

var (
	reLabelLevel = regexp.MustCompile(`^(.*\S)\s*\(([A-Za-z]+)\)$`)
	reIDLevel    = regexp.MustCompile(`^(.+)-([a-z]+)$`)
	allEfforts   = []string{"none", "low", "medium", "high", "xhigh", "max"}
)

var effortDisplay = map[string]string{
	"none":   "None",
	"low":    "Low",
	"medium": "Medium",
	"high":   "High",
	"xhigh":  "XHigh",
	"max":    "Max",
}

// ParseModels parses `agy models` tab-separated output into grouped Vandra
// Model families with their supported thinking efforts (matching Alma's
// AgyLaunchModels normalization).
func ParseModels(out []byte) []Model {
	type group struct {
		base    string
		name    string
		first   string
		efforts map[string]bool
	}
	var groups []*group
	byKey := map[string]*group{}

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(strings.ToLower(line), "fetching ") {
			continue
		}
		id, label, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		id = strings.TrimSpace(id)
		label = strings.TrimSpace(label)
		if id == "" {
			continue
		}
		name, level := label, ""
		if g := reLabelLevel.FindStringSubmatch(label); g != nil && slices.Contains(allEfforts, strings.ToLower(g[2])) {
			name = strings.TrimSpace(g[1])
			level = strings.ToLower(g[2])
		}
		base := id
		if g := reIDLevel.FindStringSubmatch(id); g != nil && slices.Contains(allEfforts, g[2]) {
			base = g[1]
			if level == "" {
				level = g[2]
			}
		}
		if name == "" {
			name = base
		}
		key := strings.ToLower(name)
		gr := byKey[key]
		if gr == nil {
			gr = &group{base: base, name: name, first: id, efforts: map[string]bool{}}
			byKey[key] = gr
			groups = append(groups, gr)
		}
		if level != "" {
			gr.efforts[level] = true
		}
	}

	models := make([]Model, 0, len(groups))
	for _, gr := range groups {
		m := Model{ID: gr.first, Name: gr.name}
		if len(gr.efforts) > 0 {
			m.ID = gr.base
			for _, lv := range allEfforts {
				if gr.efforts[lv] {
					m.Efforts = append(m.Efforts, Effort{ID: lv, Name: effortDisplay[lv]})
				}
			}
			if gr.efforts["medium"] {
				m.DefaultEffort = "medium"
			} else if len(m.Efforts) > 0 {
				m.DefaultEffort = m.Efforts[0].ID
			}
		}
		models = append(models, m)
	}
	return models
}

// FetchModels runs `agy models` and returns the parsed catalog.
func FetchModels(ctx context.Context, agyBin string) ([]Model, error) {
	return FetchModelsEnv(ctx, agyBin, nil, "")
}

// FetchModelsEnv runs `agy models` with optional isolated environment and cwd.
func FetchModelsEnv(ctx context.Context, agyBin string, env []string, dir string) ([]Model, error) {
	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, agyBin, "models")
	if len(env) > 0 {
		cmd.Env = env
	}
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return ParseModels(out), nil
}

// ParseUsage parses `agy usage --json` output into Vandra LimitWindow entries.
func ParseUsage(b []byte) []LimitWindow {
	var u struct {
		Status  string `json:"status"`
		Command *struct {
			Name string `json:"name"`
			Data *struct {
				Groups []struct {
					Name    string `json:"name"`
					Buckets []struct {
						ID        string   `json:"id"`
						Window    string   `json:"window"`
						Remaining *float64 `json:"remaining_fraction"`
						Reset     string   `json:"reset_time"`
					} `json:"buckets"`
				} `json:"groups"`
			} `json:"data"`
		} `json:"command"`
	}
	if json.Unmarshal(b, &u) != nil || u.Status != "SUCCESS" || u.Command == nil || u.Command.Name != "usage" || u.Command.Data == nil {
		return nil
	}
	var out []LimitWindow
	seen := map[string]bool{}
	for _, g := range u.Command.Data.Groups {
		if g.Name == "" {
			continue
		}
		for _, k := range g.Buckets {
			var kind, label string
			switch k.Window {
			case "weekly":
				kind, label = "LIMIT_KIND_WEEK", "Weekly"
			case "5h":
				kind, label = "LIMIT_KIND_FIVE_HOUR", "5 hours"
			default:
				continue
			}
			if k.Remaining == nil || seen[k.ID] {
				continue
			}
			var resetMs int64
			if k.Reset != "" {
				t, err := time.Parse(time.RFC3339, k.Reset)
				if err != nil {
					continue
				}
				if t.UnixMilli() > 0 {
					resetMs = t.UnixMilli()
				}
			}
			used := max(0.0, 1.0-*k.Remaining)
			status := "LIMIT_STATUS_OK"
			switch {
			case used >= 1:
				status = "LIMIT_STATUS_REACHED"
			case used >= 0.9:
				status = "LIMIT_STATUS_WARNING"
			}
			seen[k.ID] = true
			out = append(out, LimitWindow{
				ID:           k.ID,
				Kind:         kind,
				Label:        label,
				Group:        g.Name,
				UsedFraction: &used,
				ResetsAtMs:   resetMs,
				Status:       status,
			})
		}
	}
	return out
}

// FetchPlanLimits runs `agy usage --json` and parses its quota windows.
func FetchPlanLimits(ctx context.Context, agyBin string) []LimitWindow {
	return FetchPlanLimitsEnv(ctx, agyBin, nil, "")
}

// FetchPlanLimitsEnv runs `agy usage --json` with optional isolated environment and cwd.
func FetchPlanLimitsEnv(ctx context.Context, agyBin string, env []string, dir string) []LimitWindow {
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, agyBin, "usage", "--json")
	if len(env) > 0 {
		cmd.Env = env
	}
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return ParseUsage(out)
}

// SlashCommands lists Antigravity CLI slash commands exposed to Vandra's composer.
func SlashCommands() []Command {
	return []Command{
		{Name: "compact", Description: "Compact conversation context"},
		{Name: "plan", Description: "Enter planning mode before execution"},
		{Name: "grill-me", Description: "Interactive requirements interview"},
		{Name: "goal", Description: "Run autonomously until the goal is achieved"},
		{Name: "boost", Description: "Deep thinking and rigorous verification"},
		{Name: "teamwork", Description: "Coordinate multiple subagents"},
		{Name: "learn", Description: "Persist a rule or skill for future tasks"},
		{Name: "schedule", Description: "Schedule a timer or recurring cron"},
		{Name: "browser", Description: "Browse or interact with web pages"},
		{Name: "skills", Description: "Show available skills"},
		{Name: "usage", Description: "Show current quota usage"},
		{Name: "context", Description: "Inspect conversation context usage"},
		{Name: "mcp", Description: "Show connected MCP servers"},
		{Name: "clear", Description: "Clear the conversation screen"},
	}
}

var localAgyCommands = map[string]bool{
	"skills":  true,
	"usage":   true,
	"context": true,
	"mcp":     true,
	"status":  true,
	"help":    true,
	"memory":  true,
}

// IsLocalCommand reports whether text invokes an AGY local TUI command that
// renders a panel under the input box instead of writing to transcript.jsonl.
func IsLocalCommand(text string) bool {
	s := strings.TrimSpace(text)
	if !strings.HasPrefix(s, "/") {
		return false
	}
	fields := strings.Fields(s[1:])
	if len(fields) == 0 {
		return false
	}
	return localAgyCommands[strings.ToLower(fields[0])]
}
