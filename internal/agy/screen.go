package agy

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	reAnsi        = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	reRule        = regexp.MustCompile(`^[─━═]{6,}$`)
	reIdleFooter  = regexp.MustCompile(`^(?:\? for shortcuts|Press up to edit queued messages)\b`)
	reBusyFooter  = regexp.MustCompile(`\besc to cancel\b`)
	reNumberedOpt = regexp.MustCompile(`^\s*[>›❯•*]?\s*(\d+)\.\s+(.+?)\s*$`)
	reNavHint     = regexp.MustCompile(`(?:↑/↓\s*Navigate|enter\s+Confirm|ctrl\+k\s+approve)`)
)

// ScreenState is the interpreted state of an AGY TUI visible screen.
type ScreenState struct {
	Idle   bool
	Busy   bool
	Dialog *ApprovalDialog
}

// ApprovalDialog is an interactive permission or confirmation dialog shown on
// AGY's screen instead of the idle input box.
type ApprovalDialog struct {
	Title         string
	Detail        string
	Options       []DialogOption
	SelectedIndex int
	IsTrustPrompt bool
}

// DialogOption is one choice in an AGY approval or selection dialog.
// Number is > 0 for numbered choices ("1. Yes") and 0 for arrow-navigated choices.
type DialogOption struct {
	Number int
	Label  string
}

// StripANSI removes terminal escape sequences for text inspection.
func StripANSI(s string) string {
	return reAnsi.ReplaceAllString(strings.ReplaceAll(s, "\r", ""), "")
}

// AnalyzeScreen classifies an AGY TUI screen as idle, busy, or waiting on an
// interactive approval/choice dialog.
func AnalyzeScreen(raw string) ScreenState {
	clean := StripANSI(raw)
	lines := strings.Split(clean, "\n")
	// Trim trailing blank lines.
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ScreenState{}
	}

	// Check for an interactive numbered approval/choice dialog near the bottom.
	if dlg := parseDialog(lines); dlg != nil {
		return ScreenState{Dialog: dlg}
	}

	// Inspect the bottom few lines for AGY's busy/idle footer.
	tailStart := max(0, len(lines)-6)
	for i := len(lines) - 1; i >= tailStart; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		if reBusyFooter.MatchString(t) {
			return ScreenState{Busy: true}
		}
		if reIdleFooter.MatchString(t) {
			return ScreenState{Idle: true}
		}
	}

	// Fallback: check whether an empty input box sits at the bottom.
	if hasInputBoxAtBottom(lines) {
		return ScreenState{Idle: true}
	}
	return ScreenState{}
}

func hasInputBoxAtBottom(lines []string) bool {
	for b := len(lines) - 1; b > 0 && b >= len(lines)-6; b-- {
		if !reRule.MatchString(strings.TrimSpace(lines[b])) {
			continue
		}
		for t := b - 1; t >= 0 && b-t <= 8; t-- {
			if reRule.MatchString(strings.TrimSpace(lines[t])) {
				for k := t + 1; k < b; k++ {
					s := strings.TrimSpace(lines[k])
					if strings.HasPrefix(s, ">") || strings.HasPrefix(s, "❯") {
						return true
					}
				}
				return false
			}
		}
	}
	return false
}

func parseDialog(lines []string) *ApprovalDialog {
	// Look for navigation hints in the bottom 12 lines.
	hintIdx := -1
	start := max(0, len(lines)-14)
	for i := len(lines) - 1; i >= start; i-- {
		if reNavHint.MatchString(lines[i]) {
			hintIdx = i
			break
		}
	}
	if hintIdx < 0 {
		return nil
	}

	// Collect contiguous options immediately above the hint.
	// First try numbered options ("1. ..."), then fall back to arrow-navigated
	// unnumbered options ("> Yes, I trust this folder" / "  No, exit").
	var opts []DialogOption
	firstOpt := hintIdx
	selectedIdx := 0
	numbered := false
	for i := hintIdx - 1; i >= max(0, hintIdx-12); i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			if len(opts) > 0 {
				break
			}
			continue
		}
		m := reNumberedOpt.FindStringSubmatch(lines[i])
		if m == nil {
			if len(opts) > 0 {
				break
			}
			continue
		}
		numbered = true
		n, _ := strconv.Atoi(m[1])
		opts = append(opts, DialogOption{Number: n, Label: strings.TrimSpace(m[2])})
		firstOpt = i
	}
	if !numbered {
		opts = nil
		firstOpt = hintIdx
		sawPointer := false
		var rawBlock []string
		for i := hintIdx - 1; i >= max(0, hintIdx-8); i-- {
			t := strings.TrimSpace(lines[i])
			if t == "" {
				if len(rawBlock) > 0 {
					break
				}
				continue
			}
			if reRule.MatchString(t) {
				break
			}
			isPointer := strings.HasPrefix(t, ">") || strings.HasPrefix(t, "›") || strings.HasPrefix(t, "❯")
			isIndented := len(lines[i]) > 0 && (lines[i][0] == ' ' || lines[i][0] == '\t')
			if !isPointer && !isIndented {
				if len(rawBlock) > 0 {
					break
				}
				continue
			}
			rawBlock = append(rawBlock, lines[i])
			firstOpt = i
		}
		for _, ln := range rawBlock {
			tr := strings.TrimSpace(ln)
			if strings.HasPrefix(tr, ">") || strings.HasPrefix(tr, "›") || strings.HasPrefix(tr, "❯") {
				sawPointer = true
			}
		}
		if sawPointer && len(rawBlock) >= 2 {
			// Reverse to top-to-bottom order.
			for i, j := 0, len(rawBlock)-1; i < j; i, j = i+1, j-1 {
				rawBlock[i], rawBlock[j] = rawBlock[j], rawBlock[i]
			}
			for idx, ln := range rawBlock {
				tr := strings.TrimSpace(ln)
				for _, pfx := range []string{">", "›", "❯"} {
					if rest, ok := strings.CutPrefix(tr, pfx); ok {
						selectedIdx = idx
						tr = strings.TrimSpace(rest)
						break
					}
				}
				opts = append(opts, DialogOption{Label: tr})
			}
		}
	} else {
		// Reverse numbered options to ascending order.
		for i, j := 0, len(opts)-1; i < j; i, j = i+1, j-1 {
			opts[i], opts[j] = opts[j], opts[i]
		}
	}
	if len(opts) < 2 {
		return nil
	}

	// Extract title line right above the options and detail block above that.
	title := "Confirmation required"
	detailEnd := firstOpt
	for i := firstOpt - 1; i >= max(0, firstOpt-6); i-- {
		t := strings.TrimSpace(lines[i])
		if t != "" && !reRule.MatchString(t) {
			title = t
			detailEnd = i
			break
		}
	}
	detailStart := max(0, detailEnd-12)
	var detail []string
	for i := detailStart; i < detailEnd; i++ {
		if t := strings.TrimRight(lines[i], " \t"); strings.TrimSpace(t) != "" {
			detail = append(detail, t)
		}
	}
	detailText := strings.Join(detail, "\n")
	lowerAll := strings.ToLower(title + "\n" + detailText)
	isTrust := strings.Contains(lowerAll, "do you trust the contents of this project") ||
		(strings.Contains(lowerAll, "trust") && strings.Contains(strings.ToLower(opts[0].Label), "trust this folder"))
	return &ApprovalDialog{
		Title:         title,
		Detail:        detailText,
		Options:       opts,
		SelectedIndex: selectedIdx,
		IsTrustPrompt: isTrust,
	}
}
