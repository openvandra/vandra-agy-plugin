package agy

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	reAnsi            = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	reIdleFooter      = regexp.MustCompile(`^(?:\? for shortcuts|Press up to edit queued messages)\b`)
	reBusyFooter      = regexp.MustCompile(`\besc to cancel\b`)
	rePromptRow       = regexp.MustCompile(`^[>❯›](?:\s|$)`)
	reNumberedOpt     = regexp.MustCompile(`^([>›❯]\s*)?(\d{1,2})[.)](?:\s+(.+))?$`)
	reCheckbox        = regexp.MustCompile(`^\[([ xX✓✔☒])\]\s+`)
	reQuestionHeader  = regexp.MustCompile(`^(Question\s+\d+/\d+)\s*:\s*(.*)$`)
	rePromptHint      = regexp.MustCompile(`(?i)(?:↑/↓\s*Navigate|(?:\b(?:enter|return)\b|⏎|↵)\s*(?:to\s+)?(?:select|confirm|continue|submit|choose|toggle)\b|\besc(?:ape)?\b\s*(?:to\s+)?(?:cancel|go back|back|close|dismiss|exit|skip)\b)`)
	reParen           = regexp.MustCompile(`\([^()]*\)`)
	reSpaceToggleHint = regexp.MustCompile(`(?i)\bspace\s+toggle\b`)
	reEscHint         = regexp.MustCompile(`(?i)\besc(?:ape)?\b`)
	reAgyApprovalKeys = regexp.MustCompile(`^ctrl\+k approve\b.*\balt\+j manage\b`)
	reAgyApprovalCall = regexp.MustCompile(`(?s)^[●•]\s*([\w.:-]+)\((.*)\)$`)
	reAgyTask         = regexp.MustCompile(`^[●○◉◌•]\s*\[\d{1,2}:\d{2}(?::\d{2})?\]\s`)
	reAgyWorkRow      = regexp.MustCompile(`^[●○◉◌•]\s`)
	reAgyStatusRow    = regexp.MustCompile(`^\s{20,}\S.*\s·\s`)
	reAgyKeys         = regexp.MustCompile(`^Keyboard:\s`)
	reAgyDialogTitle  = regexp.MustCompile(`^Antigravity CLI\s{2,}\S`)
	reBareCursor      = regexp.MustCompile(`^(\s*)([❯›→▶]|>)\s+(\S.*)$`)
	reBareMark        = regexp.MustCompile(`^[✓✔]\s+`)
	reLeadSpace       = regexp.MustCompile(`^\s*`)
	reSentenceEnd     = regexp.MustCompile(`[.?!:;。？！：；…)）]$`)
)

// ScreenState is the interpreted state of an AGY TUI visible screen.
type ScreenState struct {
	Idle       bool
	IdleFooter bool
	Busy       bool
	InputBox   bool
	Panel      string
	Dialog     *ApprovalDialog
}

// ApprovalDialog is an interactive permission, approval, or ask_question dialog
// shown on AGY's screen.
type ApprovalDialog struct {
	Title         string
	Header        string
	Detail        string
	Options       []DialogOption
	SelectedIndex int
	IsTrustPrompt bool
	IsQuestion    bool
	SpaceToggles  bool
	HasWriteIn    bool
	WriteInIndex  int
	Cancel        bool
	Hints         string
}

// DialogOption is one choice in an AGY approval or selection dialog.
// Number is > 0 for numbered choices ("1. Yes") and 0 for arrow-navigated choices.
type DialogOption struct {
	Number  int
	Label   string
	Detail  string
	Checked *bool
	// Keys overrides default arrow/number navigation with explicit multi-step
	// key sequences (e.g., AGY's subagent approval panel: ctrl+k / alt+j).
	Keys [][]string
}

// Signature returns a deduplication key that identifies the same logical ask
// (including its subject detail and option labels, excluding checkbox ticks) so
// consecutive prompts with the same title for different commands are distinct.
func (d *ApprovalDialog) Signature() string {
	if d == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(d.Header)
	sb.WriteByte('\x00')
	sb.WriteString(d.Title)
	sb.WriteByte('\x00')
	sb.WriteString(d.Detail)
	for _, o := range d.Options {
		sb.WriteByte('\x01')
		sb.WriteString(o.Label)
	}
	return sb.String()
}

// MoveKeys returns the arrow keys needed to move cursor by delta rows.
func MoveKeys(delta int) []string {
	if delta == 0 {
		return nil
	}
	key := "down"
	if delta < 0 {
		key = "up"
		delta = -delta
	}
	out := make([]string, delta)
	for i := range out {
		out[i] = key
	}
	return out
}

// StripANSI removes terminal escape sequences for text inspection.
func StripANSI(s string) string {
	return reAnsi.ReplaceAllString(strings.ReplaceAll(s, "\r", ""), "")
}

// AnalyzeScreen classifies an AGY TUI screen as idle, busy, or waiting on an
// interactive approval/choice/question dialog, and extracts any local command
// panel displayed under the input box.
func AnalyzeScreen(raw string) ScreenState {
	clean := StripANSI(raw)
	lines := strings.Split(clean, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ScreenState{}
	}

	// 1. Subagent approval panel ("┃ ... ctrl+k approve · alt+j manage") stands
	// right above AGY's input box, so it must be checked before the input box.
	if dlg := parseSubagentApproval(lines); dlg != nil {
		return ScreenState{Dialog: dlg}
	}

	// 2. Numbered dialog (command approval, file permission, ask_question).
	if dlg := parseNumberedDialog(lines); dlg != nil {
		return ScreenState{Dialog: dlg}
	}

	// 3. Unnumbered arrow-navigated dialog (workspace trust, quota limit, etc.).
	if dlg := parseBareDialog(lines); dlg != nil {
		return ScreenState{Dialog: dlg}
	}

	// 4. Check input box, busy/idle footer, and any local command panel.
	hasBox := hasAgyInputBox(lines)
	panel := ""
	if hasBox {
		panel = extractAgyPanel(lines)
	}

	tailStart := max(0, len(lines)-6)
	for i := len(lines) - 1; i >= tailStart; i-- {
		t := trimFrame(lines[i])
		if t == "" {
			continue
		}
		if reBusyFooter.MatchString(t) {
			return ScreenState{Busy: true, InputBox: hasBox, Panel: panel}
		}
		if reIdleFooter.MatchString(t) {
			return ScreenState{Idle: true, IdleFooter: true, InputBox: hasBox, Panel: panel}
		}
	}

	if hasBox {
		return ScreenState{Idle: true, InputBox: true, Panel: panel}
	}
	return ScreenState{}
}

// InputBoxShows reports whether AGY's interactive input box is visible and no
// blocking dialog or subagent approval panel is covering it.
func InputBoxShows(raw string) bool {
	ss := AnalyzeScreen(raw)
	return ss.Dialog == nil && ss.InputBox
}

// ParseCurrentMode reads AGY's current execution mode from the TUI footer
// status bar ("auto · Gemini Neon · high" -> "auto", "plan · ..." -> "plan",
// "accept-edits · ..." -> "accept-edits", "Gemini Neon · high" -> "default").
// Returns "" if no recognizable AGY status line is visible.
func ParseCurrentMode(raw string) string {
	clean := StripANSI(raw)
	lines := strings.Split(clean, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	start := max(0, len(lines)-6)
	for i := len(lines) - 1; i >= start; i-- {
		line := lines[i]
		if !strings.Contains(line, " · ") {
			continue
		}
		// Status sits at the right side of the footer line (after "? for shortcuts"
		// or "esc to cancel", or right-aligned whitespace).
		low := strings.ToLower(line)
		switch {
		case strings.Contains(low, "accept-edits ·"):
			return "accept-edits"
		case strings.Contains(low, "plan ·"):
			return "plan"
		case strings.Contains(low, "auto ·"):
			return "auto"
		default:
			// Must look like the AGY model/effort footer (not a dialog hint row).
			t := trimFrame(line)
			if reIdleFooter.MatchString(t) || reBusyFooter.MatchString(t) || reAgyStatusRow.MatchString(line) {
				return "default"
			}
		}
	}
	return ""
}

func isRule(t string) bool {
	if utf8.RuneCountInString(t) < 3 {
		return false
	}
	for _, r := range t {
		if r != '─' && r != '━' && r != '═' {
			return false
		}
	}
	return true
}

func isBoxEdge(t string) bool {
	if isRule(t) {
		return true
	}
	r := []rune(t)
	if len(r) < 3 {
		return false
	}
	if (r[0] != '╭' && r[0] != '╰') || (r[len(r)-1] != '╮' && r[len(r)-1] != '╯') {
		return false
	}
	for _, ch := range r[1 : len(r)-1] {
		if ch != '─' && ch != '━' {
			return false
		}
	}
	return true
}

func isBorderOnly(t string) bool {
	if t == "" {
		return false
	}
	for _, r := range t {
		if !strings.ContainsRune("─━═╭╮╰╯├┤┌┐└┘┬┴┼╌┄┈╍▔▁", r) {
			return false
		}
	}
	return true
}

func trimFrame(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		return r == '│' || r == '┃' || r == '║' || unicode.IsSpace(r)
	})
}

func stripFrameLeft(s string) string {
	t := strings.TrimLeft(s, " ")
	for _, e := range []string{"│", "┃", "║"} {
		if strings.HasPrefix(t, e) {
			return strings.TrimPrefix(t, e)
		}
	}
	return s
}

func agyBar(line string) bool {
	return strings.HasPrefix(strings.TrimLeft(line, " "), "┃")
}

// parseSubagentApproval recognizes AGY's subagent approval panel:
//
//	┃ self needs approval for Bash
//	┃ ──────────────────────────────
//	┃ ● Bash(touch s5.txt)
//	┃ ctrl+k approve · alt+j manage
//	──────────────────────────────────
//	>
func parseSubagentApproval(lines []string) *ApprovalDialog {
	keyRow := -1
	start := max(0, len(lines)-40)
	for i := len(lines) - 1; i >= start; i-- {
		if !agyBar(lines[i]) || !reAgyApprovalKeys.MatchString(trimFrame(lines[i])) {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			t := trimFrame(lines[j])
			if t == "" {
				continue
			}
			if isRule(t) {
				keyRow = i
			}
			break
		}
		break
	}
	if keyRow < 0 {
		return nil
	}
	top := keyRow
	for top > 0 && agyBar(lines[top-1]) {
		top--
	}
	var question string
	var body []string
	for i := top; i < keyRow; i++ {
		t := trimFrame(lines[i])
		switch {
		case question == "" && t != "" && !isRule(t):
			question = t
		case question != "" && !isRule(t):
			body = append(body, t)
		}
	}
	if question == "" {
		question = "Approve this action?"
	}
	for len(body) > 0 && body[0] == "" {
		body = body[1:]
	}
	for len(body) > 0 && body[len(body)-1] == "" {
		body = body[:len(body)-1]
	}
	header := "Subagent"
	detail := strings.Join(body, "\n")
	if m := reAgyApprovalCall.FindStringSubmatch(detail); m != nil {
		header = m[1]
		detail = m[1] + "(" + m[2] + ")"
	}
	return &ApprovalDialog{
		Title:         question,
		Header:        header,
		Detail:        detail,
		SelectedIndex: -1,
		Hints:         trimFrame(lines[keyRow]),
		Options: []DialogOption{
			{Number: 1, Label: "Yes, approve", Keys: [][]string{{"ctrl+k"}}},
			{Number: 2, Label: "No, deny", Keys: [][]string{{"alt+j"}, {"2"}, {"esc"}}},
		},
	}
}

func isWideRune(r rune) bool {
	return (r >= 0x1100 && r <= 0x115f) ||
		(r >= 0x2e80 && r <= 0x303e) ||
		(r >= 0x3041 && r <= 0x33ff) ||
		(r >= 0x3400 && r <= 0x4dbf) ||
		(r >= 0x4e00 && r <= 0x9fff) ||
		(r >= 0xa000 && r <= 0xa4cf) ||
		(r >= 0xac00 && r <= 0xd7a3) ||
		(r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe30 && r <= 0xfe4f) ||
		(r >= 0xff00 && r <= 0xff60) ||
		(r >= 0xffe0 && r <= 0xffe6) ||
		(r >= 0x20000 && r <= 0x3fffd)
}

func joinWrapped(label, more string) string {
	if label == "" {
		return more
	}
	last, _ := utf8.DecodeLastRuneInString(label)
	first, _ := utf8.DecodeRuneInString(more)
	if isWideRune(last) && isWideRune(first) {
		return label + more
	}
	return label + " " + more
}

func promptWraps(raw, trimmed string) bool {
	if trimmed == "" || raw == "" {
		return false
	}
	first, _ := utf8.DecodeRuneInString(raw)
	if unicode.IsSpace(first) || first == '│' || first == '┃' || first == '║' {
		return false
	}
	if reNumberedOpt.MatchString(trimmed) || isBorderOnly(trimmed) {
		return false
	}
	return !rePromptHint.MatchString(reParen.ReplaceAllString(trimmed, ""))
}

func hintRow(lines []string) int {
	seen := 0
	for i := len(lines) - 1; i >= 0 && seen < 6; i-- {
		t := trimFrame(lines[i])
		if t == "" {
			continue
		}
		seen++
		if rePromptHint.MatchString(reParen.ReplaceAllString(t, "")) {
			return i
		}
	}
	return -1
}

func inputBoxBelow(lines []string, end int) bool {
	for i := end + 1; i < len(lines); i++ {
		if !isBoxEdge(trimFrame(lines[i])) {
			continue
		}
		j := i + 1
		for j < len(lines) && trimFrame(lines[j]) == "" {
			j++
		}
		if j >= len(lines) {
			continue
		}
		tj := trimFrame(lines[j])
		if !rePromptRow.MatchString(tj) || reNumberedOpt.MatchString(tj) {
			continue
		}
		for k := j + 1; k < len(lines) && k-i <= 10; k++ {
			if isBoxEdge(trimFrame(lines[k])) {
				return true
			}
		}
	}
	return false
}

func underInputBox(lines []string, h int) bool {
	bottom := -1
	if strings.HasPrefix(trimFrame(lines[h]), "───") {
		bottom = h
	} else {
		for i, seen := h-1, 0; i >= 0 && seen < 3; i-- {
			t := trimFrame(lines[i])
			if t == "" {
				continue
			}
			seen++
			if isRule(t) {
				bottom = i
				break
			}
		}
	}
	for panels := 0; bottom >= 0 && panels < 3; panels++ {
		top := -1
		for i := bottom - 1; i >= 0 && bottom-i <= 10; i-- {
			if isRule(trimFrame(lines[i])) {
				top = i
				break
			}
		}
		if top < 0 {
			return false
		}
		tasks := false
		for j := top + 1; j < bottom; j++ {
			t := trimFrame(lines[j])
			if t == "" {
				continue
			}
			if reAgyTask.MatchString(t) {
				tasks = true
				continue
			}
			if tasks {
				return false
			}
			return rePromptRow.MatchString(t)
		}
		if !tasks {
			return false
		}
		bottom = top
	}
	return false
}

// parseNumberedDialog parses AGY's numbered permission and ask_question dialogs
// while rejecting numbered lists inside normal replies above the input box.
func parseNumberedDialog(whole []string) *ApprovalDialog {
	off := max(0, len(whole)-40)
	raw := whole[off:]
	trimmed := make([]string, len(raw))
	for i, l := range raw {
		trimmed[i] = trimFrame(l)
	}

	type found struct {
		start   int
		end     int
		options []DialogOption
		cursor  int
	}
	var best *found
	var cur []DialogOption
	curCursor := -1
	start := 0
	wrapAt := -1

	for i, line := range trimmed {
		if i == wrapAt+1 && len(cur) > 0 && promptWraps(raw[i], line) {
			next := append([]DialogOption(nil), cur...)
			next[len(next)-1].Label = joinWrapped(next[len(next)-1].Label, line)
			cur = next
			wrapAt = i
			if len(cur) >= 2 {
				best = &found{start: start, end: i, options: cur, cursor: curCursor}
			}
			continue
		}
		m := reNumberedOpt.FindStringSubmatchIndex(line)
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(line[m[4]:m[5]])
		if n == 1 {
			cur = nil
			curCursor = -1
			start = i
		} else if n != len(cur)+1 {
			cur = nil
			curCursor = -1
			continue
		}
		label := ""
		if m[6] >= 0 {
			label = strings.TrimSpace(line[m[6]:m[7]])
		}
		var checked *bool
		if bm := reCheckbox.FindStringSubmatchIndex(label); bm != nil {
			c := label[bm[2]:bm[3]] != " "
			checked = &c
			label = strings.TrimSpace(label[bm[1]:])
		}
		if m[2] >= 0 && curCursor < 0 {
			curCursor = len(cur)
		}
		next := make([]DialogOption, len(cur), len(cur)+1)
		copy(next, cur)
		cur = append(next, DialogOption{Number: n, Label: label, Checked: checked})
		wrapAt = i
		if len(cur) >= 2 {
			best = &found{start: start, end: i, options: cur, cursor: curCursor}
		}
	}
	if best == nil || len(best.options) < 2 {
		return nil
	}

	// Reject numbered lists inside normal replies above an input box.
	if inputBoxBelow(raw, best.end) {
		return nil
	}

	// Find question/title line right above the options.
	title := ""
	titleRow := -1
	for i := best.start - 1; i >= 0; i-- {
		if trimmed[i] != "" && !isBorderOnly(trimmed[i]) {
			title = trimmed[i]
			titleRow = i
			break
		}
	}

	h := hintRow(raw)
	isMenu := best.cursor >= 0
	if !isMenu {
		for _, o := range best.options {
			if o.Checked != nil {
				isMenu = true
				break
			}
		}
	}
	if !isMenu && h > best.start && !underInputBox(raw, h) {
		isMenu = true
	}
	if !isMenu && reQuestionHeader.MatchString(title) {
		isMenu = true
	}
	if !isMenu {
		// Only accept unhinted bottom list if nothing follows it.
		onlyBlank := true
		for _, l := range trimmed[best.end+1:] {
			if l != "" && !isRule(l) {
				onlyBlank = false
				break
			}
		}
		isMenu = onlyBlank
	}
	if !isMenu {
		return nil
	}

	hints := ""
	cancel := false
	if h > best.start && !underInputBox(raw, h) {
		hints = trimmed[h]
		cancel = reEscHint.MatchString(hints)
	}

	// Extract panel detail strictly between the horizontal rule above the dialog
	// and titleRow, plus the panel header line right above that rule (e.g.
	// "Command", "Create file", "Question").
	header := ""
	detail := ""
	if titleRow >= 0 {
		absTitle := off + titleRow
		ruleIdx := absTitle - 1
		for ruleIdx >= 0 && !isRule(trimFrame(whole[ruleIdx])) {
			ruleIdx--
		}
		var detailLines []string
		startDetail := ruleIdx + 1
		if ruleIdx < 0 {
			startDetail = max(0, absTitle-12)
		}
		for i := startDetail; i < absTitle; i++ {
			if t := strings.TrimRight(whole[i], " \t"); strings.TrimSpace(t) != "" {
				detailLines = append(detailLines, t)
			}
		}
		detail = strings.Join(detailLines, "\n")
		if ruleIdx > 0 {
			for j := ruleIdx - 1; j >= max(0, ruleIdx-3); j-- {
				t := trimFrame(whole[j])
				if t != "" && !isBorderOnly(t) {
					if len(t) <= 40 && !strings.HasPrefix(t, "●") && !strings.HasPrefix(t, "○") && !strings.HasPrefix(t, "?") {
						header = t
					}
					break
				}
			}
		}
	}
	if title == "" {
		title = "Confirmation required"
	}

	spaceToggles := reSpaceToggleHint.MatchString(hints)
	for _, o := range best.options {
		if o.Checked != nil {
			spaceToggles = true
			break
		}
	}
	hasWriteIn := false
	writeInIdx := -1
	for i, o := range best.options {
		low := strings.ToLower(strings.TrimSpace(o.Label))
		if strings.HasPrefix(low, "write-in") || strings.HasPrefix(low, "type something") {
			hasWriteIn = true
			writeInIdx = i
		}
	}
	isQuestion := spaceToggles || hasWriteIn || strings.EqualFold(header, "question")
	if m := reQuestionHeader.FindStringSubmatch(title); m != nil {
		isQuestion = true
		header = m[1]
	}

	return &ApprovalDialog{
		Title:         title,
		Header:        header,
		Detail:        detail,
		Options:       best.options,
		SelectedIndex: best.cursor,
		IsQuestion:    isQuestion,
		SpaceToggles:  spaceToggles,
		HasWriteIn:    hasWriteIn,
		WriteInIndex:  writeInIdx,
		Cancel:        cancel,
		Hints:         hints,
	}
}

func agyDetailPairs(labels []string, cur int, hint string) bool {
	n := len(labels)
	if !reAgyKeys.MatchString(hint) || n < 4 || n%2 != 0 || cur < 0 || cur%2 != 0 {
		return false
	}
	for k := 0; k < n; k += 2 {
		a, b := len(strings.Fields(labels[k])), len(strings.Fields(labels[k+1]))
		if b < 4 || b <= a {
			return false
		}
	}
	return true
}

func askingRowFirst(above []string) []string {
	if len(above) < 3 || !strings.HasSuffix(above[0], ":") {
		return above
	}
	for i := 2; i < len(above); i++ {
		if above[i-1] != "" || !strings.HasSuffix(above[i], "?") {
			continue
		}
		lead := ""
		for _, l := range above[:i] {
			if l != "" {
				lead = strings.TrimSpace(lead + " " + l)
			}
		}
		out := []string{above[i], "", lead}
		return append(out, above[i+1:]...)
	}
	return above
}

// parseBareDialog parses unnumbered arrow-navigated dialogs such as AGY's
// workspace trust prompt ("Do you trust the contents of this project?") and
// quota-limit dialog ("Quota limit reached", where each option has a dim
// description row under it).
func parseBareDialog(whole []string) *ApprovalDialog {
	off := max(0, len(whole)-40)
	raw := whole[off:]
	h := hintRow(raw)
	if h < 0 || underInputBox(raw, h) || inputBoxBelow(raw, h) {
		return nil
	}

	// Find cursor row above the hint.
	cur, col := -1, 0
	for i := h - 1; i >= 0 && h-i <= 24; i-- {
		line := stripFrameLeft(raw[i])
		if m := reBareCursor.FindStringSubmatch(line); m != nil {
			cur = i
			text := m[3]
			if k := reBareMark.FindString(text); k != "" {
				text = text[len(k):]
			}
			col = len([]rune(line)) - len([]rune(text))
			break
		}
	}
	if cur < 0 {
		return nil
	}

	blank := func(i int) bool { return strings.TrimSpace(trimFrame(raw[i])) == "" }
	rowAt := func(i int) (string, bool) {
		line := strings.TrimRight(stripFrameLeft(raw[i]), " │┃║")
		var text string
		if i == cur {
			text = reBareCursor.FindStringSubmatch(line)[3]
		} else {
			lead := len([]rune(reLeadSpace.FindString(line)))
			text = strings.TrimSpace(line)
			if text == "" {
				return "", false
			}
			if k := reBareMark.FindString(text); k != "" && lead+len([]rune(k)) == col {
				return strings.TrimSpace(text[len(k):]), true
			}
			if lead != col {
				return "", false
			}
		}
		if k := reBareMark.FindString(text); k != "" {
			return strings.TrimSpace(text[len(k):]), true
		}
		return strings.TrimSpace(text), true
	}
	isRow := func(i int) bool {
		_, ok := rowAt(i)
		return ok
	}
	wrapped := func(i int) bool {
		if col < 2 || i == 0 || blank(i) || blank(i-1) {
			return false
		}
		t := trimFrame(raw[i])
		if t == "" || isBorderOnly(t) {
			return false
		}
		return len([]rune(reLeadSpace.FindString(stripFrameLeft(raw[i])))) == 0 && !isRow(i)
	}

	first, last := cur, cur
	for i := cur - 1; i >= 0; i-- {
		if blank(i) {
			continue
		}
		if wrapped(i) {
			j := i - 1
			for j > 0 && wrapped(j) {
				j--
			}
			if !isRow(j) {
				break
			}
			i = j
		} else if !isRow(i) {
			break
		}
		first = i
	}
	for i := cur + 1; i < h; i++ {
		if blank(i) {
			continue
		}
		if !isRow(i) && !wrapped(i) {
			break
		}
		last = i
	}

	type bareRow struct {
		i     int
		label string
	}
	var rows []bareRow
	for i := first; i <= last; i++ {
		if label, ok := rowAt(i); ok {
			rows = append(rows, bareRow{i: i, label: label})
		} else if wrapped(i) && len(rows) > 0 {
			rows[len(rows)-1].label = joinWrapped(rows[len(rows)-1].label, strings.TrimSpace(trimFrame(raw[i])))
		}
	}

	// Collapse AGY's paired choice + description rows (e.g. quota-limit dialog).
	details := map[int]string{}
	labels := make([]string, len(rows))
	curRowIdx := -1
	for k, r := range rows {
		labels[k] = r.label
		if r.i == cur {
			curRowIdx = k
		}
	}
	hintText := trimFrame(raw[h])
	if agyDetailPairs(labels, curRowIdx, hintText) {
		kept := make([]bareRow, 0, len(rows)/2)
		for k := 0; k < len(rows); k += 2 {
			kept = append(kept, rows[k])
			details[rows[k].i] = rows[k+1].label
		}
		rows = kept
	}

	var opts []DialogOption
	selectedIdx := -1
	for _, r := range rows {
		if r.label == "" {
			continue
		}
		if r.i == cur {
			selectedIdx = len(opts)
		}
		opts = append(opts, DialogOption{
			Label:  r.label,
			Detail: details[r.i],
		})
	}
	if len(opts) < 2 {
		return nil
	}

	// Collect question and context above the list, stopping at horizontal rules.
	var above []string
	for i := first - 1; i >= 0 && first-i <= 14; i-- {
		t := trimFrame(raw[i])
		if t != "" && isBorderOnly(t) {
			break
		}
		above = append([]string{t}, above...)
	}
	for len(above) > 0 && above[0] == "" {
		above = above[1:]
	}
	if len(above) > 1 && reAgyDialogTitle.MatchString(above[0]) {
		above = above[1:]
	}
	for len(above) > 0 && above[0] == "" {
		above = above[1:]
	}
	for len(above) > 0 && above[len(above)-1] == "" {
		above = above[:len(above)-1]
	}
	above = askingRowFirst(above)

	title := "Confirmation required"
	var detailLines []string
	if len(above) > 0 {
		q, k := above[0], 1
		for k < len(above) && above[k] != "" && !reSentenceEnd.MatchString(q) {
			q += " " + above[k]
			k++
		}
		title = q
		para := ""
		for _, l := range above[k:] {
			if l == "" {
				if para != "" {
					detailLines = append(detailLines, para)
				}
				para = ""
				continue
			}
			if para != "" {
				para += " "
			}
			para += l
		}
		if para != "" {
			detailLines = append(detailLines, para)
		}
	}
	detailText := strings.Join(detailLines, "\n")
	lowerAll := strings.ToLower(title + "\n" + detailText)
	isTrust := strings.Contains(lowerAll, "do you trust the contents of this project") ||
		(strings.Contains(lowerAll, "trust") && strings.Contains(strings.ToLower(opts[0].Label), "trust this folder"))

	return &ApprovalDialog{
		Title:         title,
		Detail:        detailText,
		Options:       opts,
		SelectedIndex: selectedIdx,
		IsTrustPrompt: isTrust,
		Cancel:        reEscHint.MatchString(hintText),
		Hints:         hintText,
	}
}

func agyInputBoxBottom(lines []string) int {
	for b := len(lines) - 1; b > 0; b-- {
		edge := trimFrame(lines[b])
		if !isRule(edge) {
			continue
		}
		for t := b - 1; t >= 0 && b-t <= 12; t-- {
			top := trimFrame(lines[t])
			if !isRule(top) {
				continue
			}
			if utf8.RuneCountInString(top) == utf8.RuneCountInString(edge) && agyDraftRows(lines[t+1:b]) {
				return b
			}
			break
		}
	}
	return -1
}

func agyDraftRows(rows []string) bool {
	if len(rows) == 0 || !rePromptRow.MatchString(trimFrame(rows[0])) {
		return false
	}
	for _, r := range rows[1:] {
		if strings.TrimSpace(r) != "" && !strings.HasPrefix(r, " ") {
			return false
		}
	}
	return true
}

func hasAgyInputBox(lines []string) bool {
	b := agyInputBoxBottom(lines)
	if b < 0 {
		return false
	}
	// Make sure the box sits near the bottom (allowing background tasks, panel,
	// or footer below it).
	return len(lines)-1-b <= 25
}

func agyWorkRows(rows []string) bool {
	n := 0
	for _, r := range rows {
		t := trimFrame(r)
		if t == "" {
			continue
		}
		if !reAgyWorkRow.MatchString(t) {
			return false
		}
		n++
	}
	return n > 0
}

func agyFootRow(l string) bool {
	t := trimFrame(l)
	return reIdleFooter.MatchString(t) || reBusyFooter.MatchString(t) || reAgyKeys.MatchString(t) ||
		reAgyStatusRow.MatchString(l) || rePromptHint.MatchString(reParen.ReplaceAllString(t, ""))
}

// extractAgyPanel extracts text drawn by AGY's local commands (/skills, /usage,
// /context) under its input box, excluding footers, status lines, and task rows.
func extractAgyPanel(lines []string) string {
	bottom := agyInputBoxBottom(lines)
	if bottom < 0 || bottom+1 >= len(lines) {
		return ""
	}
	rest := lines[bottom+1:]
	for i, l := range rest {
		if !isRule(trimFrame(l)) {
			continue
		}
		if agyWorkRows(rest[:i]) {
			rest = rest[i+1:]
		}
		break
	}
	var out []string
	for _, l := range rest {
		l = strings.TrimRightFunc(l, unicode.IsSpace)
		if l == "" && (len(out) == 0 || out[len(out)-1] == "") {
			continue
		}
		out = append(out, l)
	}
	for len(out) > 0 && (out[len(out)-1] == "" || agyFootRow(out[len(out)-1])) {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n")
}
