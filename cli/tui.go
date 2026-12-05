package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/progress"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// runTUI is what `espcrypt` without arguments opens.
func runTUI() error {
	s := newSession()
	defer s.close()
	program = tea.NewProgram(newModel(s), tea.WithAltScreen())
	_, err := program.Run()
	return err
}

const (
	pageDash = iota
	pageBoards
	pageVaults
	pageSSH
	pageKeyfiles
	pageMirror
	pageLog
)

var pageNames = []struct{ icon, name string }{
	{"◆", "Dashboard"}, {"●", "Boards"}, {"■", "Vaults"}, {"▲", "SSH keys"},
	{"◇", "Keyfiles"}, {"⇄", "Mirror"}, {"≡", "Activity"},
}

type row struct {
	label, detail string
	style         lipgloss.Style
	enter         func(m *model) tea.Cmd
	keys          map[string]func(m *model) tea.Cmd
}

type field struct {
	label   string
	input   textinput.Model
	options []string
	choice  int
	showIf  func(f *form) bool
}

type form struct {
	title, note string
	fields      []field
	focus       int
	submit      func(m *model, vals []string) tea.Cmd
}

func (f *form) visible(i int) bool { return f.fields[i].showIf == nil || f.fields[i].showIf(f) }

func (f *form) value(i int) string {
	if f.fields[i].options != nil {
		return f.fields[i].options[f.fields[i].choice]
	}
	return f.fields[i].input.Value()
}

type confirm struct {
	title, message, word string
	danger               bool
	input                textinput.Model
	yes                  func(m *model) tea.Cmd
}

type infoBox struct{ title, body string }

type tickMsg time.Time
type refreshTick time.Time

type mirrorView struct {
	lines   []string
	summary string
	err     string
	at      time.Time
}

type model struct {
	s       *session
	w, h    int
	page    int
	focus   bool
	cursor  map[int]int
	snap    snapshot
	loaded  bool
	busy    string
	prog    progressMsg
	spin    spinner.Model
	bar     progress.Model
	form    *form
	confirm *confirm
	info    *infoBox
	toast   string
	toastOK bool
	toastAt time.Time
	phase   int
	mirror  mirrorView
}

func newModel(s *session) *model {
	sp := spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(lipgloss.NewStyle().Foreground(cAccent)))
	bar := progress.New(progress.WithGradient("#10b981", "#a3e635"), progress.WithoutPercentage())
	return &model{s: s, cursor: map[int]int{}, spin: sp, bar: bar}
}

func tick() tea.Cmd {
	return tea.Tick(110*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func refreshLater() tea.Cmd {
	return tea.Tick(4*time.Second, func(t time.Time) tea.Msg { return refreshTick(t) })
}

func (m *model) Init() tea.Cmd {
	return tea.Batch(tick(), m.spin.Tick, refreshCmd(m.s, true), refreshLater())
}

func (m *model) notify(s string, ok bool) {
	m.toast, m.toastOK, m.toastAt = s, ok, time.Now()
}

func (m *model) start(label string, cmd tea.Cmd) tea.Cmd {
	m.busy = label
	m.prog = progressMsg{}
	return cmd
}

func newInput(placeholder string, secret bool) textinput.Model {
	ti := textinput.New()
	ti.Placeholder = placeholder
	ti.Prompt = "› "
	ti.PromptStyle = sAccent
	ti.Cursor.Style = sAccent
	ti.Width = 50
	if secret {
		ti.EchoMode = textinput.EchoPassword
		ti.EchoCharacter = '•'
	}
	return ti
}

func (m *model) openForm(f *form) tea.Cmd {
	m.form = f
	for i := range f.fields {
		f.fields[i].input.Blur()
	}
	f.focus = 0
	if len(f.fields) > 0 && f.fields[0].options == nil {
		return f.fields[0].input.Focus()
	}
	return nil
}

func (m *model) ask(c *confirm) tea.Cmd {
	m.confirm = c
	if c.word != "" {
		c.input = newInput(c.word, false)
		return c.input.Focus()
	}
	return nil
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		m.bar.Width = max(20, min(60, m.w-40))
		return m, nil
	case tickMsg:
		m.phase++
		if m.toast != "" && time.Since(m.toastAt) > 6*time.Second {
			m.toast = ""
		}
		return m, tick()
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case refreshTick:
		var cmds []tea.Cmd
		if m.busy == "" {
			cmds = append(cmds, refreshCmd(m.s, false))
		}
		return m, tea.Batch(append(cmds, refreshLater())...)
	case snapMsg:
		m.snap, m.loaded = snapshot(msg), true
		return m, nil
	case progressMsg:
		m.prog = msg
		if msg.Text != "" && m.busy != "" {
			m.busy = msg.Text
		}
		return m, nil
	case doneMsg:
		m.busy = ""
		var cmds []tea.Cmd
		if msg.Err != nil {
			m.handleError(msg.Err)
		} else if msg.OK != "" {
			m.notify(msg.OK, true)
			m.s.logf("info", "%s", msg.OK)
		}
		if msg.After != nil {
			cmds = append(cmds, msg.After(m))
		}
		if msg.Refresh {
			cmds = append(cmds, refreshCmd(m.s, true))
		}
		return m, tea.Batch(cmds...)
	case tea.KeyMsg:
		return m, m.key(msg)
	}
	return m, nil
}

var codePrefix = regexp.MustCompile(`^[A-Z][A-Z0-9_]+(\[[^\]]*\])?: `)

func (m *model) handleError(err error) {
	e := codePrefix.ReplaceAllString(err.Error(), "")
	m.notify(e, false)
	m.s.logf("error", "%s", e)
}

func (m *model) key(k tea.KeyMsg) tea.Cmd {
	if k.String() == "ctrl+c" {
		return tea.Quit
	}
	if m.info != nil {
		switch k.String() {
		case "esc", "enter", "q":
			m.info = nil
		case "c":
			if err := copyToClipboard(m.info.body); err != nil {
				m.notify("Could not copy: "+err.Error(), false)
			} else {
				m.notify("Copied to clipboard", true)
			}
		}
		return nil
	}
	if m.confirm != nil {
		return m.keyConfirm(k)
	}
	if m.form != nil {
		return m.keyForm(k)
	}
	if m.busy != "" {
		return nil
	}
	rows := m.rows()
	cur := m.cursor[m.page]
	switch k.String() {
	case "q":
		return tea.Quit
	case "r":
		if !m.focus || m.page != pageVaults {
			return refreshCmd(m.s, true)
		}
	case "tab":
		m.focus = !m.focus
		return nil
	case "up", "k":
		if !m.focus {
			m.page = (m.page - 1 + len(pageNames)) % len(pageNames)
		} else if cur > 0 {
			m.cursor[m.page] = cur - 1
		}
		return nil
	case "down", "j":
		if !m.focus {
			m.page = (m.page + 1) % len(pageNames)
		} else if cur < len(rows)-1 {
			m.cursor[m.page] = cur + 1
		}
		return nil
	case "right":
		if !m.focus {
			m.focus = true
			return nil
		}
	case "left", "esc":
		m.focus = false
		return nil
	case "enter":
		if !m.focus {
			m.focus = true
			return nil
		}
		if cur < len(rows) && rows[cur].enter != nil {
			return rows[cur].enter(m)
		}
		return nil
	}
	if k.Type == tea.KeyRunes && len(k.Runes) == 1 {
		if n := int(k.Runes[0] - '1'); n >= 0 && n < len(pageNames) && !m.focus {
			m.page = n
			return nil
		}
	}
	if m.focus && cur < len(rows) && rows[cur].keys != nil {
		if fn := rows[cur].keys[k.String()]; fn != nil {
			return fn(m)
		}
	}
	if fn := m.pageKeys()[k.String()]; fn != nil {
		return fn(m)
	}
	return nil
}

func (m *model) keyForm(k tea.KeyMsg) tea.Cmd {
	f := m.form
	fld := &f.fields[f.focus]
	move := func(d int) tea.Cmd {
		fld.input.Blur()
		for range f.fields {
			f.focus = (f.focus + d + len(f.fields)) % len(f.fields)
			if f.visible(f.focus) {
				break
			}
		}
		if f.fields[f.focus].options == nil {
			return f.fields[f.focus].input.Focus()
		}
		return nil
	}
	switch k.String() {
	case "esc":
		m.form = nil
		return nil
	case "tab", "down":
		return move(1)
	case "shift+tab", "up":
		return move(-1)
	case "left":
		if fld.options != nil {
			fld.choice = (fld.choice - 1 + len(fld.options)) % len(fld.options)
			return nil
		}
	case "right":
		if fld.options != nil {
			fld.choice = (fld.choice + 1) % len(fld.options)
			return nil
		}
	case "enter":
		last := len(f.fields) - 1
		for last > 0 && !f.visible(last) {
			last--
		}
		if f.focus < last {
			return move(1)
		}
		vals := make([]string, len(f.fields))
		for i := range f.fields {
			vals[i] = f.value(i)
		}
		m.form = nil
		return f.submit(m, vals)
	}
	if fld.options != nil {
		return nil
	}
	var cmd tea.Cmd
	fld.input, cmd = fld.input.Update(k)
	return cmd
}

func (m *model) keyConfirm(k tea.KeyMsg) tea.Cmd {
	c := m.confirm
	switch k.String() {
	case "esc", "n":
		if c.word == "" || k.String() == "esc" {
			m.confirm = nil
			return nil
		}
	case "enter", "y":
		if c.word != "" && k.String() == "y" {
			break
		}
		if c.word != "" && c.input.Value() != c.word {
			m.notify("Type "+c.word+" to confirm", false)
			return nil
		}
		m.confirm = nil
		return c.yes(m)
	}
	if c.word != "" {
		var cmd tea.Cmd
		c.input, cmd = c.input.Update(k)
		return cmd
	}
	return nil
}

// ---- view ----

func (m *model) View() string {
	if m.w == 0 {
		return ""
	}
	header := m.headerView()
	footer := m.footerView()
	bodyH := m.h - lipgloss.Height(header) - lipgloss.Height(footer)
	menu := m.menuView(bodyH)
	contentW := m.w - lipgloss.Width(menu) - 1
	content := m.contentView(contentW, bodyH)
	body := lipgloss.JoinHorizontal(lipgloss.Top, menu, " ", content)
	screen := lipgloss.JoinVertical(lipgloss.Left, header, body, footer)

	var modal string
	switch {
	case m.form != nil:
		modal = m.formView()
	case m.confirm != nil:
		modal = m.confirmView()
	case m.info != nil:
		modal = m.infoView()
	}
	if modal != "" {
		return lipgloss.Place(m.w, m.h, lipgloss.Center, lipgloss.Center, modal, lipgloss.WithWhitespaceChars(" "))
	}
	return screen
}

func (m *model) headerView() string {
	s := m.snap
	title := gradient("▌espcrypt", m.phase/2)
	var pills []string
	if !m.loaded {
		pills = append(pills, m.spin.View()+sMuted.Render(" looking for boards…"))
	} else {
		if len(s.Boards) == 0 {
			pills = append(pills, pill(false, "", "no board"))
		}
		for _, b := range s.Boards {
			switch {
			case !b.St.Initialized:
				pills = append(pills, warnPill(short(b.St.DeviceID)+" no passphrase"))
			case b.St.Unlocked:
				pills = append(pills, pill(true, short(b.St.DeviceID)+" unlocked", ""))
			default:
				pills = append(pills, warnPill(short(b.St.DeviceID)+" locked"))
			}
		}
		open := 0
		for _, v := range s.Vaults {
			if v.Mounted {
				open++
			}
		}
		pills = append(pills, pill(open > 0, fmt.Sprintf("%d vault(s) open", open), fmt.Sprintf("%d vault(s)", len(s.Vaults))))
	}
	right := strings.Join(pills, " ")
	gap := max(1, m.w-lipgloss.Width(title)-lipgloss.Width(right)-2)
	line := " " + title + strings.Repeat(" ", gap) + right
	sub := " " + sDim.Render("vaults, keyfiles and SSH keys on your espvault · "+version)
	return line + "\n" + sub + "\n"
}

func (m *model) menuView(h int) string {
	var b strings.Builder
	for i, p := range pageNames {
		label := fmt.Sprintf("%s  %s", p.icon, p.name)
		switch {
		case i == m.page && !m.focus:
			b.WriteString(sSelected.Width(18).Render(label))
		case i == m.page:
			b.WriteString(sAccent.Padding(0, 1).Width(18).Render(label))
		default:
			b.WriteString(sItem.Width(18).Foreground(cMuted).Render(label))
		}
		b.WriteString("\n")
	}
	style := sPanel
	if !m.focus {
		style = sFocus
	}
	return style.Padding(1, 1).Height(max(3, h-2)).MaxHeight(h).Render(strings.TrimRight(b.String(), "\n"))
}

func (m *model) contentView(w, h int) string {
	style := sPanel
	if m.focus {
		style = sFocus
	}
	inner := w - 6
	var b strings.Builder
	b.WriteString(sTitle.Render(pageNames[m.page].name) + "\n")
	b.WriteString(lipgloss.NewStyle().Foreground(cMuted).Width(inner).Render(m.pageIntro()) + "\n\n")

	if m.page == pageDash {
		b.WriteString(m.dashSummary(inner) + "\n")
	}
	if m.page == pageMirror && (len(m.mirror.lines) > 0 || m.mirror.err != "") {
		for _, l := range m.mirror.lines {
			b.WriteString(sMuted.Render(truncate(l, inner)) + "\n")
		}
		if m.mirror.err != "" {
			b.WriteString(sErr.Render(lipgloss.NewStyle().Width(inner).Render(m.mirror.err)) + "\n")
		} else {
			st := sOK
			if m.mirror.summary != "In sync." {
				st = sWarn
			}
			b.WriteString(st.Render(m.mirror.summary) + sDim.Render("  checked "+m.mirror.at.Format("15:04:05")) + "\n")
		}
		b.WriteString("\n")
	}
	if m.page == pageLog {
		lines := m.s.logLines()
		maxLines := max(1, h-8)
		if len(lines) > maxLines {
			lines = lines[len(lines)-maxLines:]
		}
		if len(lines) == 0 {
			b.WriteString(sDim.Render("Nothing logged yet."))
		}
		for _, l := range lines {
			b.WriteString(truncate(l, inner) + "\n")
		}
		return style.Width(w - 2).Height(max(3, h-2)).MaxHeight(h).Render(b.String())
	}

	rows := m.rows()
	cur := m.cursor[m.page]
	if cur >= len(rows) {
		cur = max(0, len(rows)-1)
		m.cursor[m.page] = cur
	}
	busy := ""
	if m.busy != "" {
		busy = "\n" + m.busyView()
	}
	avail := max(1, h-4-lipgloss.Height(b.String())-lipgloss.Height(busy)+1)
	start := 0
	if len(rows) > avail {
		avail = max(1, avail-2)
		start = min(max(0, cur-avail/2), len(rows)-avail)
	}
	end := min(len(rows), start+avail)
	if start > 0 {
		b.WriteString(sDim.Render(fmt.Sprintf("  ↑ %d more", start)) + "\n")
	}
	for i := start; i < end; i++ {
		r := rows[i]
		label := r.label
		if r.style.GetForeground() != nil && i != cur {
			label = r.style.Render(label)
		}
		detail := sMuted.Render(truncate(r.detail, max(10, inner-lipgloss.Width(r.label)-8)))
		if i == cur && m.focus {
			b.WriteString(sSelected.Render("› "+r.label) + "  " + detail + "\n")
		} else {
			b.WriteString("  " + sItem.Render(label) + "  " + detail + "\n")
		}
	}
	if end < len(rows) {
		b.WriteString(sDim.Render(fmt.Sprintf("  ↓ %d more", len(rows)-end)) + "\n")
	}
	b.WriteString(busy)
	return style.Width(w - 2).Height(max(3, h-2)).MaxHeight(h).Render(strings.TrimRight(b.String(), "\n"))
}

func (m *model) busyView() string {
	line := m.spin.View() + " " + sAccent.Render(m.busy)
	if m.prog.Total > 0 {
		pct := float64(m.prog.Done) / float64(m.prog.Total)
		line += "\n\n" + m.bar.ViewAs(pct) + "  " + sTitle.Render(fmt.Sprintf("%3.0f%%", pct*100))
	}
	return line
}

func (m *model) dashSummary(w int) string {
	s := m.snap
	boards := sErr.Render("none on USB")
	if len(s.Boards) > 0 {
		n := 0
		for _, b := range s.Boards {
			if b.St.Unlocked {
				n++
			}
		}
		boards = sOK.Render(fmt.Sprintf("%d connected", len(s.Boards))) + sMuted.Render(fmt.Sprintf(", %d unlocked", n))
	} else if len(s.Busy) > 0 {
		boards = sWarn.Render("held by the app")
	}
	vc := sErr.Render("not installed")
	if s.VC.Broken {
		vc = sWarn.Render(s.VC.BrokenReason)
	} else if s.VC.Installed {
		vc = sOK.Render("ready") + sMuted.Render(strings.TrimRight(" "+s.VC.Version+" "+s.VC.Fuse, " "))
	}
	open := 0
	for _, v := range s.Vaults {
		if v.Mounted {
			open++
		}
	}
	left := strings.Join([]string{kv("Boards", boards), kv("VeraCrypt", vc)}, "\n")
	right := strings.Join([]string{kv("Vaults", fmt.Sprintf("%d, %d open", len(s.Vaults), open)),
		kv("SSH keys", fmt.Sprint(len(s.Keys)))}, "\n")
	colW := max(30, w/2-2)
	return lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.NewStyle().Width(colW).Render(left), lipgloss.NewStyle().Width(colW).Render(right)) + "\n"
}

func (m *model) pageIntro() string {
	switch m.page {
	case pageDash:
		return "Status at a glance and the next steps."
	case pageBoards:
		return "espvaults on USB. enter unlock/lock · i details · p change passphrase · u update firmware"
	case pageVaults:
		return "VeraCrypt vaults whose keyfile lives on a board. enter open · c close · C close all · r rename · p password · d remove from list · n new · o open file"
	case pageSSH:
		return "Keys that never leave the board. enter show · c copy · n new"
	case pageKeyfiles:
		return "The VeraCrypt keyfiles stored on the unlocked boards."
	case pageMirror:
		return "Two boards that hold the same data (USB or Wi-Fi). Set up the mirror in the app."
	case pageLog:
		return "What happened in this session."
	}
	return ""
}

func (m *model) footerView() string {
	if m.toast != "" {
		icon, st := "✓ ", sOK
		if !m.toastOK {
			icon, st = "✗ ", sErr
		}
		return "\n " + st.Render(icon+truncate(m.toast, m.w-6))
	}
	pairs := []string{"↑↓", "move", "→/enter", "open", "←/esc", "back", "q", "quit", "tab", "switch panel", "1-7", "jump", "r", "refresh"}
	for n := len(pairs); n >= 2; n -= 2 {
		if h := helpLine(pairs[:n]...); lipgloss.Width(h) <= m.w-2 {
			return "\n " + h
		}
	}
	return "\n"
}

func (m *model) formView() string {
	f := m.form
	var b strings.Builder
	b.WriteString(gradient(f.title, m.phase/2) + "\n")
	if f.note != "" {
		b.WriteString(sMuted.Render(f.note) + "\n")
	}
	b.WriteString("\n")
	for i, fld := range f.fields {
		if !f.visible(i) {
			continue
		}
		label := sMuted.Render(fld.label)
		if i == f.focus {
			label = sAccent.Render(fld.label)
		}
		b.WriteString(label + "\n")
		if fld.options != nil {
			var opts []string
			for j, o := range fld.options {
				switch {
				case j == fld.choice && i == f.focus:
					opts = append(opts, sSelected.Render(o))
				case j == fld.choice:
					opts = append(opts, sAccent.Render("["+o+"]"))
				default:
					opts = append(opts, sMuted.Render(" "+o+" "))
				}
			}
			b.WriteString("  " + strings.Join(opts, " ") + "\n\n")
		} else {
			b.WriteString(fld.input.View() + "\n\n")
		}
	}
	b.WriteString(helpLine("enter", "next/ok", "tab", "next", "←→", "choose", "esc", "cancel"))
	return sModal.Width(min(80, m.w-4)).Render(b.String())
}

func (m *model) confirmView() string {
	c := m.confirm
	title := sTitle.Render(c.title)
	if c.danger {
		title = sErr.Bold(true).Render("⚠ " + c.title)
	}
	body := title + "\n\n" + c.message + "\n\n"
	if c.word != "" {
		body += sMuted.Render("Type ") + sErr.Render(c.word) + sMuted.Render(" and press enter") + "\n" + c.input.View() + "\n\n" + helpLine("esc", "cancel")
	} else {
		body += helpLine("y/enter", "yes", "n/esc", "no")
	}
	style := sModal
	if c.danger {
		style = style.BorderForeground(cErr)
	}
	return style.Width(min(76, m.w-4)).Render(body)
}

func (m *model) infoView() string {
	body := sTitle.Render(m.info.title) + "\n\n" + lipgloss.NewStyle().Width(min(70, m.w-10)).Render(m.info.body) + "\n\n" + helpLine("c", "copy", "enter/esc", "close")
	return sModal.Width(min(78, m.w-4)).Render(body)
}

func truncate(s string, n int) string {
	if n <= 1 || lipgloss.Width(s) <= n {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && lipgloss.Width(string(r)) > n-1 {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}
