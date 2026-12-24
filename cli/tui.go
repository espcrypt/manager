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

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/firmware"
)

// runTUI is what `espcrypt` without arguments opens.
func runTUI() error {
	s := newSession()
	defer s.close()
	s.startReach()
	program = tea.NewProgram(newModel(s), tea.WithAltScreen())
	go s.watchLinks()
	go s.watchAway()
	_, err := program.Run()
	return err
}

// The same order as in the app.
const (
	pageDash = iota
	pageVaults
	pageServers
	pageMachines
	pageLogins
	pageSlots
	pageStatic
	pageSSH
	pageRSA
	pageKeyfiles
	pagePasskeys
	pageBoards
	pageWireless
	pageMirror
	pageBackup
	pageLED
	pageFirmware
	pageSettings
	pageLog
)

var pageNames = []struct{ icon, name string }{
	{"◆", "Home"}, {"■", "Vaults"}, {"▤", "Servers"}, {"▣", "Machines"}, {"*", "Passwords"}, {"#", "Codes"}, {"¤", "Static keys"}, {"▲", "SSH keys"},
	{"§", "Keys & certs"}, {"◇", "Keyfiles"}, {"✦", "Passkeys"}, {"●", "Boards"}, {"≈", "Wireless"}, {"⇄", "Mirror"}, {"↺", "Backup"}, {"○", "LED"},
	{"↯", "Firmware"}, {"⚙", "Settings"}, {"≡", "Activity"},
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

// window is the range of fields that fits in h lines, with the focus in it.
func (f *form) window(h int) (first, last int) {
	first, last = f.focus, f.focus
	room := max(1, h/3) - 1
	for step := true; room > 0 && step; {
		step = false
		for i := last + 1; i < len(f.fields) && !step; i++ {
			if f.visible(i) {
				last, step = i, true
				room--
			}
		}
		if room == 0 {
			break
		}
		for i, up := first-1, false; i >= 0 && !up; i-- {
			if f.visible(i) {
				first, up, step = i, true, true
				room--
			}
		}
	}
	return first, last
}

func (f *form) more(last int) bool {
	for i := last + 1; i < len(f.fields); i++ {
		if f.visible(i) {
			return true
		}
	}
	return false
}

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
	no                   func()
}

type infoBox struct{ title, body string }

type tickMsg time.Time
type refreshTick time.Time

type mirrorView struct {
	lines   []string
	summary string
	// choose: both sides changed, so the user picks one.
	choose bool
	err    string
	at     time.Time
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
	radio   map[string]radioView
	nearby  []string
	search  *searchBox

	releases    []firmware.Release
	askedFW     bool
	mirrorTried time.Time
	backupTried time.Time
}

type radioView struct {
	r   espcrypt.RadioStatus
	err string
	at  time.Time
}

func newModel(s *session) *model {
	sp := spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(lipgloss.NewStyle().Foreground(cAccent)))
	bar := progress.New(progress.WithGradient("#10b981", "#a3e635"), progress.WithoutPercentage())
	return &model{s: s, cursor: map[int]int{}, spin: sp, bar: bar, radio: map[string]radioView{}}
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
	case searchChanged:
		return m, nil
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case refreshTick:
		var cmds []tea.Cmd
		if m.busy == "" && m.form == nil && m.confirm == nil {
			// The slots page shows TOTP codes: read them again once one ran out.
			cmds = append(cmds, refreshCmd(m.s, m.page == pageSlots && m.codeExpired()))
		}
		return m, tea.Batch(append(cmds, refreshLater())...)
	case snapMsg:
		m.snap, m.loaded = snapshot(msg), true
		if m.snap.Mirror.Main == "" {
			m.mirror = mirrorView{}
		}
		if len(m.snap.Boards) > 0 && !m.askedFW {
			m.askedFW = true
			return m, tea.Batch(loadReleases, m.autoWork())
		}
		return m, m.autoWork()
	case releasesMsg:
		m.releases = msg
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
	case agentAsk:
		return m, m.ask(&confirm{title: msg.title, message: msg.message,
			yes: func(m *model) tea.Cmd { msg.answer <- true; return nil }, no: func() { msg.answer <- false }})
	case agentWait:
		m.notify("SSH wants "+msg.comment+": unlock "+short(msg.board), false)
		if m.form == nil && m.confirm == nil && m.busy == "" {
			return m, m.unlockBoard(msg.board, nil)
		}
		return m, nil
	case remoteFound:
		if m.busy != "" {
			return m, nil
		}
		return m, refreshCmd(m.s, true)
	case tea.KeyMsg:
		return m, m.key(msg)
	}
	return m, nil
}

func (m *model) codeExpired() bool {
	age := int(time.Since(m.snap.At).Seconds())
	for _, sr := range m.snap.Slots {
		if sr.Slot.Code != "" && sr.Slot.Remaining-age <= 0 {
			return true
		}
	}
	return false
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
	if m.search != nil {
		return m.keySearch(k)
	}
	rows := m.rows()
	cur := m.cursor[m.page]
	// j and k move, unless the page uses that letter itself.
	if s := k.String(); m.focus && (s == "j" || s == "k") {
		if cur < len(rows) && rows[cur].keys[s] != nil {
			return rows[cur].keys[s](m)
		}
		if fn := m.pageKeys()[s]; fn != nil {
			return fn(m)
		}
	}
	switch k.String() {
	case "/":
		return m.openSearch()
	case ":":
		return m.askCommand()
	case "q":
		return tea.Quit
	case "R":
		if !m.focus {
			m.s.mu.Lock()
			m.s.forceRemote = true
			m.s.mu.Unlock()
			m.notify("Looking for boards over the air…", true)
			return refreshCmd(m.s, true)
		}
	case "r":
		if !m.focus {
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
		if n := int(k.Runes[0] - '1'); n >= 0 && n < 9 && n < len(pageNames) && !m.focus {
			m.page = n
			return nil
		}
		if k.Runes[0] == '0' && !m.focus {
			m.page = len(pageNames) - 1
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
			if c.no != nil {
				c.no()
			}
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
	case m.search != nil:
		modal = m.searchBoxView()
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
			name := short(b.St.DeviceID) + via(b)
			switch {
			case !b.St.Initialized:
				pills = append(pills, warnPill(name+" no passphrase"))
			case b.St.Unlocked:
				pills = append(pills, pill(true, name+" unlocked", ""))
			default:
				pills = append(pills, warnPill(name+" locked"))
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
	if r := m.searchView(); r != "" {
		pills = append([]string{r}, pills...)
	}
	right := strings.Join(pills, " ")
	gap := max(1, m.w-lipgloss.Width(title)-lipgloss.Width(right)-2)
	line := " " + title + strings.Repeat(" ", gap) + right
	sub := " " + sDim.Render("vaults, passwords, 2FA, passkeys and SSH keys on your espvault · "+version)
	return line + "\n" + sub + "\n"
}

// searchView: what the TUI looks for over Wi-Fi, with a
// spinner while it searches and a countdown to the next search.
func (m *model) searchView() string {
	st := m.s.search()
	var what string
	switch {
	case st.Connecting != "":
		what = "connecting " + st.Connecting + "…"
	case st.WiFi:
		what = "searching Wi-Fi…"
	}
	if what != "" {
		return m.spin.View() + " " + sAccent.Render(what)
	}
	if st.Waiting == 0 {
		return ""
	}
	left := max(0, int(time.Until(st.Next).Seconds()+0.99))
	return sDim.Render(fmt.Sprintf("◌ %d paired not found · next search %ds", st.Waiting, left))
}

func (m *model) menuView(h int) string {
	var b strings.Builder
	// What fits, with the page in it.
	room := min(len(pageNames), max(1, h-4))
	first := min(max(0, m.page-room/2), len(pageNames)-room)
	for i, p := range pageNames {
		if i < first || i >= first+room {
			continue
		}
		label := fmt.Sprintf("%s  %s", p.icon, p.name)
		switch {
		case i == m.page && !m.focus:
			b.WriteString(sSelected.Width(21).Render(label))
		case i == m.page:
			b.WriteString(sAccent.Padding(0, 1).Width(21).Render(label))
		default:
			b.WriteString(sItem.Width(21).Foreground(cMuted).Render(label))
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
	if m.page == pageWireless && len(m.nearby) > 0 {
		b.WriteString(sMuted.Render("On this network:") + "\n")
		for _, l := range m.nearby {
			b.WriteString(sMuted.Render("  "+truncate(l, inner-2)) + "\n")
		}
		b.WriteString("\n")
	}
	if m.page == pageMirror && (len(m.mirror.lines) > 0 || m.mirror.err != "") {
		for _, l := range m.mirror.lines {
			b.WriteString(sMuted.Render(truncate(l, inner)) + "\n")
		}
		if m.mirror.err != "" {
			b.WriteString(sErr.Render(lipgloss.NewStyle().Width(inner).Render(m.mirror.err)) + "\n")
		} else {
			st := sOK
			if !strings.HasPrefix(m.mirror.summary, "In sync.") {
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
		name := truncate(r.label, inner-6)
		label := name
		if r.style.GetForeground() != nil && i != cur {
			label = r.style.Render(label)
		}
		detail := ""
		if room := inner - lipgloss.Width(name) - 8; room >= 3 {
			detail = sMuted.Render(truncate(r.detail, room))
		}
		if i == cur && m.focus {
			b.WriteString(sSelected.Render("› "+name) + "  " + detail + "\n")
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
	boards := sErr.Render("none on USB or in the air")
	if len(s.Boards) > 0 {
		n := 0
		for _, b := range s.Boards {
			if b.St.Unlocked {
				n++
			}
		}
		boards = sOK.Render(fmt.Sprint(len(s.Boards))) + sMuted.Render(fmt.Sprintf(", %d unlocked", n))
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
	leftW := max(28, w*55/100)
	line := func(width int) func(k, v string) string {
		return func(k, v string) string { return sMuted.Width(width).Render(k) + v }
	}
	l, rt := line(14), line(10)
	left := strings.Join([]string{l("Boards", boards), l("VeraCrypt", truncate(vc, leftW-15))}, "\n")
	creds := 0
	for _, p := range s.Passkeys {
		creds += len(p.Creds)
	}
	left += "\n" + l("Paired (air)", fmt.Sprint(len(s.Pairings)))
	right := strings.Join([]string{rt("Vaults", fmt.Sprintf("%d, %d open", len(s.Vaults), open)),
		rt("Codes", fmt.Sprint(len(s.Slots))), rt("SSH keys", fmt.Sprint(len(s.Keys))), rt("Passkeys", fmt.Sprint(creds))}, "\n")
	return lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.NewStyle().Width(leftW).Render(left), lipgloss.NewStyle().Width(w-leftW).Render(right)) + "\n"
}

func (m *model) pageIntro() string {
	switch m.page {
	case pageDash:
		return "Status at a glance and the next steps."
	case pageBoards:
		return "espvaults on USB, and paired boards over Wi-Fi. enter unlock/lock · i details · p change passphrase · o passphrase on/off · b BOOT before dangerous steps on/off · h health · u update firmware (USB) · R search the air again"
	case pageVaults:
		return "VeraCrypt vaults whose keyfile lives on a board. enter open · c close · C close all · r rename · p password · k new keyfile · e expand · d remove from list · i details · s show file · n new · o open file"
	case pageServers:
		return "Your own Linux servers, over SSH. enter vaults · t test · f files · g get · p put · o open a vault · v new vault · e rename · a address · x remove · n new"
	case pageMachines:
		return "Virtual machines on encrypted drives. enter start/stop · i settings · e change · h ssh command · S start with SSH · v use a vault · m move to a server · d install again · x delete · n new · o open file"
	case pageLogins:
		return "Your logins on the unlocked boards. enter copy password · c copy code · u copy username · i show · s show with secrets · e edit · x delete · n new · m import · k check"
	case pageRSA:
		return "Keys for certificates, signing and PGP. enter public key · c certificate · g CSR · f self-signed certificate · s sign a file · w sign a program · h use for SSH · a add to a server · r rename · x delete · n new"
	case pageSlots:
		return "2FA codes and passwords; espcrypt on an ESP32-S3 types them when you press BOOT. enter copy · e edit · x delete · t add 2FA · a add password · m import 2FA file"
	case pageStatic:
		return "API keys, licence keys and other text on the unlocked boards. enter copy · i show · r rename · x delete · n new"
	case pageLED:
		return "How bright the LED is in each state. + and - change it · enter type a percentage"
	case pageSSH:
		return "Keys that never leave the board. enter show · c copy · a add to a server · r rename · x delete · n new. The agent lets ssh use them."
	case pageKeyfiles:
		return "VeraCrypt keyfiles on the unlocked boards. r rename · e export · x delete · n new · m import file"
	case pagePasskeys:
		return "Passkeys (FIDO2) on your security keys. p PIN · t BOOT press on/off · w blink · R erase all · x delete passkey"
	case pageWireless:
		return "Vaults and SSH without a cable. enter read settings · m mode (off, Wi-Fi) · p pair (USB) · x unpair or remove a computer · N new name"
	case pageBackup:
		return "Save a board to a file, or put a backup back: all of it, or the entries you choose."
	case pageFirmware:
		return "Install the signed espcrypt firmware over USB (new board, or reinstall keeping the data). i reads the chip. Updates for a running board: Boards, u."
	case pageSettings:
		return "Updates, and the espcrypt app's settings (quit the app first: it writes its own back)."
	case pageMirror:
		return "Two boards that hold the same data. While this window is open and the app is not, they are kept the same by themselves."
	case pageLog:
		return "What happened in this session."
	}
	return ""
}

func via(b boardView) string {
	switch {
	case !b.Remote:
		return ""
	}
	return " (Wi-Fi)"
}

func (m *model) footerView() string {
	if m.toast != "" {
		icon, st := "✓ ", sOK
		if !m.toastOK {
			icon, st = "✗ ", sErr
		}
		return "\n " + st.Render(icon+truncate(m.toast, m.w-6))
	}
	pairs := []string{"↑↓", "move", "→/enter", "open", "←/esc", "back", "q", "quit", "tab", "switch panel", "/", "search", ":", "command", "1-9 0", "jump", "r", "refresh", "R", "search air"}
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
	first, last := f.window(m.h - 10 - lipgloss.Height(f.note))
	if first > 0 {
		b.WriteString(sDim.Render("↑ more") + "\n")
	}
	for i, fld := range f.fields {
		if !f.visible(i) || i < first || i > last {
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
	if f.more(last) {
		b.WriteString(sDim.Render("↓ more") + "\n")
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
