package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"espcrypt/internal/away"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/firmware"
	"espcrypt/internal/quickunlock"
	"espcrypt/internal/statickeys"
)

// ---- passphrases this window remembers ----

// remember keeps a passphrase the board just accepted: in memory for Stay
// unlocked, and with keep also on this computer, behind Touch ID or Windows Hello.
func (s *session) remember(id, pin string, keep bool) {
	s.mu.Lock()
	delete(s.held, id)
	delete(s.pins, id)
	s.mu.Unlock()
	if appSettingBool("stayUnlocked") {
		s.mu.Lock()
		s.pins[id] = pin
		s.mu.Unlock()
	}
	if !keep || quickunlock.Name == "" || appSettingBool("noQuickUnlock") {
		return
	}
	go func() {
		if quickunlock.Saved(id) || !quickunlock.Available() {
			return
		}
		switch err := quickunlock.Save(id, []byte(pin)); {
		case err == nil:
			s.logf("info", "From now on %s is enough to unlock %s", quickunlock.Name, short(id))
		case !errors.Is(err, quickunlock.ErrCancelled):
			s.logf("warn", "%s could not be set up: %v", quickunlock.Name, err)
		}
	}()
}

// lock closes the vaults of a board and locks it; it stays locked until the
// user unlocks it.
func (s *session) lock(ctx context.Context, b *board) error {
	s.mu.Lock()
	s.held[b.st.DeviceID] = true
	delete(s.pins, b.st.DeviceID)
	s.mu.Unlock()
	return lockBoard(ctx, s.vm, b)
}

// keepUnlocked unlocks a board again that locked itself (a restart, sleep or a
// USB reset) while Stay unlocked is on.
func (s *session) keepUnlocked(b *board) {
	id := b.st.DeviceID
	s.mu.Lock()
	pin, ok := s.pins[id]
	ok = ok && !s.held[id]
	s.mu.Unlock()
	if !ok || b.st.Unlocked || !b.st.Initialized || b.st.Busy || !appSettingBool("stayUnlocked") {
		return
	}
	if err := b.dev.Unlock(pin); err != nil {
		if wrongPassphrase(err) {
			s.mu.Lock()
			delete(s.pins, id)
			s.mu.Unlock()
			s.logf("warn", "%s locked itself and the remembered passphrase no longer opens it", b.label())
		}
		return
	}
	s.mu.Lock()
	held := s.held[id]
	s.mu.Unlock()
	if held {
		// It was locked on purpose while this was unlocking it.
		_ = b.dev.Lock()
		return
	}
	b.st.Unlocked = true
	s.logf("info", "%s had locked itself; unlocked it again", b.label())
}

// watchAway locks everything when nobody is at the computer. The app does it
// itself while it runs.
func (s *session) watchAway() {
	away.Watch(context.Background(), awayRules, s.lockAway)
}

func awayRules() away.Rules {
	all := loadRawSettings()
	return away.Rules{ScreenLock: appSettingBool("lockOnScreenLock"), Sleep: appSettingBool("lockOnSleep"), After: time.Duration(lockAfter(all)) * time.Minute}
}

// lockAway leaves a board open that another computer uses.
func (s *session) lockAway(why away.Reason) {
	boards := s.list()
	s.mu.Lock()
	for id := range s.pins {
		s.held[id] = true
	}
	clear(s.pins)
	for _, b := range boards {
		s.held[b.st.DeviceID] = true
	}
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, b := range boards {
		if !b.st.Unlocked {
			continue
		}
		s.logf("info", "Leaving %s: %s", b.label(), why)
		closeVaults := func() {
			if err := closeVaultsOf(context.Background(), s.vm, b); err != nil {
				s.logf("warn", "A vault is still open: %v", err)
				go s.closeWhenUnused(b)
			}
		}
		// Before sleep there is only time for the board itself.
		if why != away.Asleep {
			closeVaults()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for try := 0; try < 20; try++ {
				if try > 0 {
					time.Sleep(3 * time.Second)
				}
				if !s.isHeld(b.st.DeviceID) {
					return
				}
				how, err := b.dev.Leave(pairedAs(b))
				if err != nil {
					continue
				}
				switch how {
				case espcrypt.LeftLocked:
					s.logf("info", "%s locked", b.label())
				case espcrypt.LeftShared:
					s.logf("info", "%s stays open: another computer uses it", b.label())
					go s.lockAfterOthers(b)
				default:
					s.logf("warn", "%s stays open: its firmware cannot tell whether another computer uses it; update it", b.label())
				}
				return
			}
			s.logf("warn", "%s could not be locked: it does not answer", b.label())
		}()
		if why == away.Asleep {
			go closeVaults()
		}
	}
	if why == away.Asleep {
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

func pairedAs(b *board) string { return knownPairings()[strings.ToUpper(b.st.DeviceID)].KeyID }

// leaving has the boards that lockAfterOthers is busy with.
var leaving sync.Map

// lockAfterOthers locks a board as soon as the other computers are done with
// it too, for as long as nobody is back here.
func (s *session) lockAfterOthers(b *board) {
	id := b.st.DeviceID
	if _, busy := leaving.LoadOrStore(id, true); busy {
		return
	}
	defer leaving.Delete(id)
	for {
		time.Sleep(away.Again)
		if !s.isHeld(id) || !away.Still(awayRules()) {
			return
		}
		now := s.board(id)
		if now == nil {
			continue
		}
		if how, err := now.dev.Leave(pairedAs(now)); err == nil && how != espcrypt.LeftShared {
			if how == espcrypt.LeftLocked {
				s.logf("info", "%s locked, now that no other computer uses it", now.label())
			}
			return
		}
	}
}

func (s *session) isHeld(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held[id]
}

// closeWhenUnused is closeWhenFree for a board that was locked because nobody
// is there: until it works or the user unlocks the board.
func (s *session) closeWhenUnused(b *board) {
	for s.isHeld(b.st.DeviceID) {
		time.Sleep(5 * time.Second)
		// The user is back, at a board that stayed open for another computer.
		if now := s.board(b.st.DeviceID); now != nil && now.st.Unlocked && !away.Still(awayRules()) {
			return
		}
		if s.isHeld(b.st.DeviceID) && closeVaultsOf(context.Background(), s.vm, b) == nil {
			s.logf("info", "Closed the vaults that need %s, now that nothing uses them", b.label())
			return
		}
	}
}

// gone closes the vaults of a board that is no longer there, unless the other
// board of the mirror is here and unlocked: it holds the same keys.
func (s *session) gone(b *board, left []*board) {
	if !appSettingBool("lockOnRemove") {
		return
	}
	for _, o := range left {
		if !remote(o) && o.st.Unlocked && mirrorPartners(serialKey(b.st), serialKey(o.st)) {
			return
		}
	}
	n, err := s.vm.LockForLost(context.Background(), serialKey(b.st))
	switch {
	case err != nil:
		s.logf("error", "Could not close the vaults that use %s: %v", b.label(), err)
		go s.closeWhenFree(b)
	case n > 0:
		s.logf("info", "Closed %d vault(s) that need %s", n, b.label())
	}
}

// closeWhenFree keeps trying while a program still has files of the vault open,
// until it works or the board is back. Never by force: that loses unsaved work.
func (s *session) closeWhenFree(b *board) {
	for {
		time.Sleep(5 * time.Second)
		if !appSettingBool("lockOnRemove") || s.board(b.st.DeviceID) != nil {
			return
		}
		if n, err := s.vm.LockForLost(context.Background(), serialKey(b.st)); err == nil {
			if n > 0 {
				s.logf("info", "Closed %d vault(s) that need %s, now that nothing uses them", n, b.label())
			}
			return
		}
	}
}

// watchLinks notices within about 12 seconds that a board on Wi-Fi lost its
// power or left the network, also while a form is open, and closes its vaults.
func (s *session) watchLinks() {
	for {
		time.Sleep(espcrypt.LinkCheckInterval)
		var wg sync.WaitGroup
		for _, b := range s.list() {
			if !remote(b) {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if !b.dev.LinkLost() {
					return
				}
				s.logf("warn", "%s is gone from the network", b.label())
				b.dev.Retire()
				s.mu.Lock()
				var left []*board
				for _, o := range s.boards {
					if o != b {
						left = append(left, o)
					}
				}
				s.boards = left
				s.mu.Unlock()
				s.gone(b, left)
				if program != nil {
					program.Send(remoteFound{})
				}
			}()
		}
		wg.Wait()
	}
}

// reveal opens the folder of a vault that was just opened, unless that is off.
func reveal(path string) {
	if appSettingBool("openAfterUnlock") {
		openPath(path)
	}
}

// ---- static keys ----

func (m *model) staticKeyRows() []row {
	var r []row
	for _, k := range m.snap.StaticKeys {
		k := k
		copyFn := func(m *model) tea.Cmd {
			return m.start("Reading "+k.Obj.Label+"…", func() tea.Msg {
				b, err := m.liveBoard(k.Board)
				if err != nil {
					return doneMsg{Err: err}
				}
				v, err := statickeys.Value(b.dev, k.Obj.ID)
				if err != nil {
					return doneMsg{Err: err}
				}
				return doneMsg{After: func(m *model) tea.Cmd { copyForAWhile(m, v, k.Obj.Label); return nil }}
			})
		}
		r = append(r, row{label: k.Obj.Label, detail: fmt.Sprintf("%d characters · board %s", k.Obj.Size, short(k.Board)), enter: copyFn,
			keys: map[string]func(m *model) tea.Cmd{
				"c": copyFn,
				"i": func(m *model) tea.Cmd {
					return m.start("Reading "+k.Obj.Label+"…", func() tea.Msg {
						b, err := m.liveBoard(k.Board)
						if err != nil {
							return doneMsg{Err: err}
						}
						v, err := statickeys.Value(b.dev, k.Obj.ID)
						if err != nil {
							return doneMsg{Err: err}
						}
						return doneMsg{After: func(m *model) tea.Cmd { m.info = &infoBox{title: k.Obj.Label, body: v}; return nil }}
					})
				},
				"r": func(m *model) tea.Cmd { return m.renameObject("static key", k) },
				"x": func(m *model) tea.Cmd {
					return m.ask(&confirm{title: "Delete static key " + k.Obj.Label, danger: true, word: "DELETE",
						message: "It is erased from the board and cannot be read back.",
						yes: func(m *model) tea.Cmd {
							return m.start("Deleting…", task(func(context.Context) (string, error) {
								b, err := m.liveBoard(k.Board)
								if err != nil {
									return "", err
								}
								_, err = statickeys.Delete(b.dev, k.Obj.ID)
								return "Static key deleted", err
							}))
						}})
				},
			}})
	}
	if len(r) == 0 {
		detail := "unlock a board to see its static keys"
		if len(m.snap.unlocked()) > 0 {
			detail = "API keys, licence keys, recovery codes: any text to keep safe"
		}
		r = append(r, row{label: "No static keys", detail: detail, style: sDim})
	}
	return append(r, row{label: "+ New static key", detail: "kept on the board, read back only while it is unlocked", style: sAccent, enter: (*model).newStaticKey})
}

func (m *model) newStaticKey() tea.Cmd {
	return m.keyfileForm("New static key", "An API key, licence key or any other text.",
		[]field{{label: "Name", input: newInput("e.g. OpenAI", false)}, {label: "Value", input: newInput("paste it here", true)}},
		func(b *board, v []string) (string, error) {
			label, err := statickeys.Add(b.dev, v[0], v[1])
			return "Static key " + label + " saved", err
		})
}

// renameObject renames a static key or keyfile on its board.
func (m *model) renameObject(what string, k kfEntry) tea.Cmd {
	f := &form{title: "Rename " + what, fields: []field{{label: "Name", input: newInput(k.Obj.Label, false)}},
		submit: func(m *model, v []string) tea.Cmd {
			name := strings.TrimSpace(v[0])
			if name == "" {
				m.notify("Give the "+what+" a name", false)
				return nil
			}
			return m.start("Renaming…", task(func(context.Context) (string, error) {
				b, err := m.liveBoard(k.Board)
				if err != nil {
					return "", err
				}
				return "Renamed", b.dev.RenameDataObject(k.Obj.ID, name)
			}))
		}}
	f.fields[0].input.SetValue(k.Obj.Label)
	return m.openForm(f)
}

// ---- LED ----

func (m *model) ledRows() []row {
	var r []row
	for _, b := range m.snap.Boards {
		if !espcrypt.HasLED(b.St.Chip) {
			continue
		}
		id := b.St.DeviceID
		s, ok := m.snap.LED[id]
		if !ok || !s.Adjustable && !s.Switchable {
			r = append(r, row{label: b.label(), detail: "no LED to set", style: sDim})
			continue
		}
		if len(m.snap.Boards) > 1 {
			r = append(r, row{label: b.label() + via(b), style: sDim})
		}
		for _, st := range ledStates {
			st := st
			pct := ledBrightness(s, st.id)
			bar := strings.Repeat("█", pct/10) + sDim.Render(strings.Repeat("░", 10-pct/10))
			if !s.Adjustable {
				flip := func(m *model) tea.Cmd {
					level := 255
					if pct > 0 {
						level = 0
					}
					return m.setLED(id, map[string]int{st.id: level})
				}
				r = append(r, row{label: fmt.Sprintf("%-18s", st.label), detail: onOffText(pct > 0), enter: flip,
					keys: map[string]func(m *model) tea.Cmd{"+": flip, "=": flip, "-": flip}})
				continue
			}
			color := st.color
			if c := s.Colors[st.id]; c != "" {
				color = c
			}
			dot := lipgloss.NewStyle().Foreground(lipgloss.Color(color)).Render("●")
			step := func(d int) func(m *model) tea.Cmd {
				return func(m *model) tea.Cmd {
					return m.setLED(id, map[string]int{st.id: ledLevel(max(0, min(100, (pct+d)/10*10)))})
				}
			}
			r = append(r, row{label: fmt.Sprintf("%-18s", st.label), detail: fmt.Sprintf("%s %s %3d%%", dot, bar, pct),
				keys: map[string]func(m *model) tea.Cmd{"+": step(10), "=": step(10), "-": step(-10)},
				enter: func(m *model) tea.Cmd {
					f := &form{title: st.label + ": LED brightness", fields: []field{{label: "Brightness (0 to 100)", input: newInput("", false)}},
						submit: func(m *model, v []string) tea.Cmd {
							n := atoi(strings.TrimSuffix(strings.TrimSpace(v[0]), "%"))
							if n < 0 || n > 100 {
								m.notify("Give a brightness from 0 to 100", false)
								return nil
							}
							return m.setLED(id, map[string]int{st.id: ledLevel(n)})
						}}
					f.fields[0].input.SetValue(fmt.Sprint(pct))
					return m.openForm(f)
				}})
		}
		r = append(r, row{label: "Reset to the default", detail: "every state back to " + ledText(espcrypt.LEDSettings{Adjustable: s.Adjustable, Default: s.Default}, ""), style: sAccent,
			enter: func(m *model) tea.Cmd { return m.setLED(id, ledDefaults(s)) }})
	}
	if len(r) == 0 && len(m.snap.Boards) > 0 {
		r = append(r, row{label: "No LED", detail: "the connected board has no LED to set", style: sDim})
	} else if len(r) == 0 {
		r = append(r, row{label: "No board", detail: "connect a board to set its LED", style: sDim})
	}
	return r
}

func (m *model) setLED(id string, levels map[string]int) tea.Cmd {
	return m.start("Saving…", func() tea.Msg {
		b, err := m.liveBoard(id)
		if err != nil {
			return doneMsg{Err: err}
		}
		s, err := b.dev.SetLEDBrightness(levels)
		if err != nil {
			return doneMsg{Err: err}
		}
		m.s.mu.Lock()
		m.s.led[id] = s
		m.s.mu.Unlock()
		return doneMsg{After: func(m *model) tea.Cmd {
			m.snap.LED[id] = s
			return nil
		}}
	})
}

// ---- firmware releases ----

// releasesMsg brings the firmware releases, read once in the background.
type releasesMsg []firmware.Release

func loadReleases() tea.Msg {
	list, err := firmware.List()
	if err != nil {
		return nil
	}
	return releasesMsg(list)
}

// newerFirmware is the version a board can be updated to, or "".
func (m *model) newerFirmware(st espcrypt.DeviceStatus) string {
	if r, ok := latestFor(m.releases, st); ok && r.OTA && firmware.Newer(r.Version, st.Version) {
		return r.Version
	}
	return ""
}

// ---- mirror, by itself ----

// autoWork is what this window does by itself after a refresh.
func (m *model) autoWork() tea.Cmd {
	if cmd := m.autoSync(); cmd != nil {
		return cmd
	}
	return m.autoBackup()
}

// autoSync keeps the two mirrored boards the same while this window is open,
// as the app does. It never overwrites when both changed.
func (m *model) autoSync() tea.Cmd {
	c := m.snap.Mirror
	if c.Main == "" || c.Conflict != "" || m.snap.AppRunning || time.Since(m.mirrorTried) < time.Minute {
		return nil
	}
	if m.busy != "" || m.form != nil || m.confirm != nil || m.info != nil || m.search != nil {
		return nil
	}
	s := &mirrorState{cfg: c}
	for _, b := range m.snap.Boards {
		side := &mirrorSide{st: b.St, via: "USB"}
		if b.Remote {
			side.via = b.Port
		}
		switch {
		case strings.EqualFold(boardKey(b.St), c.Main):
			side.name, s.main = "main", side
		case strings.EqualFold(boardKey(b.St), c.Backup):
			side.name, s.backup = "backup", side
		}
	}
	if s.main == nil || s.backup == nil {
		return nil
	}
	s.compare()
	pk := s.passkeySide()
	if s.conflict() || pk == "both" {
		// Not by itself: the Mirror page asks which one to keep.
		m.mirror = mirrorView{lines: s.lines(), summary: s.summary(), choose: true, at: time.Now()}
		return nil
	}
	codes := s.slotSide()
	if s.side == "" && pk != "main" && pk != "backup" && (codes == "" || codes == "locked") {
		return nil
	}
	m.mirrorTried = time.Now()
	return m.mirrorSync()
}

// ---- search ----

// searchBox finds a row on any page by its name.
type searchBox struct {
	input  textinput.Model
	cursor int
}

type searchHit struct {
	page, row int
	label     string
}

func (m *model) openSearch() tea.Cmd {
	m.search = &searchBox{input: newInput("name of a vault, code, key, site, setting…", false)}
	return m.search.input.Focus()
}

// hits looks through the rows of every page but Home, which repeats others.
func (m *model) hits() []searchHit {
	words := strings.Fields(strings.ToLower(m.search.input.Value()))
	if len(words) == 0 {
		return nil
	}
	var out []searchHit
	page := m.page
	defer func() { m.page = page }()
	for p := range pageNames {
		if p == pageDash {
			continue
		}
		m.page = p
		for i, r := range m.rows() {
			text, all := strings.ToLower(pageNames[p].name+" "+r.label), true
			for _, w := range words {
				all = all && strings.Contains(text, w)
			}
			if all && (r.enter != nil || r.keys != nil) {
				out = append(out, searchHit{p, i, strings.TrimSpace(r.label)})
			}
		}
	}
	return out
}

func (m *model) keySearch(k tea.KeyMsg) tea.Cmd {
	s := m.search
	hits := m.hits()
	switch k.String() {
	case "esc":
		m.search = nil
		return nil
	case "up":
		s.cursor = max(0, s.cursor-1)
		return nil
	case "down":
		s.cursor = max(0, min(len(hits)-1, s.cursor+1))
		return nil
	case "enter":
		if s.cursor < len(hits) {
			h := hits[s.cursor]
			m.page, m.focus, m.search = h.page, true, nil
			m.cursor[h.page] = h.row
		}
		return nil
	}
	var cmd tea.Cmd
	s.input, cmd = s.input.Update(k)
	s.cursor = 0
	return cmd
}

func (m *model) searchBoxView() string {
	s := m.search
	var b strings.Builder
	b.WriteString(sTitle.Render("Search everything") + "\n\n" + s.input.View() + "\n\n")
	hits := m.hits()
	show := max(3, min(10, m.h-12))
	start := min(max(0, s.cursor-show/2), max(0, len(hits)-show))
	for i := start; i < min(len(hits), start+show); i++ {
		label, page := truncate(hits[i].label, 40), sMuted.Render(pageNames[hits[i].page].name)
		if i == s.cursor {
			b.WriteString(sSelected.Render(label) + "  " + page + "\n")
		} else {
			b.WriteString(sItem.Render(label) + "  " + page + "\n")
		}
	}
	if len(hits) == 0 && s.input.Value() != "" {
		b.WriteString(sDim.Render("Nothing found.") + "\n")
	}
	if n := len(hits) - show; n > 0 {
		b.WriteString(sDim.Render(fmt.Sprintf("%d more", n)) + "\n")
	}
	b.WriteString("\n" + helpLine("↑↓", "choose", "enter", "go there", "esc", "close"))
	return sModal.Width(min(76, m.w-4)).Render(b.String())
}
