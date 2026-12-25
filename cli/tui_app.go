package main

// The pages for logins, servers, virtual machines and keys & certificates.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"espcrypt/internal/accounts"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/pwdb"
	"espcrypt/internal/pwimport"
	"espcrypt/internal/server"
	"espcrypt/internal/slots"
	"espcrypt/internal/vmachine"
)

type loginRow struct {
	Board string
	Acc   pwdb.Account
}

type serverRow struct {
	Board  string
	Server server.View
}

type rsaRow struct {
	Board string
	Key   espcrypt.RSAKey
}

// boardData is what the pages here show of one unlocked board. The logins are
// only read again when the board says that something changed.
type boardData struct {
	rev     uint32
	logins  []pwdb.Account
	servers []server.View
	rsa     []espcrypt.RSAKey
	err     string
}

func (s *session) readData(b *board) {
	id := b.st.DeviceID
	s.mu.Lock()
	old := s.data[id]
	s.mu.Unlock()
	if !b.st.Unlocked {
		s.mu.Lock()
		delete(s.data, id)
		s.mu.Unlock()
		return
	}
	if old != nil && old.err == "" && b.st.Rev != 0 && old.rev == b.st.Rev {
		return
	}
	d := &boardData{rev: b.st.Rev}
	if b.st.PasswordStore {
		if db, err := pwdb.Load(b.dev); err == nil {
			d.logins = db.Accounts
		} else {
			d.err = err.Error()
		}
	}
	if list, err := servers([]*board{b}).List(); err == nil {
		d.servers = list
	}
	if b.st.RSAKeys {
		d.rsa, _ = b.dev.ListRSAKeys()
	}
	s.mu.Lock()
	s.data[id] = d
	s.mu.Unlock()
}

func (snap *snapshot) addData(id string, d *boardData) {
	if d == nil {
		return
	}
	for _, a := range d.logins {
		snap.Logins = append(snap.Logins, loginRow{id, a})
	}
	for _, v := range d.servers {
		snap.Servers = append(snap.Servers, serverRow{id, v})
	}
	for _, k := range d.rsa {
		snap.RSA = append(snap.RSA, rsaRow{id, k})
	}
	slices.SortStableFunc(snap.Logins, func(x, y loginRow) int {
		return strings.Compare(strings.ToLower(x.Acc.Title), strings.ToLower(y.Acc.Title))
	})
}

// onBoard is the start of a command for one board, when there are more.
func (m *model) onBoard(id string) string {
	if len(m.snap.Boards) > 1 {
		return "--board " + id + " "
	}
	return ""
}

func (m *model) nothing(what, detail string) row {
	if len(m.snap.unlocked()) == 0 {
		detail = "unlock a board first"
	}
	return row{label: what, detail: detail, style: sDim}
}

// ---- logins ----

func (m *model) loginRows() []row {
	var r []row
	for _, l := range m.snap.Logins {
		acc := l.Acc
		var parts []string
		if u := or(acc.Username, acc.Email); u != "" {
			parts = append(parts, u)
		}
		if code, left := codeNow(acc); code != "" {
			parts = append(parts, sOK.Render(code)+sMuted.Render(fmt.Sprintf(" %2d s", left)))
		}
		if len(acc.URLs) > 0 {
			parts = append(parts, pwimport.Host(acc.URLs[0]))
		}
		if acc.Folder != "" {
			parts = append(parts, acc.Folder)
		}
		if len(m.snap.Boards) > 1 {
			parts = append(parts, short(l.Board))
		}
		copyField := func(field string) func(m *model) tea.Cmd {
			return func(m *model) tea.Cmd {
				v, err := accounts.Field(acc, field)
				if err != nil {
					m.notify(acc.Title+" has no "+field, false)
					return nil
				}
				copyForAWhile(m, v, acc.Title+": "+field)
				return nil
			}
		}
		first := "password"
		if acc.Password == "" && acc.TOTP != nil {
			first = "code"
		}
		r = append(r, row{label: acc.Title, detail: strings.Join(parts, " · "), enter: copyField(first),
			keys: map[string]func(m *model) tea.Cmd{
				"c": copyField("code"),
				"u": copyField("username"),
				"i": func(m *model) tea.Cmd { m.info = &infoBox{title: acc.Title, body: accountText(acc, false)}; return nil },
				"s": func(m *model) tea.Cmd { m.info = &infoBox{title: acc.Title, body: accountText(acc, true)}; return nil },
				"e": func(m *model) tea.Cmd { return m.loginForm(l.Board, acc) },
				"x": func(m *model) tea.Cmd {
					return m.ask(&confirm{title: "Delete " + acc.Title + "?", danger: true,
						message: "The login is erased from the board. Keep another way to sign in.",
						yes: func(m *model) tea.Cmd {
							return m.start("Deleting…", m.withLogins(l.Board, func(_ *board, db *pwdb.DB) (string, error) {
								return acc.Title + " deleted", db.Delete(acc.ID)
							}))
						}})
				},
			}})
	}
	if len(r) == 0 {
		r = append(r, m.nothing("No logins", "add one, or import them from another password manager"))
	}
	return append(r,
		row{label: "+ Login", detail: "name, password, website and 2FA key", style: sAccent, enter: (*model).newLogin},
		row{label: "↗ Import…", detail: "an export of another password manager or 2FA app", style: sAccent, enter: (*model).importLogins},
		row{label: "✓ Check passwords", detail: "weak, reused and old ones; stays on this computer", style: sAccent, enter: func(m *model) tea.Cmd { return m.checkLogins(false) }},
		row{label: "✓ Check for leaked passwords", detail: "compares with the public list; only 5 of 40 characters of a hash leave this computer", style: sAccent, enter: func(m *model) tea.Cmd { return m.checkLogins(true) }})
}

func codeNow(acc pwdb.Account) (string, int) {
	if acc.TOTP == nil {
		return "", 0
	}
	return accounts.Code(acc.TOTP, time.Now())
}

// withLogins changes the logins of a board and saves them.
func (m *model) withLogins(boardID string, fn func(b *board, db *pwdb.DB) (string, error)) tea.Cmd {
	return task(func(context.Context) (string, error) {
		b, err := m.liveBoard(boardID)
		if err != nil {
			return "", err
		}
		db, err := pwdb.Load(b.dev)
		if err != nil {
			return "", err
		}
		text, err := fn(b, db)
		if err != nil {
			return "", err
		}
		m.s.mu.Lock()
		delete(m.s.data, boardID)
		m.s.mu.Unlock()
		return text, pwdb.Save(b.dev, db)
	})
}

// loginBoard picks the unlocked board for a new login.
func (m *model) loginBoard(next func(m *model, id string) tea.Cmd) tea.Cmd {
	bs := m.snap.unlocked()
	switch len(bs) {
	case 0:
		m.notify("Unlock a board first", false)
		return nil
	case 1:
		return next(m, bs[0].St.DeviceID)
	}
	return m.openForm(&form{title: "Which board?", fields: []field{{label: "Board", options: boardOptions(bs)}},
		submit: func(m *model, v []string) tea.Cmd {
			b, err := m.liveBoard(v[0])
			if err != nil {
				m.notify(err.Error(), false)
				return nil
			}
			return next(m, b.st.DeviceID)
		}})
}

func (m *model) newLogin() tea.Cmd {
	return m.loginBoard(func(m *model, id string) tea.Cmd { return m.loginForm(id, pwdb.Account{}) })
}

func (m *model) loginForm(boardID string, acc pwdb.Account) tea.Cmd {
	title, hint, code := "New login", "empty = the board makes one of 24 characters", "Base32 key or otpauth link; empty = none"
	if acc.ID != 0 {
		title, hint = "Edit "+acc.Title, "empty = keep it, new = the board makes one"
		if acc.TOTP != nil {
			code = "empty = keep it, none = remove it"
		}
	}
	f := &form{title: title, fields: []field{
		{label: "Name", input: newInput("e.g. GitHub", false)},
		{label: "Username", input: newInput("", false)},
		{label: "Email", input: newInput("", false)},
		{label: "Password", input: newInput(hint, true)},
		{label: "Websites", input: newInput("github.com, …", false)},
		{label: "2FA key", input: newInput(code, true)},
		{label: "Folder", input: newInput("", false)},
		{label: "Notes", input: newInput("", false)},
	}, submit: func(m *model, v []string) tea.Cmd {
		acc := acc
		if strings.TrimSpace(v[0]) == "" {
			m.notify("Give the login a name", false)
			return nil
		}
		acc.Title, acc.Username, acc.Email, acc.Folder = v[0], v[1], v[2], v[6]
		// One line cannot show notes of more lines, so those stay as they are.
		if !strings.Contains(acc.Notes, "\n") {
			acc.Notes = v[7]
		}
		acc.URLs = nil
		for _, u := range strings.Split(v[4], ",") {
			if u = strings.TrimSpace(u); u != "" {
				acc.URLs = append(acc.URLs, u)
			}
		}
		switch key := strings.TrimSpace(v[5]); {
		case key == "":
		case strings.EqualFold(key, "none"):
			acc.TOTP = nil
		default:
			t, err := parseCode(key)
			if err != nil {
				m.notify(err.Error(), false)
				return nil
			}
			acc.TOTP = t
		}
		return m.start("Saving…", m.withLogins(boardID, func(b *board, db *pwdb.DB) (string, error) {
			make := acc.ID == 0 && v[3] == "" || acc.ID != 0 && v[3] == "new"
			if make {
				pw, err := newPassword(b, 24)
				if err != nil {
					return "", err
				}
				acc.Password = pw
			} else if v[3] != "" {
				acc.Password = v[3]
			}
			_, err := accounts.Put(db, acc)
			return acc.Title + " saved", err
		}))
	}}
	notes := acc.Notes
	if strings.Contains(notes, "\n") {
		notes = "(several lines: change them in the app)"
	}
	for i, v := range map[int]string{0: acc.Title, 1: acc.Username, 2: acc.Email, 4: strings.Join(acc.URLs, ", "), 6: acc.Folder, 7: notes} {
		f.fields[i].input.SetValue(v)
	}
	return m.openForm(f)
}

func (m *model) importLogins() tea.Cmd {
	return m.loginBoard(func(m *model, id string) tea.Cmd {
		f := &form{title: "Import logins", note: "An export of another password manager or 2FA app. Drag it into the terminal.",
			fields: []field{{label: "File", input: newInput("path to the export", false)},
				{label: "Passwords", options: []string{"yes", "no"}}, {label: "2FA codes", options: []string{"yes", "no"}}},
			submit: func(m *model, v []string) tea.Cmd {
				data, err := os.ReadFile(cleanPath(v[0]))
				if err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				res, err := pwimport.Parse(data)
				slots.Wipe(data)
				if err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				return m.pickLogins(id, res, v[1] == "yes", v[2] == "yes")
			}}
		f.fields[0].input.Width = 60
		return m.openForm(f)
	})
}

func (m *model) pickLogins(boardID string, res *pwimport.Result, passwords, codes bool) tea.Cmd {
	db := &pwdb.DB{}
	for _, l := range m.snap.Logins {
		if l.Board == boardID {
			db.Accounts = append(db.Accounts, l.Acc)
		}
	}
	p := accounts.Preview(db, res)
	for _, s := range p.Skipped {
		m.s.logf("warn", "Import: skipped %s", s)
	}
	fields := make([]field, len(p.Rows))
	for i, r := range p.Rows {
		label := r.Title
		if u := or(r.Username, r.Email); u != "" {
			label += " · " + u
		}
		fields[i] = field{label: label + " (" + importNote(r) + ")", options: []string{"yes", "no"}}
		if r.Status == "same" {
			fields[i].choice = 1
		}
	}
	return m.openForm(&form{title: fmt.Sprintf("Found %d login(s) · %s", len(p.Rows), p.Format), note: "Choose which to add (←→).", fields: fields,
		submit: func(m *model, v []string) tea.Cmd {
			var picked []int
			for i := range v {
				if v[i] == "yes" {
					picked = append(picked, p.Rows[i].Index)
				}
			}
			if len(picked) == 0 {
				return nil
			}
			return m.start("Importing…", task(func(context.Context) (string, error) {
				b, err := m.liveBoard(boardID)
				if err != nil {
					return "", err
				}
				db, err := pwdb.Load(b.dev)
				if err != nil {
					return "", err
				}
				return putAccounts(b, db, res, picked, passwords, codes)
			}))
		}})
}

func (m *model) checkLogins(leaked bool) tea.Cmd {
	db := &pwdb.DB{}
	for _, l := range m.snap.Logins {
		db.Accounts = append(db.Accounts, l.Acc)
	}
	if len(db.Accounts) == 0 {
		m.notify("There are no logins to check", false)
		return nil
	}
	return m.start("Checking passwords…", func() tea.Msg {
		found, checked, err := passwordProblems(context.Background(), db, leaked)
		if err != nil {
			return doneMsg{Err: err}
		}
		var lines []string
		for _, r := range found {
			lines = append(lines, r.Title+": "+r.why)
		}
		title := fmt.Sprintf("%d of %d passwords need attention", len(found), checked)
		if len(found) == 0 {
			lines = []string{"Nothing wrong with them."}
			title = fmt.Sprintf("%d passwords checked", checked)
		}
		return doneMsg{After: func(m *model) tea.Cmd {
			if room := max(3, m.h-12); len(lines) > room {
				lines = append(lines[:room], fmt.Sprintf("and %d more: use :passwords check", len(lines)-room))
			}
			m.info = &infoBox{title: title, body: strings.Join(lines, "\n")}
			return nil
		}}
	})
}

// ---- servers ----

func (m *model) serverRows() []row {
	var r []row
	for _, s := range m.snap.Servers {
		at, name := m.onBoard(s.Board), quoted(s.Server.Name)
		detail := s.Server.User + "@" + s.Server.Host
		if s.Server.Port != 22 {
			detail += fmt.Sprintf(":%d", s.Server.Port)
		}
		if s.Server.Outside != "" {
			detail += " or " + server.Address{Host: s.Server.Outside, Port: s.Server.OutsidePort}.String()
		}
		r = append(r, row{label: s.Server.Name, detail: detail + " · " + s.Server.Folder, enter: line(at + "server vaults " + name),
			keys: map[string]func(m *model) tea.Cmd{
				"t": line(at + "server test " + name),
				"f": ask(at + "server ls " + name + " |"),
				"g": ask(at + "server get " + name + " | --to ."),
				"p": ask(at + "server put " + name + " |"),
				"o": ask(at + "server vault open " + name + " |"),
				"v": ask(at + "server vault new " + name + " |"),
				"e": ask(at + "server rename " + name + " |"),
				"a": ask(at + "server address " + name + " |"),
				"x": line(at + "server remove " + name),
			}})
	}
	if len(r) == 0 {
		r = append(r, m.nothing("No servers", "your own Linux server, for files, vaults and the disks of machines"))
	}
	return append(r, row{label: "+ Server", detail: "connect over SSH and set it up; the key stays on your espvault", style: sAccent, enter: (*model).addServer},
		row{label: "All server commands", detail: "files, vaults, moving vaults to a server and back", style: sAccent, enter: line("server")})
}

func (m *model) addServer() tea.Cmd { return m.askLine("server add |user@address --name \"\"") }

// ---- virtual machines ----

func (m *model) machineRows() []row {
	var r []row
	for _, vm := range m.snap.Machines {
		name := quoted(vm.Name)
		state := sMuted.Render("stopped")
		enter := line("vm start " + name)
		if vm.Running {
			state, enter = sOK.Render(machineState(vm)), line("vm stop "+name)
			if vm.Stopping > 0 {
				state, enter = sWarn.Render("shutting down; enter cuts its power"), line("vm stop "+name+" --force")
			}
		}
		detail := fmt.Sprintf("%s · %s · %d CPU · %d MB · %d GB", state, vm.OS, vm.CPUs, vm.MemoryMB, vm.DiskGB)
		if vm.Setup {
			detail += " · " + or(vm.Stalled, vm.SetupText)
		}
		if !vm.Exists && vm.File != "" {
			detail += " · " + sWarn.Render("file not found")
		}
		r = append(r, row{label: vm.Name, detail: detail, enter: enter,
			keys: map[string]func(m *model) tea.Cmd{
				"i": func(m *model) tea.Cmd { m.info = &infoBox{title: vm.Name, body: machineText(vm.VM)}; return nil },
				"e": ask("vm set " + name + " --|"),
				"h": line("vm ssh " + name),
				"S": ask("vm start " + name + " --ssh |key"),
				"v": ask("vm share " + name + " |"),
				"m": ask("vm move " + name + " --to |"),
				"d": line("vm redo " + name),
				"x": line("vm delete " + name),
			}})
	}
	if len(r) == 0 {
		r = append(r, row{label: "No virtual machines on this computer", detail: "Linux or Windows on its own encrypted drive", style: sDim})
	}
	r = append(r, row{label: "+ Virtual machine", detail: "fully automatic Ubuntu or Debian, another system, or your own ISO", style: sAccent, enter: (*model).newMachine},
		row{label: "↗ Open a .vm32 file", detail: "a machine that was made on another computer", style: sAccent, enter: (*model).openMachine},
		row{label: "USB devices", detail: "what this computer can hand to a machine", style: sAccent, enter: line("vm usb")},
		row{label: "Check QEMU", detail: "what runs the machines", style: sAccent, enter: line("vm check")})
	if len(m.snap.Servers) > 0 {
		r = append(r, row{label: "Machines on your servers", detail: "list them; start one with :vm start <name>", style: sAccent, enter: line("vm list")})
	}
	return r
}

func (m *model) openMachine() tea.Cmd { return m.askLine("vm open \"|\"") }

func (m *model) newMachine() tea.Cmd {
	auto := func(f *form) bool { return f.value(1) == "yes" }
	distros := make([]string, 0, len(vmachine.Distros))
	for _, d := range vmachine.Distros {
		distros = append(distros, d.ID)
	}
	return m.openForm(&form{title: "New virtual machine", note: "On its own encrypted drive. For everything else: :vm new",
		fields: []field{
			{label: "Name", input: newInput("e.g. Work", false)},
			{label: "Install by itself (Ubuntu and Debian)", options: []string{"yes", "no"}},
			{label: "System", options: distros},
			{label: "ISO file instead of that system", input: newInput("empty = download it", false), showIf: func(f *form) bool { return !auto(f) }},
			{label: "User name", input: newInput("small letters", false), showIf: auto},
			{label: "Password", input: newInput("", true), showIf: auto},
			{label: "Desktop", options: []string{"no", "yes"}, showIf: auto},
			{label: "SSH", options: []string{"password", "key", "open", "off"}, showIf: auto},
			{label: "Disk", input: newInput("40GB", false)},
			{label: "Memory", input: newInput("4GB", false)},
			{label: "Processors", input: newInput("2", false)},
		},
		submit: func(m *model, v []string) tea.Cmd {
			if strings.TrimSpace(v[0]) == "" {
				m.notify("Give the machine a name", false)
				return nil
			}
			a := []string{"vm", "new", v[0], "--disk", or(v[8], "40GB"), "--memory", or(v[9], "4GB"), "--cpus", or(v[10], "2")}
			switch {
			case v[1] == "yes":
				a = append(a, "--distro", v[2], "--auto", "--user", v[4], "--ssh", v[7], "--password", v[5])
				if v[6] == "yes" {
					a = append(a, "--desktop")
				}
			case v[3] != "":
				a = append(a, "--iso", cleanPath(v[3]))
			default:
				a = append(a, "--distro", v[2])
			}
			return tea.Exec(&innerCommand{s: m.s, line: "vm new " + quoted(v[0]), words: a}, func(error) tea.Msg { return doneMsg{Refresh: true} })
		}})
}

// ---- keys & certificates ----

func (m *model) rsaRows() []row {
	var r []row
	for _, k := range m.snap.RSA {
		at, name := m.onBoard(k.Board), quoted(k.Key.Label)
		detail := k.Key.AlgName()
		if len(k.Key.Cert) > 0 {
			detail += " · has a certificate"
		}
		if k.Key.SSH {
			detail += " · used for SSH"
		}
		use := "unuse"
		if !k.Key.SSH {
			use = "use"
		}
		r = append(r, row{label: k.Key.Label, detail: detail, enter: line(at + "rsa public " + name),
			keys: map[string]func(m *model) tea.Cmd{
				"c": line(at + "cert show " + name),
				"g": ask(at + "cert csr " + name + " --cn |"),
				"f": ask(at + "cert self-sign " + name + " --cn |"),
				"s": ask(at + "rsa sign " + name + " \"|\""),
				"w": ask(at + "codesign " + name + " \"|\""),
				"h": line(at + "ssh " + use + " " + name),
				"a": ask(at + "ssh add " + name + " |"),
				"r": ask(at + "rsa rename " + name + " |"),
				"x": line(at + "rsa delete " + name),
			}})
	}
	if len(r) == 0 {
		r = append(r, m.nothing("No keys", "for certificates, signing files and programs, and PGP"))
	}
	return append(r, row{label: "+ Key", detail: "RSA, Ed25519 or ECDSA, made on the board", style: sAccent, enter: (*model).newRSA},
		row{label: "↗ Import a key", detail: "a .pem, .key or .p12 file", style: sAccent, enter: ask("rsa import \"|\"")})
}

func (m *model) newRSA() tea.Cmd { return m.askLine("rsa generate |name --type ed25519") }

// ---- options of a board ----

func (m *model) boardHealth(id string) tea.Cmd {
	return m.start("Checking the board…", func() tea.Msg {
		b, err := m.liveBoard(id)
		if err != nil {
			return doneMsg{Err: err}
		}
		v, err := boardHealth(b)
		if err != nil {
			return doneMsg{Err: err}
		}
		var lines []string
		for _, it := range v.Items {
			mark := map[string]string{"ok": sOK.Render("✓"), "warn": sWarn.Render("!"), "bad": sErr.Render("✗")}[it.Level]
			lines = append(lines, or(mark, "·")+" "+it.Title+": "+it.Value, "  "+it.Detail)
		}
		return doneMsg{After: func(m *model) tea.Cmd {
			m.info = &infoBox{title: "Health of " + v.Label, body: strings.Join(lines, "\n")}
			return nil
		}}
	})
}

func (m *model) toggleConfirm(b boardView) tea.Cmd {
	on, id := b.St.SkipConfirm, b.St.DeviceID
	text := "Saving…"
	if !on {
		text = bootAsk
	}
	return m.start(text, task(func(context.Context) (string, error) {
		b, err := m.liveBoard(id)
		if err == nil {
			err = optionsReady(b)
		}
		if err != nil {
			return "", err
		}
		return "BOOT before dangerous steps: " + onWord(on), b.dev.SetBoardConfirm(on)
	}))
}

func (m *model) togglePassphrase(b boardView) tea.Cmd {
	id := b.St.DeviceID
	run := func(do func(b *board) error, text string) tea.Cmd {
		return m.start(bootAsk, task(func(context.Context) (string, error) {
			b, err := m.liveBoard(id)
			if err != nil {
				return "", err
			}
			return text, do(b)
		}))
	}
	if b.St.NoPassphrase {
		return m.openForm(&form{title: "Passphrase for " + b.label(), note: "There is no way to recover it. After this, press BOOT on the board and then hold it for 2 seconds.",
			fields: []field{{label: "New passphrase", input: newInput("4 to 64 characters", true)}, {label: "Again", input: newInput("", true)}},
			submit: func(m *model, v []string) tea.Cmd {
				if err := checkPassphrase(v[0], v[1]); err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				return run(func(b *board) error { return passphraseOn(b, v[0]) }, b.label()+" has a passphrase again")
			}})
	}
	return m.openForm(&form{title: "Work without a passphrase", note: "Everybody who has the board can then use what is on it. After this, press BOOT on the board and then hold it for 2 seconds.",
		fields: []field{{label: "Current passphrase", input: newInput("", true)}},
		submit: func(m *model, v []string) tea.Cmd {
			return run(func(b *board) error { return passphraseOff(b, v[0]) }, b.label()+" works without a passphrase now")
		}})
}

// ---- daily backups ----

func (m *model) backupSettingRows() []row {
	folder, keep := backupSettings(m.snap.Settings)
	change := func(title, note, value string, save func(string) error) func(m *model) tea.Cmd {
		return func(m *model) tea.Cmd {
			if m.appBlocks() {
				return nil
			}
			f := &form{title: title, note: note, fields: []field{{label: title, input: newInput("", false)}},
				submit: func(m *model, v []string) tea.Cmd {
					if err := save(v[0]); err != nil {
						m.notify(err.Error(), false)
						return nil
					}
					m.notify("Saved", true)
					return refreshCmd(m.s, false)
				}}
			f.fields[0].input.Width = 60
			f.fields[0].input.SetValue(value)
			return m.openForm(f)
		}
	}
	return []row{
		{label: "Where daily backups go", detail: folder, enter: change("Folder for daily backups", "Empty: the default.", folder, func(s string) error {
			if s = cleanPath(s); s != "" {
				s = absPath(s)
			}
			return setBackupFolder(s)
		})},
		{label: "Daily backups of a board that stay", detail: fmt.Sprint(keep), enter: change("Daily backups of a board that stay", "From 1 to 365; the oldest go.", fmt.Sprint(keep), setBackupKeep)},
		{label: "Daily backups on a server too", detail: or(backupServerName(m.snap.Settings), "no") + " · change it with: espcrypt backup server <name>", style: sDim},
	}
}

func (m *model) dailyBackup(id string) tea.Cmd {
	return m.start("Saving the board…", task(func(context.Context) (string, error) {
		b, err := m.liveBoard(id)
		if err != nil {
			return "", err
		}
		path, err := dailyBackup(b)
		return "Saved " + path, err
	}))
}

// autoBackup saves an unlocked board once a day while this window is open and
// the app is not, when that setting is on.
func (m *model) autoBackup() tea.Cmd {
	on := false
	_ = json.Unmarshal(m.snap.Settings["autoBackup"], &on)
	if !on || m.snap.AppRunning || m.busy != "" || m.form != nil || m.confirm != nil || m.info != nil || m.search != nil || time.Since(m.backupTried) < 3*time.Minute {
		return nil
	}
	for _, b := range m.snap.unlocked() {
		if backupDue(m.snap.Settings, b.St) {
			m.backupTried = time.Now()
			return m.dailyBackup(b.St.DeviceID)
		}
	}
	return nil
}
