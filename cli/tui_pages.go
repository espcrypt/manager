package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/firmware"
	"espcrypt/internal/quickunlock"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
)

func goPage(p int) func(m *model) tea.Cmd {
	return func(m *model) tea.Cmd { m.page, m.focus = p, true; return nil }
}

func (m *model) rows() []row {
	switch m.page {
	case pageDash:
		return m.dashRows()
	case pageBoards:
		return m.boardRows()
	case pageVaults:
		return m.vaultRows()
	case pageSlots:
		return m.slotRows()
	case pageServers:
		return m.serverRows()
	case pageMachines:
		return m.machineRows()
	case pageLogins:
		return m.loginRows()
	case pageRSA:
		return m.rsaRows()
	case pageStatic:
		return m.staticKeyRows()
	case pageLED:
		return m.ledRows()
	case pageSSH:
		return m.sshRows()
	case pageKeyfiles:
		return m.keyfileRows()
	case pagePasskeys:
		return m.passkeyRows()
	case pageWireless:
		return m.wirelessRows()
	case pageMirror:
		return m.mirrorRows()
	case pageBackup:
		return m.backupRows()
	case pageFirmware:
		return m.firmwareRows()
	case pageSettings:
		return m.settingsRows()
	}
	return nil
}

func (m *model) pageKeys() map[string]func(m *model) tea.Cmd {
	switch m.page {
	case pageVaults:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newVault, "o": (*model).openVaultFile, "C": (*model).closeAll}
	case pageStatic:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newStaticKey}
	case pageSSH:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newKey}
	case pageSlots:
		return map[string]func(m *model) tea.Cmd{"a": (*model).addPassword, "t": (*model).addTOTP, "m": (*model).importTOTP}
	case pageServers:
		return map[string]func(m *model) tea.Cmd{"n": (*model).addServer}
	case pageMachines:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newMachine, "o": (*model).openMachine}
	case pageRSA:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newRSA}
	case pageLogins:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newLogin, "m": (*model).importLogins, "k": func(m *model) tea.Cmd { return m.checkLogins(false) }}
	case pageKeyfiles:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newKeyfile, "m": (*model).importKeyfile}
	}
	return nil
}

// ---- dashboard ----

func (m *model) dashRows() []row {
	s := m.snap
	var r []row
	add := func(label, detail string, fn func(m *model) tea.Cmd) {
		r = append(r, row{label: label, detail: detail, enter: fn})
	}
	if len(s.Boards) == 0 {
		detail := "plug in an espvault over USB, or pair one for Wi-Fi (Wireless)"
		if len(s.Busy) > 0 {
			detail = "the espcrypt app holds the board on USB: quit the app, or reach it over Wi-Fi"
		}
		add("Connect a board", detail, goPage(pageWireless))
	}
	for _, b := range s.Boards {
		id := b.St.DeviceID
		switch {
		case !b.St.Initialized:
			add("Set a passphrase on "+b.label(), "the board is new", func(m *model) tea.Cmd { return m.setupBoard(id) })
		case !b.St.Unlocked:
			add("Unlock "+b.label(), "enter its passphrase", func(m *model) tea.Cmd { return m.unlockBoard(id, nil) })
		}
	}
	for _, b := range s.Boards {
		id := b.St.DeviceID
		if v := m.newerFirmware(b.St); v != "" && !b.Remote {
			add("Update "+b.label(), "firmware "+v+" is available (this is "+b.St.Version+")", func(m *model) tea.Cmd { return m.updateBoard(id) })
		}
	}
	if !s.VC.Installed {
		add("Install VeraCrypt", "the official signed installer; vaults need it", (*model).installVeraCrypt)
	}
	for _, v := range s.Vaults {
		v := v
		if v.Exists && !v.Mounted {
			add("Open "+v.Name, vault.SizeText(v.Size), func(m *model) tea.Cmd { return m.openVault(v, "") })
		}
	}
	open := 0
	for _, v := range s.Vaults {
		if v.Mounted {
			open++
		}
	}
	add("Vaults", fmt.Sprintf("%d vault(s), %d open", len(s.Vaults), open), goPage(pageVaults))
	add("Create a vault", "encrypted drive whose keyfile lives on your board", (*model).newVault)
	add("Passwords", fmt.Sprintf("%d login(s) on the unlocked boards", len(s.Logins)), goPage(pageLogins))
	add("Servers", fmt.Sprintf("%d server(s)", len(s.Servers)), goPage(pageServers))
	add("Machines", fmt.Sprintf("%d virtual machine(s) on this computer", len(s.Machines)), goPage(pageMachines))
	add("Codes", fmt.Sprintf("%d code(s) and password(s)", len(s.Slots)), goPage(pageSlots))
	add("Static keys", fmt.Sprintf("%d key(s) on the unlocked boards", len(s.StaticKeys)), goPage(pageStatic))
	add("SSH keys", fmt.Sprintf("%d key(s) on the unlocked boards", len(s.Keys)), goPage(pageSSH))
	add("Passkeys", fmt.Sprintf("%d security key(s)", len(s.Passkeys)), goPage(pagePasskeys))
	add("Wireless", fmt.Sprintf("%d paired board(s)", len(s.Pairings)), goPage(pageWireless))
	add("Mirror", "compare and sync the two mirrored boards", goPage(pageMirror))
	return r
}

func (m *model) installVeraCrypt() tea.Cmd {
	return m.start("Installing VeraCrypt…", task(func(ctx context.Context) (string, error) {
		err := veracrypt.Install(ctx, func(step string, done, total int) { report(step, done, total) })
		veracrypt.InvalidateDetect()
		return "VeraCrypt installed", err
	}))
}

// ---- boards ----

func (m *model) boardRows() []row {
	var r []row
	if len(m.snap.Boards) == 0 {
		detail := "plug in an espvault over USB"
		if len(m.snap.Busy) > 0 {
			detail = "in use by the espcrypt app (" + strings.Join(m.snap.Busy, ", ") + "): quit the app to use it here"
		}
		return []row{{label: "No board", detail: detail, style: sWarn}, {label: "Wireless…", detail: "pair a board over Wi-Fi", style: sAccent, enter: goPage(pageWireless)}}
	}
	for _, b := range m.snap.Boards {
		b := b
		id := b.St.DeviceID
		state := sWarn.Render("locked")
		switch {
		case !b.St.Initialized:
			state = sWarn.Render("no passphrase")
		case b.St.Unlocked:
			state = sOK.Render("unlocked")
		}
		if v := m.newerFirmware(b.St); v != "" {
			state += " · " + sWarn.Render(v+" available")
		}
		fw := firmware.DisplayName(firmware.Of(b.St))
		detail := fmt.Sprintf("%s · %s · %s %s · %s", state, b.St.Storage.Text(), fw, b.St.Version, b.Port)
		r = append(r, row{label: b.label() + via(b), detail: detail,
			enter: func(m *model) tea.Cmd {
				switch {
				case !b.St.Initialized:
					return m.setupBoard(id)
				case b.St.Unlocked:
					return m.lockBoard(id)
				}
				return m.unlockBoard(id, nil)
			},
			keys: map[string]func(m *model) tea.Cmd{
				"i": func(m *model) tea.Cmd { m.info = &infoBox{title: b.label(), body: boardDetails(b)}; return nil },
				"p": func(m *model) tea.Cmd { return m.changePassphrase(id) },
				"u": func(m *model) tea.Cmd {
					if b.Remote {
						m.notify("Firmware updates go over USB: plug the board in", false)
						return nil
					}
					return m.updateBoard(id)
				},
				"l": func(m *model) tea.Cmd { return m.lockBoard(id) },
				"h": func(m *model) tea.Cmd { return m.boardHealth(id) },
				"o": func(m *model) tea.Cmd { return m.togglePassphrase(b) },
				"b": func(m *model) tea.Cmd { return m.toggleConfirm(b) },
			}})
	}
	return r
}

// chipKeyLabel says how the board keeps its secrets.
func chipKeyLabel(st espcrypt.DeviceStatus) string {
	if st.ChipKey == nil {
		return "no (firmware before 0.1.52)"
	}
	label := map[string]string{"absent": "no", "on": "yes, data sealed with the chip",
		"partial": "partly: some data is not sealed yet", "fault": "FAULT: sealed data is left alone",
		"unknown": "unknown"}[st.ChipKey.State]
	if label == "" {
		label = st.ChipKey.State
	}
	if st.ChipKey.Note != "" {
		label += " (" + st.ChipKey.Note + ")"
	}
	return label
}

func boardDetails(b boardView) string {
	st := b.St
	yes := map[bool]string{true: "yes", false: "no"}
	lines := []string{
		"Serial        " + st.DeviceID,
		"Chip          " + st.Chip,
		"Connection    " + b.Port,
		"Firmware      " + strings.TrimSpace(st.Firmware+" "+st.Version+" "+st.Built),
		"Unlocked      " + yes[st.Unlocked],
		"Secure boot   " + yes[st.SecureBoot],
		"Chip key      " + chipKeyLabel(st),
		"Flash enc.    " + yes[st.FlashEncrypted],
		"Storage       " + st.Storage.Text(),
		fmt.Sprintf("Data rev      %d  %s", st.Rev, st.ContainerHash),
		"Passkeys      " + yes[st.Passkey],
		"SSH keys      " + yes[st.SSH || st.Firmware == "espcrypt" || st.Firmware == "vaultkey"],
		"Uptime        " + (time.Duration(st.Uptime) * time.Second).String(),
		"Reset reason  " + st.ResetReason,
		fmt.Sprintf("Free heap     %d bytes", st.HeapFree),
		"Last unlock   "+cmp.Or(st.KDF, "unknown"),
	}
	if st.LastCrash != "" {
		lines = append(lines, "Last crash    "+st.LastCrash)
	}
	return strings.Join(lines, "\n")
}

// unlockBoard unlocks a board and then runs next, if any: with Touch ID or
// Windows Hello when its passphrase is kept there, else it asks.
func (m *model) unlockBoard(id string, next func(m *model) tea.Cmd) tea.Cmd {
	if !quickSaved(id) {
		return m.askPassphrase(id, next)
	}
	return m.start("Unlock "+short(id)+" with "+quickunlock.Name+"…", func() tea.Msg {
		b := m.s.board(id)
		if b == nil {
			return doneMsg{Err: errors.New("the board is gone"), Refresh: true}
		}
		start := time.Now()
		pin, err := quickUnlock(b)
		if err != nil {
			return doneMsg{After: func(m *model) tea.Cmd {
				if !errors.Is(err, quickunlock.ErrCancelled) {
					m.notify(err.Error(), false)
				}
				return m.askPassphrase(id, next)
			}}
		}
		return m.unlocked(b, pin, false, start, next)
	})
}

func (m *model) askPassphrase(id string, next func(m *model) tea.Cmd) tea.Cmd {
	fields := []field{{label: "Passphrase", input: newInput("board passphrase", true)}}
	if quickunlock.Name != "" && !appSettingBool("noQuickUnlock") && !quickunlock.Saved(id) {
		fields = append(fields, field{label: "Next time with " + quickunlock.Name + " (keeps the passphrase on this computer)", options: []string{"no", "yes"}})
	}
	return m.openForm(&form{title: "Unlock " + short(id), note: "Unlocking can take a while: the board stretches the passphrase.",
		fields: fields,
		submit: func(m *model, v []string) tea.Cmd {
			return m.start("Unlocking "+short(id)+"…", func() tea.Msg {
				b := m.s.board(id)
				if b == nil {
					return doneMsg{Err: errors.New("the board is gone"), Refresh: true}
				}
				start := time.Now()
				if err := b.dev.Unlock(v[0]); err != nil {
					return doneMsg{Err: err, Refresh: true}
				}
				return m.unlocked(b, v[0], len(v) > 1 && v[1] == "yes", start, next)
			})
		}})
}

// unlocked is what follows once a board accepted its passphrase.
func (m *model) unlocked(b *board, pin string, keep bool, start time.Time, next func(m *model) tea.Cmd) tea.Msg {
	id := b.st.DeviceID
	b.st.Unlocked = true
	m.s.remember(id, pin, keep)
	ok := fmt.Sprintf("%s unlocked in %.1f s", b.label(), time.Since(start).Seconds())
	if n := m.s.applyPending(id); n != "" {
		ok += "; " + n
	}
	return doneMsg{OK: ok, Refresh: true,
		After: func(m *model) tea.Cmd {
			for i := range m.snap.Boards {
				if m.snap.Boards[i].St.DeviceID == id {
					m.snap.Boards[i].St.Unlocked = true
				}
			}
			if next != nil {
				return next(m)
			}
			return nil
		}}
}

func (m *model) lockBoard(id string) tea.Cmd {
	return m.start("Locking "+short(id)+"…", task(func(ctx context.Context) (string, error) {
		b := m.s.board(id)
		if b == nil {
			return "", errors.New("the board is gone")
		}
		return b.label() + " locked", m.s.lock(ctx, b)
	}))
}

func checkPassphrase(p, again string) error {
	if len(p) < 4 || len(p) > 64 {
		return errors.New("a passphrase is 4 to 64 bytes")
	}
	if p != again {
		return errors.New("the two passphrases differ")
	}
	return nil
}

func (m *model) setupBoard(id string) tea.Cmd {
	return m.openForm(&form{title: "Set a passphrase on " + short(id),
		note: "There is no way to recover it: without it the data on the board is lost.",
		fields: []field{{label: "Passphrase", input: newInput("4 to 64 characters", true)},
			{label: "Again", input: newInput("repeat it", true)}},
		submit: func(m *model, v []string) tea.Cmd {
			if err := checkPassphrase(v[0], v[1]); err != nil {
				m.notify(err.Error(), false)
				return nil
			}
			return m.start("Setting up the board…", task(func(context.Context) (string, error) {
				b := m.s.board(id)
				if b == nil {
					return "", errors.New("the board is gone")
				}
				if err := setupPassphrase(b, v[0]); err != nil {
					return "", err
				}
				return b.label() + " is ready", nil
			}))
		}})
}

func (m *model) changePassphrase(id string) tea.Cmd {
	return m.openForm(&form{title: "Change passphrase of " + short(id),
		fields: []field{{label: "Current passphrase", input: newInput("", true)},
			{label: "New passphrase", input: newInput("4 to 64 characters", true)},
			{label: "Again", input: newInput("repeat it", true)}},
		submit: func(m *model, v []string) tea.Cmd {
			if err := checkPassphrase(v[1], v[2]); err != nil {
				m.notify(err.Error(), false)
				return nil
			}
			return m.start("Changing the passphrase…", task(func(context.Context) (string, error) {
				b := m.s.board(id)
				if b == nil {
					return "", errors.New("the board is gone")
				}
				if err := changeBoardPassphrase(b, v[0], v[1]); err != nil {
					return "", err
				}
				m.s.mu.Lock()
				if _, ok := m.s.pins[id]; ok {
					m.s.pins[id] = v[1]
				}
				m.s.mu.Unlock()
				return "Passphrase changed", nil
			}))
		}})
}

// ---- vaults ----

func (m *model) vaultRows() []row {
	var r []row
	for _, v := range m.snap.Vaults {
		v := v
		state := sDim.Render("closed")
		if v.Mounted {
			state = sOK.Render("open") + sMuted.Render(" → "+v.MountPoint)
		}
		prot := "keyfile"
		if v.HasPassword {
			prot += " + password"
		}
		board := ""
		if v.DeviceSerial != "" {
			board = " · " + short(v.DeviceSerial)
		}
		detail := fmt.Sprintf("%s · %s · %s%s", state, prot, vault.SizeText(v.Size), board)
		if !v.Exists {
			detail = sWarn.Render("file missing") + " · " + v.Path
		}
		r = append(r, row{label: v.Name, detail: detail,
			enter: func(m *model) tea.Cmd { return m.openVault(v, "") },
			keys: map[string]func(m *model) tea.Cmd{
				"c": func(m *model) tea.Cmd { return m.closeVault(v) },
				"r": func(m *model) tea.Cmd {
					f := &form{title: "Rename vault", fields: []field{{label: "Name", input: newInput(v.Name, false)}},
						submit: func(m *model, val []string) tea.Cmd {
							return m.start("Renaming…", task(func(context.Context) (string, error) {
								return "Renamed", m.s.vm.Rename(v.ID, val[0])
							}))
						}}
					f.fields[0].input.SetValue(v.Name)
					return m.openForm(f)
				},
				"p": func(m *model) tea.Cmd { return m.changeVaultPassword(v) },
				"k": func(m *model) tea.Cmd { return m.rekeyVault(v) },
				"e": func(m *model) tea.Cmd { return m.expandVault(v) },
				"s": func(m *model) tea.Cmd { revealPath(v.Path); return nil },
				"d": func(m *model) tea.Cmd {
					return m.ask(&confirm{title: "Remove " + v.Name + " from the list?",
						message: "The vault file and its keyfile on the board are kept.",
						yes: func(m *model) tea.Cmd {
							return m.start("Removing…", task(func(context.Context) (string, error) {
								return "Removed from the list", m.s.vm.Forget(v.ID)
							}))
						}})
				},
				"i": func(m *model) tea.Cmd {
					body := fmt.Sprintf("File      %s\nSize      %s\nCreated   %s\nBoard     %s\nKeyfile   %d", v.Path, vault.SizeText(v.Size), v.Created, v.DeviceSerial, v.KeyfileID)
					if v.Mounted {
						body += "\nOpen at   " + v.MountPoint
					}
					m.info = &infoBox{title: v.Name, body: body}
					return nil
				},
			}})
	}
	r = append(r, row{label: "+ New vault", detail: "name, size, optional password; the keyfile is made on the board", style: sAccent, enter: (*model).newVault})
	r = append(r, row{label: "↗ Open vault file…", detail: "open any .hc32 file; its keyfile is found on the board", style: sAccent, enter: (*model).openVaultFile})
	if len(m.snap.Vaults) > 0 {
		r = append(r, row{label: "■ Close all", detail: "dismount every open vault", style: sAccent, enter: (*model).closeAll})
	}
	return r
}

// openVault unlocks the board(s) the vault needs, asks for its password
// and mounts it; an open vault is shown in the file manager instead.
func (m *model) openVault(v vault.View, password string) tea.Cmd {
	if v.Mounted {
		openPath(v.MountPoint)
		m.notify("Opened "+v.MountPoint, true)
		return nil
	}
	if b := m.vaultBoard(v); b != nil && !b.St.Unlocked {
		return m.unlockBoard(b.St.DeviceID, func(m *model) tea.Cmd { return m.openVault(v, password) })
	}
	if v.HasPassword && password == "" {
		return m.openForm(&form{title: "Open " + v.Name, note: "This vault also has a password.",
			fields: []field{{label: "Password", input: newInput("vault password", true)}},
			submit: func(m *model, val []string) tea.Cmd {
				if val[0] == "" {
					m.notify("Enter the vault password", false)
					return nil
				}
				return m.openVault(v, val[0])
			}})
	}
	return m.start("Opening "+v.Name+"…", func() tea.Msg {
		vv, err := m.s.vm.Unlock(context.Background(), v.ID, password)
		if err != nil {
			return doneMsg{Err: err, Refresh: true}
		}
		reveal(vv.MountPoint)
		return doneMsg{OK: v.Name + " open at " + vv.MountPoint, Refresh: true}
	})
}

// vaultBoard is the board with the keyfile of v, or else the other board of
// the mirror, which holds the same one.
func (m *model) vaultBoard(v vault.View) *boardView {
	if b := m.snap.boardFor(v.DeviceSerial); b != nil {
		return b
	}
	for i, b := range m.snap.Boards {
		if mirrorPartners(v.DeviceSerial, serialKey(b.St)) {
			return &m.snap.Boards[i]
		}
	}
	return nil
}

func (m *model) closeVault(v vault.View) tea.Cmd {
	if !v.Mounted {
		m.notify(v.Name+" is not open", false)
		return nil
	}
	return m.start("Closing "+v.Name+"…", task(func(ctx context.Context) (string, error) {
		return v.Name + " closed", m.s.vm.Lock(ctx, v.ID)
	}))
}

func (m *model) closeAll() tea.Cmd {
	return m.start("Closing all vaults…", task(func(ctx context.Context) (string, error) {
		n, err := m.s.vm.LockAll(ctx)
		return fmt.Sprintf("Closed %d vault(s)", n), err
	}))
}

var sizeChoices = []string{"1 GB", "100 MB", "5 GB", "20 GB", "50 GB", "Custom"}

func parseSize(s string) (int, error) {
	s = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	mult := 1.0
	for _, u := range []struct {
		suffix string
		mb     float64
	}{{"TB", 1024 * 1024}, {"GB", 1024}, {"MB", 1}, {"T", 1024 * 1024}, {"G", 1024}, {"M", 1}} {
		if strings.HasSuffix(s, u.suffix) {
			s, mult = strings.TrimSuffix(s, u.suffix), u.mb
			break
		}
	}
	n, err := strconv.ParseFloat(strings.ReplaceAll(s, ",", "."), 64)
	if err != nil || n <= 0 {
		return 0, errors.New("enter a size like 750 MB or 2.5 GB")
	}
	mb := int(n * mult)
	if mb < 5 {
		return 0, errors.New("a vault must be at least 5 MB")
	}
	return mb, nil
}

// needUnlocked runs next once a board is unlocked, asking to unlock one first.
func (m *model) needUnlocked(next func(m *model) tea.Cmd) tea.Cmd {
	if len(m.snap.Boards) == 0 {
		m.notify("Connect an espvault first", false)
		return nil
	}
	for _, b := range m.snap.Boards {
		if b.St.Unlocked {
			return next(m)
		}
	}
	return m.unlockBoard(m.snap.Boards[0].St.DeviceID, next)
}

func (m *model) newVault() tea.Cmd {
	if !m.snap.VC.Installed {
		m.notify("Install VeraCrypt first (Dashboard)", false)
		return nil
	}
	return m.needUnlocked(func(m *model) tea.Cmd {
		vc := m.snap.VC
		options := func(first string, list []string) []string { return append([]string{first}, list...) }
		withPassword := func(f *form) bool { return f.value(3) != "" }
		more := func(f *form) bool { return f.value(5) == "yes" }
		fields := []field{
			{label: "Name", input: newInput("e.g. Personal", false)},
			{label: "Size", options: sizeChoices},
			{label: "Custom size", input: newInput("e.g. 750 MB, 2.5 GB, 3G", false),
				showIf: func(f *form) bool { return f.value(1) == "Custom" }},
			{label: "Password (optional)", input: newInput("leave empty for keyfile only", true)},
			{label: "Password again", input: newInput("repeat it", true), showIf: withPassword},
			{label: "More options", options: []string{"no", "yes"}},
			{label: "File", input: newInput("empty = "+vault.DefaultDir(), false), showIf: more},
			{label: "Encryption", options: options("default", vc.Encryptions), showIf: more},
			{label: "Hash", options: options("default", vc.Hashes), showIf: more},
			{label: "Filesystem", options: options("default", vc.Filesystems), showIf: more},
			{label: "PIM", input: newInput("empty = default", false), showIf: func(f *form) bool { return more(f) && vc.CanCreatePIM }},
			{label: "Full format (slower, hides how much is used)", options: []string{"no", "yes"}, showIf: more},
			{label: "Keyfile length", options: keyfileLengths},
		}
		return m.openForm(&form{title: "New vault", note: "A keyfile is generated on your board. The password is optional.",
			fields: fields,
			submit: func(m *model, v []string) tea.Cmd {
				size := v[1]
				if size == "Custom" {
					size = v[2]
				}
				mb, err := parseSize(size)
				if err == nil && v[3] != "" && v[3] != v[4] {
					err = errors.New("the two passwords differ")
				}
				if err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				req := vault.CreateRequest{Name: v[0], SizeMB: mb, Password: v[3], KeyfileSize: lengthOf(v[12])}
				if v[5] == "yes" {
					pick := func(s string) string { return strings.TrimPrefix(s, "default") }
					req.Encryption, req.Hash, req.Filesystem = pick(v[7]), pick(v[8]), pick(v[9])
					req.PIM, req.FullFormat = atoi(v[10]), v[11] == "yes"
					if strings.TrimSpace(v[6]) != "" {
						req.Path = absPath(v[6])
					}
				}
				return m.start("Creating vault…", func() tea.Msg {
					m.s.vm.Progress = func(s string) { report(s, 0, 0) }
					m.s.vm.Step = func(done, total int, s string) { report(s, done, total) }
					vv, err := m.s.vm.Create(context.Background(), req)
					m.s.vm.Progress, m.s.vm.Step = nil, nil
					if err != nil {
						return doneMsg{Err: err, Refresh: true}
					}
					reveal(vv.MountPoint)
					return doneMsg{OK: fmt.Sprintf("Vault %q created and open at %s", vv.Name, vv.MountPoint), Refresh: true,
						After: func(m *model) tea.Cmd { m.page, m.focus = pageVaults, true; return nil }}
				})
			}})
	})
}

func (m *model) openVaultFile() tea.Cmd {
	return m.needUnlocked(func(m *model) tea.Cmd {
		f := &form{title: "Open a vault file", note: "Drag a .hc32 file into this terminal or type its path.",
			fields: []field{{label: "File", input: newInput(filepath.Join(vault.DefaultDir(), "Vault"+vault.Ext), false)},
				{label: "Password (if any)", input: newInput("leave empty for keyfile only", true)}},
			submit: func(m *model, v []string) tea.Cmd {
				path := cleanPath(v[0])
				if strings.EqualFold(filepath.Ext(path), vault.MachineExt) {
					m.notify("This is a virtual machine: close this screen and run: espcrypt open \""+path+"\"", false)
					return nil
				}
				return m.start("Opening vault…", func() tea.Msg {
					r, err := m.s.vm.OpenFile(context.Background(), path, v[1], -1, v[1] != "")
					if err != nil {
						return doneMsg{Err: err, Refresh: true}
					}
					if len(r.Choices) > 0 {
						return doneMsg{Refresh: true, After: func(m *model) tea.Cmd { return m.chooseKeyfile(path, v[1], r.Choices) }}
					}
					reveal(r.Vault.MountPoint)
					return doneMsg{OK: r.Vault.Name + " open at " + r.Vault.MountPoint, Refresh: true}
				})
			}}
		f.fields[0].input.Width = 60
		return m.openForm(f)
	})
}

func (m *model) chooseKeyfile(path, pw string, choices []vault.KeyfileChoice) tea.Cmd {
	labels := make([]string, len(choices))
	for i, c := range choices {
		labels[i] = c.Label
	}
	return m.openForm(&form{title: "Which keyfile opens this vault?", fields: []field{{label: "Keyfile", options: labels}},
		submit: func(m *model, v []string) tea.Cmd {
			id := choices[0].ID
			for _, c := range choices {
				if c.Label == v[0] {
					id = c.ID
				}
			}
			return m.start("Opening vault…", func() tea.Msg {
				r, err := m.s.vm.OpenFile(context.Background(), path, pw, id, pw != "")
				if err != nil {
					return doneMsg{Err: err, Refresh: true}
				}
				reveal(r.Vault.MountPoint)
				return doneMsg{OK: r.Vault.Name + " open at " + r.Vault.MountPoint, Refresh: true}
			})
		}})
}

var keyfileLengths = []string{"64 bytes, recommended", "32 bytes, short", "256 bytes, extra long"}

func lengthOf(choice string) int {
	n, _, _ := strings.Cut(choice, " ")
	return atoi(n)
}

func (m *model) expandVault(v vault.View) tea.Cmd {
	if v.Server != "" {
		m.notify("A vault on a server cannot be made larger", false)
		return nil
	}
	fields := []field{{label: "New size", input: newInput("e.g. 20 GB", false)}}
	if v.HasPassword {
		fields = append(fields, field{label: "Password of the vault", input: newInput("", true)})
	}
	return m.needUnlocked(func(m *model) tea.Cmd {
		return m.openForm(&form{title: "Expand " + v.Name, fields: fields,
			note: "It is " + vault.SizeText(v.Size) + " now. A larger copy is made, compared and put in its place. The recycle bin in it is not copied, and a hidden volume made with VeraCrypt itself is lost.",
			submit: func(m *model, val []string) tea.Cmd {
				mb, err := parseSize(val[0])
				if err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				password := ""
				if v.HasPassword {
					password = val[1]
				}
				return m.start("Making the vault larger…", func() tea.Msg {
					m.s.vm.Progress = func(s string) { report(s, 0, 0) }
					m.s.vm.Step = func(done, total int, s string) { report(s, done, total) }
					err := m.s.vm.Expand(context.Background(), v.ID, password, mb)
					m.s.vm.Progress, m.s.vm.Step = nil, nil
					if err != nil {
						return doneMsg{Err: err, Refresh: true}
					}
					return doneMsg{OK: v.Name + " is " + vault.SizeText(int64(mb)<<20) + " now", Refresh: true}
				})
			}})
	})
}

func (m *model) rekeyVault(v vault.View) tea.Cmd {
	fields := []field{{label: "Length", options: keyfileLengths}}
	if v.HasPassword {
		fields = append(fields, field{label: "Password of the vault", input: newInput("", true)})
	}
	return m.needUnlocked(func(m *model) tea.Cmd {
		return m.openForm(&form{title: "New keyfile: " + v.Name, note: "Your files stay as they are. The old keyfile is deleted: copies of the vault file you made yourself no longer open.", fields: fields,
			submit: func(m *model, val []string) tea.Cmd {
				password := ""
				if v.HasPassword {
					password = val[1]
				}
				return m.start("Making a new keyfile…", task(func(ctx context.Context) (string, error) {
					left, err := m.s.vm.NewKeyfile(ctx, v.ID, password, lengthOf(val[0]))
					if left != "" {
						left = "; " + left
					}
					return v.Name + " has a new keyfile" + left, err
				}))
			}})
	})
}

func (m *model) changeVaultPassword(v vault.View) tea.Cmd {
	var fields []field
	if v.HasPassword {
		fields = append(fields, field{label: "Current password", input: newInput("", true)})
	}
	fields = append(fields, field{label: "New password", input: newInput("empty = keyfile only", true)})
	return m.needUnlocked(func(m *model) tea.Cmd {
		return m.openForm(&form{title: "Vault password: " + v.Name, fields: fields,
			submit: func(m *model, val []string) tea.Cmd {
				old, nw := "", val[len(val)-1]
				if v.HasPassword {
					old = val[0]
				}
				return m.start("Changing the password…", task(func(ctx context.Context) (string, error) {
					return "Password updated", m.s.vm.ChangePassword(ctx, v.ID, old, nw)
				}))
			}})
	})
}
