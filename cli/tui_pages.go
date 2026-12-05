package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"espcrypt/internal/esp"
	"espcrypt/internal/espcrypt"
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
	case pageSSH:
		return m.sshRows()
	case pageKeyfiles:
		return m.keyfileRows()
	case pageMirror:
		return m.mirrorRows()
	}
	return nil
}

func (m *model) pageKeys() map[string]func(m *model) tea.Cmd {
	switch m.page {
	case pageVaults:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newVault, "o": (*model).openVaultFile, "C": (*model).closeAll}
	case pageSSH:
		return map[string]func(m *model) tea.Cmd{"n": (*model).newKey}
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
		detail := "plug in an espvault over USB"
		if len(s.Busy) > 0 {
			detail = "the espcrypt app holds the board: quit the app to use it here"
		}
		add("Connect a board", detail, nil)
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
	if !s.VC.Installed {
		add("Install VeraCrypt", "the official signed installer; vaults need it", (*model).installVeraCrypt)
	}
	for _, v := range s.Vaults {
		v := v
		if v.Exists && !v.Mounted {
			add("Open "+v.Name, humanSize(v.Size), func(m *model) tea.Cmd { return m.openVault(v, "") })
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
	add("SSH keys", fmt.Sprintf("%d key(s) on the unlocked boards", len(s.Keys)), goPage(pageSSH))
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
		return []row{{label: "No board", detail: detail, style: sWarn}}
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
		fw := b.St.Firmware
		switch fw {
		case "vaultkey", "espcrypt":
			fw = "espcrypt"
		case "vault", "", "espcrypt lite":
			fw = "espcrypt lite"
		}
		detail := fmt.Sprintf("%s · %d/%d entries · %s %s · %s", state, b.St.Storage.UsedEntries, b.St.Storage.TotalEntries, fw, b.St.Version, b.Port)
		r = append(r, row{label: b.label(), detail: detail,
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
				"u": func(m *model) tea.Cmd { return m.updateFirmware(id) },
				"l": func(m *model) tea.Cmd { return m.lockBoard(id) },
			}})
	}
	return r
}

func boardDetails(b boardView) string {
	st := b.St
	yes := map[bool]string{true: "yes", false: "no"}
	lines := []string{
		"Serial        " + st.DeviceID,
		"Chip          " + st.Chip,
		"Port          " + b.Port,
		"Firmware      " + strings.TrimSpace(st.Firmware+" "+st.Version+" "+st.Built),
		"Unlocked      " + yes[st.Unlocked],
		"Secure boot   " + yes[st.SecureBoot],
		"Flash enc.    " + yes[st.FlashEncrypted],
		fmt.Sprintf("Storage       %d/%d entries", st.Storage.UsedEntries, st.Storage.TotalEntries),
		fmt.Sprintf("Data rev      %d  %s", st.Rev, st.ContainerHash),
		"Passkeys      " + yes[st.Passkey],
		"SSH keys      " + yes[st.SSH || st.Firmware == "espcrypt" || st.Firmware == "vaultkey"],
		"Uptime        " + (time.Duration(st.Uptime) * time.Second).String(),
		"Reset reason  " + st.ResetReason,
		fmt.Sprintf("Free heap     %d bytes", st.HeapFree),
	}
	if st.LastCrash != "" {
		lines = append(lines, "Last crash    "+st.LastCrash)
	}
	return strings.Join(lines, "\n")
}

// unlockBoard asks for the passphrase and then runs next, if any.
func (m *model) unlockBoard(id string, next func(m *model) tea.Cmd) tea.Cmd {
	return m.openForm(&form{title: "Unlock " + short(id), note: "Unlocking can take a while: the board stretches the passphrase.",
		fields: []field{{label: "Passphrase", input: newInput("board passphrase", true)}},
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
				b.st.Unlocked = true
				return doneMsg{OK: fmt.Sprintf("%s unlocked in %.1f s", b.label(), time.Since(start).Seconds()), Refresh: true,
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
			})
		}})
}

func (m *model) lockBoard(id string) tea.Cmd {
	return m.start("Locking "+short(id)+"…", task(func(context.Context) (string, error) {
		b := m.s.board(id)
		if b == nil {
			return "", errors.New("the board is gone")
		}
		if err := b.dev.Lock(); err != nil {
			return "", err
		}
		b.st.Unlocked = false
		return b.label() + " locked", nil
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
				st, err := b.dev.Status()
				if err != nil {
					return "", err
				}
				if !st.StorageReady {
					report("Preparing storage…", 0, 0)
					if err := b.dev.InitializeStorage(); err != nil {
						return "", err
					}
				}
				report("Setting the passphrase…", 0, 0)
				if err := b.dev.SetupPIN(v[0]); err != nil {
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
				return "Passphrase changed", b.dev.ChangePIN(v[0], v[1])
			}))
		}})
}

func (m *model) updateFirmware(id string) tea.Cmd {
	return m.openForm(&form{title: "Update firmware of " + short(id),
		note:   "A signed OTA image, for example out/esp32s3-espcrypt-ota.bin. Drag it into the terminal.",
		fields: []field{{label: "Image", input: newInput("path to the .bin", false)}},
		submit: func(m *model, v []string) tea.Cmd {
			path := cleanPath(v[0])
			return m.start("Updating firmware…", task(func(context.Context) (string, error) {
				b := m.s.board(id)
				if b == nil {
					return "", errors.New("the board is gone")
				}
				image, err := os.ReadFile(path)
				if err != nil {
					return "", err
				}
				if err := esp.ValidateImageForChip(image, b.st.Chip); err != nil {
					return "", err
				}
				err = b.dev.UpdateFirmware(image, func(done, total int) { report("Uploading firmware…", done, total) })
				if err != nil {
					return "", err
				}
				return b.label() + " updated; it restarts into the new firmware", nil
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
		if v.TwoKey {
			prot = "two boards"
		}
		if v.HasPassword {
			prot += " + password"
		}
		board := ""
		if v.DeviceSerial != "" {
			board = " · " + short(v.DeviceSerial)
		}
		detail := fmt.Sprintf("%s · %s · %s%s", state, prot, humanSize(v.Size), board)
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
					body := fmt.Sprintf("File      %s\nSize      %s\nCreated   %s\nBoard     %s\nKeyfile   %d", v.Path, humanSize(v.Size), v.Created, v.DeviceSerial, v.KeyfileID)
					if v.SecondDeviceSerial != "" {
						body += fmt.Sprintf("\nSecond    %s (keyfile %d)", v.SecondDeviceSerial, v.SecondKeyfileID)
					}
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
	for _, serial := range []string{v.DeviceSerial, v.SecondDeviceSerial} {
		if b := m.snap.boardFor(serial); b != nil && !b.St.Unlocked {
			return m.unlockBoard(b.St.DeviceID, func(m *model) tea.Cmd { return m.openVault(v, password) })
		}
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
		openPath(vv.MountPoint)
		return doneMsg{OK: v.Name + " open at " + vv.MountPoint, Refresh: true}
	})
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
		fields := []field{
			{label: "Name", input: newInput("e.g. Personal", false)},
			{label: "Size", options: sizeChoices},
			{label: "Custom size", input: newInput("e.g. 750 MB, 2.5 GB, 3G", false),
				showIf: func(f *form) bool { return f.value(1) == "Custom" }},
			{label: "Password (optional)", input: newInput("leave empty for keyfile only", true)},
			{label: "Encryption", options: []string{"AES", "Serpent", "Twofish", "AES(Twofish)", "AES(Twofish(Serpent))"}},
		}
		second := map[string]string{}
		if len(m.snap.Boards) > 1 {
			opts := []string{"no"}
			for _, b := range m.snap.Boards {
				if bd := m.s.board(b.St.DeviceID); bd != nil {
					opts = append(opts, short(b.St.DeviceID))
					second[short(b.St.DeviceID)] = bd.dev.Serial()
				}
			}
			fields = append(fields, field{label: "Also need a second board (2-ESP)", options: opts})
		}
		return m.openForm(&form{title: "New vault", note: "A keyfile is generated on your board. The password is optional.",
			fields: fields,
			submit: func(m *model, v []string) tea.Cmd {
				size := v[1]
				if size == "Custom" {
					size = v[2]
				}
				mb, err := parseSize(size)
				if err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				req := vault.CreateRequest{Name: v[0], SizeMB: mb, Password: v[3], Encryption: v[4]}
				if len(v) > 5 && v[5] != "no" {
					req.SecondDevice = second[v[5]]
				}
				return m.start("Creating vault…", func() tea.Msg {
					m.s.vm.Progress = func(s string) { report(s, 0, 0) }
					m.s.vm.Step = func(done, total int, s string) { report(s, done, total) }
					vv, err := m.s.vm.Create(context.Background(), req)
					m.s.vm.Progress, m.s.vm.Step = nil, nil
					if err != nil {
						return doneMsg{Err: err, Refresh: true}
					}
					openPath(vv.MountPoint)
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
				return m.start("Opening vault…", func() tea.Msg {
					r, err := m.s.vm.OpenFile(context.Background(), path, v[1], -1, v[1] != "")
					if err != nil {
						return doneMsg{Err: err, Refresh: true}
					}
					if len(r.Choices) > 0 {
						return doneMsg{Refresh: true, After: func(m *model) tea.Cmd { return m.chooseKeyfile(path, v[1], r.Choices) }}
					}
					openPath(r.Vault.MountPoint)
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
				openPath(r.Vault.MountPoint)
				return doneMsg{OK: r.Vault.Name + " open at " + r.Vault.MountPoint, Refresh: true}
			})
		}})
}

func (m *model) changeVaultPassword(v vault.View) tea.Cmd {
	if runtime.GOOS == "windows" {
		m.notify("VeraCrypt's Windows command line cannot change passwords", false)
		return nil
	}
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

// ---- SSH keys ----

func (m *model) sshRows() []row {
	var r []row
	for _, k := range m.snap.Keys {
		k := k
		r = append(r, row{label: k.Key.Label, detail: fmt.Sprintf("ECDSA P-256 · board %s · slot %d", short(k.Board), k.Key.ID),
			enter: func(m *model) tea.Cmd {
				m.info = &infoBox{title: "Public key: " + k.Key.Label + "   (c = copy)", body: k.Line}
				return nil
			},
			keys: map[string]func(m *model) tea.Cmd{
				"c": func(m *model) tea.Cmd {
					if err := copyToClipboard(k.Line); err != nil {
						m.notify("Could not copy: "+err.Error(), false)
					} else {
						m.notify("Public key copied", true)
					}
					return nil
				},
			}})
	}
	if len(r) == 0 {
		detail := "unlock a board to see its keys"
		for _, b := range m.snap.Boards {
			if b.St.Unlocked {
				detail = "no SSH keys yet"
			}
		}
		r = append(r, row{label: "No keys", detail: detail, style: sDim})
	}
	r = append(r, row{label: "+ New SSH key", detail: "ECDSA P-256, generated on the board", style: sAccent, enter: (*model).newKey})
	return r
}

func (m *model) newKey() tea.Cmd {
	return m.needUnlocked(func(m *model) tea.Cmd {
		var boards []string
		for _, b := range m.snap.Boards {
			if b.St.Unlocked {
				boards = append(boards, short(b.St.DeviceID))
			}
		}
		fields := []field{{label: "Name", input: newInput("e.g. github", false)}}
		if len(boards) > 1 {
			fields = append(fields, field{label: "Board", options: boards})
		}
		return m.openForm(&form{title: "New SSH key", fields: fields,
			submit: func(m *model, v []string) tea.Cmd {
				label := strings.TrimSpace(v[0])
				if label == "" {
					m.notify("Give the key a name", false)
					return nil
				}
				pick := boards[0]
				if len(v) > 1 {
					pick = v[1]
				}
				return m.start("Generating the key on the board…", task(func(context.Context) (string, error) {
					for _, b := range m.s.list() {
						if short(b.st.DeviceID) == pick {
							k, err := b.dev.GenerateSSHKey(label)
							if err != nil {
								return "", err
							}
							line, _ := espcrypt.AuthorizedKey(k)
							_ = copyToClipboard(line)
							return "Key " + k.Label + " created; public key copied", nil
						}
					}
					return "", errors.New("the board is gone")
				}))
			}})
	})
}

// ---- keyfiles ----

func (m *model) keyfileRows() []row {
	var r []row
	for _, kf := range m.snap.Keyfiles {
		kf := kf
		var used []string
		for _, v := range m.snap.Vaults {
			for _, p := range []struct {
				serial string
				id     int
			}{{v.DeviceSerial, v.KeyfileID}, {v.SecondDeviceSerial, v.SecondKeyfileID}} {
				if b := m.snap.boardFor(p.serial); b != nil && b.St.DeviceID == kf.Board && p.id == kf.Obj.ID {
					used = append(used, v.Name)
				}
			}
		}
		usedBy := sDim.Render("not used by a known vault")
		if len(used) > 0 {
			usedBy = "used by " + strings.Join(used, ", ")
		}
		r = append(r, row{label: kf.Obj.Label, detail: fmt.Sprintf("id %d · %d bytes · board %s · %s", kf.Obj.ID, kf.Obj.Size, short(kf.Board), usedBy)})
	}
	if len(r) == 0 {
		r = append(r, row{label: "No keyfiles", detail: "unlock a board to list its keyfiles", style: sDim})
	}
	return r
}

// ---- mirror ----

func (m *model) mirrorRows() []row {
	return []row{
		{label: "Check", detail: "compare the two boards (USB or Wi-Fi)", style: sAccent, enter: (*model).mirrorCheck},
		{label: "Sync now", detail: "copy the newer board to the other", style: sAccent, enter: func(m *model) tea.Cmd {
			return m.ask(&confirm{title: "Sync the mirror?",
				message: "The board with newer data is copied to the other. If both changed, nothing is overwritten.",
				yes:     (*model).mirrorSync})
		}},
	}
}

func (m *model) mirrorRun(label string, sync bool) tea.Cmd {
	return m.start(label, func() tea.Msg {
		st, err := mirrorCheck(m.s.list())
		mv := mirrorView{at: time.Now()}
		ok := ""
		if err == nil {
			defer st.close()
			if sync {
				ok, err = st.sync()
			}
			mv.lines, mv.summary = st.lines(), st.summary()
		}
		if err != nil {
			mv.err = codePrefix.ReplaceAllString(err.Error(), "")
		}
		return doneMsg{OK: ok, Err: err, Refresh: sync, After: func(m *model) tea.Cmd { m.mirror = mv; return nil }}
	})
}

func (m *model) mirrorCheck() tea.Cmd { return m.mirrorRun("Checking the mirror…", false) }
func (m *model) mirrorSync() tea.Cmd  { return m.mirrorRun("Syncing the mirror…", true) }
