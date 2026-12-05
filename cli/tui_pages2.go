package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/slots"
)

// boardOptions lists the boards a form can choose from, by short ID.
func boardOptions(bs []boardView) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = short(b.St.DeviceID)
	}
	return out
}

// liveBoard finds an open board by its short ID or full ID.
func (m *model) liveBoard(id string) (*board, error) {
	for _, b := range m.s.list() {
		if b.st.DeviceID == id || short(b.st.DeviceID) == id {
			return b, nil
		}
	}
	return nil, errors.New("the board is gone")
}

func copyForAWhile(m *model, value, what string) {
	if err := copyToClipboard(value); err != nil {
		m.notify("Could not copy: "+err.Error(), false)
		return
	}
	m.notify(what+" copied; cleared from the clipboard in 30 s", true)
	go func() {
		time.Sleep(30 * time.Second)
		if cur, err := readClipboard(); err == nil && cur == value {
			_ = copyToClipboard("")
		}
	}()
}

// ---- passwords & 2FA ----

func pattern(presses, hold int) string {
	p := fmt.Sprintf("%d×", presses)
	if hold > 0 {
		p += fmt.Sprintf(" + hold %.1f s", float64(hold)/1000)
	}
	return "BOOT " + p
}

func (m *model) slotRows() []row {
	var r []row
	age := int(time.Since(m.snap.At).Seconds())
	for _, sr := range m.snap.Slots {
		sr := sr
		sl := sr.Slot
		detail := ""
		if sl.Kind == slots.KindPassword {
			detail = fmt.Sprintf("password · %d characters", sl.Length)
			if sl.Enter {
				detail += " + Enter"
			}
		} else {
			left := sl.Remaining - age
			code := sl.Code
			if left <= 0 {
				code, left = "······", 0
			}
			detail = sOK.Render(code) + sMuted.Render(fmt.Sprintf(" %2d s · %s %d digits", left, sl.Algorithm, sl.Digits))
		}
		detail += " · " + pattern(sl.BootPresses, sl.BootHoldMS)
		if len(m.snap.Boards) > 1 {
			detail += " · " + short(sr.Board)
		}
		copyFn := func(m *model) tea.Cmd {
			return m.start("Reading "+sl.Label+"…", func() tea.Msg {
				b, err := m.liveBoard(sr.Board)
				if err != nil {
					return doneMsg{Err: err}
				}
				store, err := slots.For(b.dev, m.s.logf)
				if err != nil {
					return doneMsg{Err: err}
				}
				v, err := slots.Value(store, sl.ID)
				if err != nil {
					return doneMsg{Err: err}
				}
				what := "Code"
				if sl.Kind == slots.KindPassword {
					what = "Password"
				}
				return doneMsg{After: func(m *model) tea.Cmd { copyForAWhile(m, v, what); return nil }}
			})
		}
		r = append(r, row{label: sl.Label, detail: detail, enter: copyFn,
			keys: map[string]func(m *model) tea.Cmd{
				"c": copyFn,
				"e": func(m *model) tea.Cmd { return m.editSlot(sr) },
				"x": func(m *model) tea.Cmd {
					return m.ask(&confirm{title: "Delete " + sl.Label + "?", danger: true,
						message: "The slot is erased from the board. A 2FA secret cannot be read back: keep another way to sign in.",
						yes: func(m *model) tea.Cmd {
							return m.start("Deleting…", m.withSlots(sr.Board, func(store slots.Store) (string, error) {
								return "Slot " + sl.Label + " deleted", store.Remove(sl.ID)
							}))
						}})
				},
			}})
	}
	for id, e := range m.snap.SlotErr {
		r = append(r, row{label: "Board " + short(id), detail: sWarn.Render(codePrefix.ReplaceAllString(e, "")), style: sWarn})
	}
	if len(m.snap.Slots) == 0 && len(m.snap.SlotErr) == 0 {
		r = append(r, row{label: "No slots", detail: "add a password or a 2FA account", style: sDim})
	}
	r = append(r,
		row{label: "+ Password", detail: "the board types it when you press BOOT in a pattern", style: sAccent, enter: (*model).addPassword},
		row{label: "+ 2FA account", detail: "a TOTP secret; the board types the current code", style: sAccent, enter: (*model).addTOTP},
		row{label: "↗ Import 2FA file…", detail: "otpauth links from an export (Aegis, 2FAS, 1Password, Bitwarden, iCloud …)", style: sAccent, enter: (*model).importTOTP})
	return r
}

// withSlots runs fn on the slot store of a board.
func (m *model) withSlots(boardID string, fn func(slots.Store) (string, error)) tea.Cmd {
	return task(func(context.Context) (string, error) {
		b, err := m.liveBoard(boardID)
		if err != nil {
			return "", err
		}
		store, err := slots.For(b.dev, m.s.logf)
		if err != nil {
			return "", err
		}
		return fn(store)
	})
}

// freePresses is the first BOOT press count no slot on the board uses.
func (m *model) freePresses(boardID string) int {
	used := map[int]bool{}
	for _, sr := range m.snap.Slots {
		if sr.Board == boardID && sr.Slot.BootHoldMS == 0 {
			used[sr.Slot.BootPresses] = true
		}
	}
	for n := 2; n <= 8; n++ {
		if !used[n] {
			return n
		}
	}
	return 1
}

var pressChoices = []string{"1", "2", "3", "4", "5", "6", "7", "8"}
var holdChoices = []string{"0", "500", "1000", "1500", "2000", "3000", "5000"}

func choiceIndex(opts []string, v string) int {
	for i, o := range opts {
		if o == v {
			return i
		}
	}
	return 0
}

// slotBoard picks the board for a new slot, or asks for one first.
func (m *model) slotBoard(next func(m *model, boardID string) tea.Cmd) tea.Cmd {
	bs := m.snap.Boards
	switch len(bs) {
	case 0:
		m.notify("Connect a board first", false)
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

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func (m *model) addPassword() tea.Cmd {
	return m.slotBoard(func(m *model, boardID string) tea.Cmd {
		f := &form{title: "New password slot", note: "US keyboard layout: letters, digits, spaces and US symbols only.",
			fields: []field{
				{label: "Name", input: newInput("e.g. Laptop login", false)},
				{label: "Password", input: newInput("up to 64 characters", true)},
				{label: "Press Enter after typing", options: []string{"no", "yes"}},
				{label: "BOOT presses", options: pressChoices},
				{label: "Hold the last press (ms)", options: holdChoices},
			},
			submit: func(m *model, v []string) tea.Cmd {
				return m.start("Saving…", m.withSlots(boardID, func(store slots.Store) (string, error) {
					label, err := slots.AddPassword(store, v[0], v[1], v[2] == "yes", atoi(v[3]), atoi(v[4]))
					return "Password slot " + label + " saved", err
				}))
			}}
		f.fields[3].choice = m.freePresses(boardID) - 1
		return m.openForm(f)
	})
}

func (m *model) totpForm(boardID string, item slots.ImportItem) tea.Cmd {
	f := &form{title: "New 2FA account", note: "The secret is the Base32 text behind the QR code.",
		fields: []field{
			{label: "Name", input: newInput("e.g. GitHub", false)},
			{label: "Secret", input: newInput("Base32, e.g. JBSWY3DPEHPK3PXP", true)},
			{label: "Algorithm", options: []string{"SHA1", "SHA256", "SHA512"}},
			{label: "Digits", options: []string{"6", "7", "8"}},
			{label: "Period (s)", options: []string{"30", "60", "15", "90", "120"}},
			{label: "BOOT presses", options: pressChoices},
			{label: "Hold the last press (ms)", options: holdChoices},
		},
		submit: func(m *model, v []string) tea.Cmd {
			return m.start("Saving…", m.withSlots(boardID, func(store slots.Store) (string, error) {
				label, err := slots.AddTOTP(store, v[0], v[1], v[2], atoi(v[3]), atoi(v[4]), atoi(v[5]), atoi(v[6]))
				return "2FA slot " + label + " saved", err
			}))
		}}
	if item.Secret != "" {
		f.fields[0].input.SetValue(item.Label)
		f.fields[1].input.SetValue(item.Secret)
		f.fields[2].choice = choiceIndex(f.fields[2].options, item.Algorithm)
		f.fields[3].choice = choiceIndex(f.fields[3].options, strconv.Itoa(item.Digits))
		f.fields[4].choice = choiceIndex(f.fields[4].options, strconv.Itoa(item.Period))
	}
	f.fields[5].choice = m.freePresses(boardID) - 1
	return m.openForm(f)
}

func (m *model) addTOTP() tea.Cmd {
	return m.slotBoard(func(m *model, boardID string) tea.Cmd { return m.totpForm(boardID, slots.ImportItem{}) })
}

func (m *model) importTOTP() tea.Cmd {
	return m.slotBoard(func(m *model, boardID string) tea.Cmd {
		f := &form{title: "Import 2FA accounts", note: "An export file with otpauth:// links. Drag it into the terminal.",
			fields: []field{{label: "File", input: newInput("path to the export", false)}},
			submit: func(m *model, v []string) tea.Cmd {
				data, err := os.ReadFile(cleanPath(v[0]))
				if err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				items, skipped, err := slots.ParseImport(data)
				slots.Wipe(data)
				for _, s := range skipped {
					m.s.logf("warn", "2FA import: skipped %s", s)
				}
				if err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				return m.pickImport(boardID, items)
			}}
		f.fields[0].input.Width = 60
		return m.openForm(f)
	})
}

// pickImport lets the user add the accounts of an import one by one: each
// needs its own BOOT pattern, and only 8 fit.
func (m *model) pickImport(boardID string, items []slots.ImportItem) tea.Cmd {
	labels := make([]string, len(items))
	for i, it := range items {
		labels[i] = it.Label
	}
	return m.openForm(&form{title: fmt.Sprintf("Found %d account(s)", len(items)),
		note:   "Choose one to add (←→); open the import again for the next.",
		fields: []field{{label: "Account", options: labels}},
		submit: func(m *model, v []string) tea.Cmd {
			for _, it := range items {
				if it.Label == v[0] {
					return m.totpForm(boardID, it)
				}
			}
			return nil
		}})
}

func (m *model) editSlot(sr slotRow) tea.Cmd {
	sl := sr.Slot
	fields := []field{{label: "Name", input: newInput(sl.Label, false)}}
	if sl.Kind == slots.KindPassword {
		fields = append(fields, field{label: "New password", input: newInput("empty = keep it", true)},
			field{label: "Press Enter after typing", options: []string{"no", "yes"}})
	}
	fields = append(fields, field{label: "BOOT presses", options: pressChoices}, field{label: "Hold the last press (ms)", options: holdChoices})
	f := &form{title: "Edit " + sl.Label, note: "A 2FA secret cannot be changed; add the account again for that.", fields: fields,
		submit: func(m *model, v []string) tea.Cmd {
			password, enter := "", false
			if sl.Kind == slots.KindPassword {
				password, enter = v[1], v[2] == "yes"
			}
			n := len(v)
			return m.start("Saving…", m.withSlots(sr.Board, func(store slots.Store) (string, error) {
				label, err := slots.Update(store, sl.ID, v[0], password, enter, atoi(v[n-2]), atoi(v[n-1]))
				return "Slot " + label + " updated", err
			}))
		}}
	f.fields[0].input.SetValue(sl.Label)
	if sl.Kind == slots.KindPassword && sl.Enter {
		f.fields[2].choice = 1
	}
	n := len(f.fields)
	f.fields[n-2].choice = choiceIndex(pressChoices, strconv.Itoa(sl.BootPresses))
	f.fields[n-1].choice = choiceIndex(holdChoices, strconv.Itoa(sl.BootHoldMS))
	return m.openForm(f)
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
				"r": func(m *model) tea.Cmd {
					f := &form{title: "Rename SSH key", fields: []field{{label: "Name", input: newInput(k.Key.Label, false)}},
						submit: func(m *model, v []string) tea.Cmd {
							return m.start("Renaming…", task(func(context.Context) (string, error) {
								b, err := m.liveBoard(k.Board)
								if err != nil {
									return "", err
								}
								return "Renamed", b.dev.RenameDataObject(byte(k.Key.ID), strings.TrimSpace(v[0]))
							}))
						}}
					f.fields[0].input.SetValue(k.Key.Label)
					return m.openForm(f)
				},
				"x": func(m *model) tea.Cmd {
					return m.ask(&confirm{title: "Delete SSH key " + k.Key.Label, danger: true, word: "DELETE",
						message: "The private key is erased from the board for ever. Servers that only accept this key lock you out.",
						yes: func(m *model) tea.Cmd {
							return m.start("Deleting key…", task(func(context.Context) (string, error) {
								b, err := m.liveBoard(k.Board)
								if err != nil {
									return "", err
								}
								return "Key deleted", b.dev.DeleteDataObject(byte(k.Key.ID))
							}))
						}})
				},
			}})
	}
	if len(r) == 0 {
		detail := "unlock a board to see its keys"
		if len(m.snap.unlocked()) > 0 {
			detail = "no SSH keys yet"
		}
		r = append(r, row{label: "No keys", detail: detail, style: sDim})
	}
	r = append(r, row{label: "+ New SSH key", detail: "ECDSA P-256, generated on the board", style: sAccent, enter: (*model).newKey})
	return append(r, m.agentRows()...)
}

func (m *model) newKey() tea.Cmd {
	return m.needUnlocked(func(m *model) tea.Cmd {
		boards := boardOptions(m.snap.unlocked())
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
				pick := ""
				if len(boards) > 0 {
					pick = boards[0]
				}
				if len(v) > 1 {
					pick = v[1]
				}
				return m.start("Generating the key on the board…", task(func(context.Context) (string, error) {
					b, err := m.liveBoard(pick)
					if err != nil {
						return "", err
					}
					k, err := b.dev.GenerateSSHKey(label)
					if err != nil {
						return "", err
					}
					line, _ := espcrypt.AuthorizedKey(k)
					_ = copyToClipboard(line)
					return "Key " + k.Label + " created; public key copied", nil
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
			if (v.KeyfileFID != "" && v.KeyfileFID == kf.Obj.FID) || (v.SecondKeyfileFID != "" && v.SecondKeyfileFID == kf.Obj.FID) {
				used = append(used, v.Name)
			}
		}
		usedBy := "not used by a known vault"
		if len(used) > 0 {
			usedBy = "used by " + strings.Join(used, ", ")
		}
		r = append(r, row{label: kf.Obj.Label, detail: fmt.Sprintf("%d bytes · board %s · %s", kf.Obj.Size, short(kf.Board), usedBy),
			keys: map[string]func(m *model) tea.Cmd{
				"r": func(m *model) tea.Cmd {
					f := &form{title: "Rename keyfile", fields: []field{{label: "Name", input: newInput(kf.Obj.Label, false)}},
						submit: func(m *model, v []string) tea.Cmd {
							if strings.TrimSpace(v[0]) == "" {
								m.notify("Give the keyfile a name", false)
								return nil
							}
							return m.start("Renaming…", task(func(context.Context) (string, error) {
								b, err := m.liveBoard(kf.Board)
								if err != nil {
									return "", err
								}
								return "Renamed", b.dev.RenameDataObject(byte(kf.Obj.ID), strings.TrimSpace(v[0]))
							}))
						}}
					f.fields[0].input.SetValue(kf.Obj.Label)
					return m.openForm(f)
				},
				"e": func(m *model) tea.Cmd {
					home, _ := os.UserHomeDir()
					f := &form{title: "Export " + kf.Obj.Label, note: "Anyone with this file and the vault can open it: keep it safe.",
						fields: []field{{label: "Save as", input: newInput("", false)}},
						submit: func(m *model, v []string) tea.Cmd {
							path := cleanPath(v[0])
							return m.start("Exporting…", task(func(context.Context) (string, error) {
								b, err := m.liveBoard(kf.Board)
								if err != nil {
									return "", err
								}
								data, err := b.dev.ReadDataObject(byte(kf.Obj.ID))
								if err != nil {
									return "", err
								}
								defer slots.Wipe(data)
								if _, err := os.Stat(path); err == nil {
									return "", errors.New(path + " already exists")
								}
								return "Saved " + path, os.WriteFile(path, data, 0o600)
							}))
						}}
					f.fields[0].input.Width = 60
					f.fields[0].input.SetValue(filepath.Join(home, safeFileName(kf.Obj.Label)+".key"))
					return m.openForm(f)
				},
				"x": func(m *model) tea.Cmd {
					msg := "The keyfile is erased from the board for ever."
					if len(used) > 0 {
						msg += " " + strings.Join(used, ", ") + " can then never be opened again, unless you exported the keyfile."
					}
					return m.ask(&confirm{title: "Delete keyfile " + kf.Obj.Label, danger: true, word: "DELETE", message: msg,
						yes: func(m *model) tea.Cmd {
							return m.start("Deleting…", task(func(context.Context) (string, error) {
								b, err := m.liveBoard(kf.Board)
								if err != nil {
									return "", err
								}
								return "Keyfile deleted", b.dev.DeleteDataObject(byte(kf.Obj.ID))
							}))
						}})
				},
			}})
	}
	if len(r) == 0 {
		r = append(r, row{label: "No keyfiles", detail: "unlock a board to list its keyfiles", style: sDim})
	}
	r = append(r,
		row{label: "+ New keyfile", detail: "random bytes made on the board", style: sAccent, enter: (*model).newKeyfile},
		row{label: "↗ Import keyfile…", detail: "store an existing VeraCrypt keyfile on the board", style: sAccent, enter: (*model).importKeyfile})
	return r
}

func safeFileName(s string) string {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, strings.TrimSpace(s))
	if s == "" {
		return "keyfile"
	}
	return s
}

// keyfileForm asks for a board when more than one is unlocked.
func (m *model) keyfileForm(title, note string, fields []field, do func(b *board, v []string) (string, error)) tea.Cmd {
	return m.needUnlocked(func(m *model) tea.Cmd {
		boards := boardOptions(m.snap.unlocked())
		if len(boards) > 1 {
			fields = append(fields, field{label: "Board", options: boards})
		}
		return m.openForm(&form{title: title, note: note, fields: fields,
			submit: func(m *model, v []string) tea.Cmd {
				pick := ""
				if len(boards) > 0 {
					pick = boards[0]
				}
				if len(boards) > 1 {
					pick = v[len(v)-1]
				}
				return m.start(title+"…", task(func(context.Context) (string, error) {
					b, err := m.liveBoard(pick)
					if err != nil {
						return "", err
					}
					return do(b, v)
				}))
			}})
	})
}

func (m *model) newKeyfile() tea.Cmd {
	return m.keyfileForm("New keyfile", "", []field{{label: "Name", input: newInput("e.g. Photos", false)},
		{label: "Size (bytes)", options: []string{"64", "128", "256", "512", "1024"}}},
		func(b *board, v []string) (string, error) {
			label := strings.TrimSpace(v[0])
			if label == "" {
				return "", errors.New("give the keyfile a name")
			}
			data, err := b.dev.NewKeyfileBytes(atoi(v[1]))
			if err != nil {
				return "", err
			}
			defer slots.Wipe(data)
			if _, err := b.dev.CreateDataObject(label, "VeraCrypt", true, data); err != nil {
				return "", err
			}
			return "Keyfile " + label + " created", nil
		})
}

func (m *model) importKeyfile() tea.Cmd {
	f := []field{{label: "File", input: newInput("path to the keyfile", false)}, {label: "Name", input: newInput("empty = the file name", false)}}
	f[0].input.Width = 60
	return m.keyfileForm("Import keyfile", fmt.Sprintf("1 to %d bytes. Drag the file into the terminal.", espcrypt.MaxKeyfileBytes), f,
		func(b *board, v []string) (string, error) {
			path := cleanPath(v[0])
			data, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			defer slots.Wipe(data)
			if len(data) == 0 || len(data) > espcrypt.MaxKeyfileBytes {
				return "", fmt.Errorf("a keyfile has 1 to %d bytes", espcrypt.MaxKeyfileBytes)
			}
			label := strings.TrimSpace(v[1])
			if label == "" {
				label = filepath.Base(path)
			}
			if _, err := b.dev.CreateDataObject(label, "VeraCrypt", true, data); err != nil {
				return "", err
			}
			return "Keyfile " + label + " imported", nil
		})
}

// ---- passkeys ----

func (m *model) passkeyRows() []row {
	var r []row
	for _, pk := range m.snap.Passkeys {
		pk := pk
		st := pk.Status
		name := pk.Port
		if pk.Board != "" {
			name = "Key " + short(pk.Board)
		}
		if pk.Err != "" && st.Firmware == "" {
			r = append(r, row{label: name, detail: sWarn.Render(pk.Err), style: sWarn})
			continue
		}
		pin := sWarn.Render("no PIN")
		if st.PinSet {
			pin = fmt.Sprintf("PIN set (%d tries left)", st.PinRetries)
		}
		touch := "BOOT press required"
		if st.Touch != "button" {
			touch = "no BOOT press"
		}
		detail := fmt.Sprintf("%s %s · %d/%d passkeys · %s · %s", st.Firmware, st.Version, st.Credentials, st.MaxCredentials, pin, touch)
		r = append(r, row{label: name, detail: detail, style: sAccent,
			enter: func(m *model) tea.Cmd { return m.passkeyPIN(pk) },
			keys: map[string]func(m *model) tea.Cmd{
				"p": func(m *model) tea.Cmd { return m.passkeyPIN(pk) },
				"t": func(m *model) tea.Cmd {
					mode := "button"
					if st.Touch == "button" {
						mode = "auto"
					}
					return m.start("Saving…", task(func(context.Context) (string, error) {
						if mode == "auto" {
							return "Sign-ins no longer wait for BOOT", m.s.passkeyDevice(pk.Port).SetTouch(mode)
						}
						return "Sign-ins wait for a BOOT press", m.s.passkeyDevice(pk.Port).SetTouch(mode)
					}))
				},
				"w": func(m *model) tea.Cmd {
					return m.start("Blinking…", task(func(context.Context) (string, error) {
						return "The key on " + pk.Port + " blinked", m.s.passkeyDevice(pk.Port).Wink()
					}))
				},
				"R": func(m *model) tea.Cmd {
					return m.ask(&confirm{title: "Erase all passkeys on " + name, danger: true, word: "ERASE",
						message: "Every passkey and the PIN are erased. You can no longer sign in with them anywhere.",
						yes: func(m *model) tea.Cmd {
							return m.start("Erasing (press BOOT if the key asks)…", task(func(context.Context) (string, error) {
								return "All passkeys erased", m.s.passkeyDevice(pk.Port).Reset()
							}))
						}})
				},
			}})
		for _, c := range pk.Creds {
			c := c
			who := c.UserName
			if c.DisplayName != "" && c.DisplayName != c.UserName {
				who = strings.TrimSpace(c.DisplayName + " (" + c.UserName + ")")
			}
			created := ""
			if c.Created > 0 {
				created = " · " + time.Unix(int64(c.Created), 0).Format("2006-01-02")
			}
			r = append(r, row{label: "  " + c.RPID, detail: who + created,
				keys: map[string]func(m *model) tea.Cmd{
					"x": func(m *model) tea.Cmd {
						return m.ask(&confirm{title: "Delete the passkey for " + c.RPID, danger: true, word: "DELETE",
							message: "You can no longer sign in to " + c.RPID + " as " + who + " with this key.",
							yes: func(m *model) tea.Cmd {
								return m.start("Deleting…", task(func(context.Context) (string, error) {
									return "Passkey deleted", m.s.passkeyDevice(pk.Port).Delete(c.ID)
								}))
							}})
					},
				}})
		}
	}
	if len(r) == 0 {
		r = append(r, row{label: "No security keys", detail: "plug in a passkey board, or an espvault with passkeys", style: sDim})
	}
	return r
}

func (m *model) passkeyPIN(pk pkView) tea.Cmd {
	if !pk.Status.PinSet {
		return m.openForm(&form{title: "Set a passkey PIN", note: "Sites ask for it when you sign in with the key.",
			fields: []field{{label: "PIN", input: newInput("4 to 63 characters", true)}, {label: "Again", input: newInput("", true)}},
			submit: func(m *model, v []string) tea.Cmd {
				if v[0] != v[1] || len(v[0]) < 4 {
					m.notify("The PINs differ or are shorter than 4", false)
					return nil
				}
				return m.start("Setting the PIN…", task(func(context.Context) (string, error) {
					return "PIN set", m.s.passkeyDevice(pk.Port).SetPIN(v[0])
				}))
			}})
	}
	return m.openForm(&form{title: "Change the passkey PIN",
		fields: []field{{label: "Current PIN", input: newInput("", true)}, {label: "New PIN", input: newInput("4 to 63 characters", true)}, {label: "Again", input: newInput("", true)}},
		submit: func(m *model, v []string) tea.Cmd {
			if v[1] != v[2] || len(v[1]) < 4 {
				m.notify("The new PINs differ or are shorter than 4", false)
				return nil
			}
			return m.start("Changing the PIN…", task(func(context.Context) (string, error) {
				return "PIN changed", m.s.passkeyDevice(pk.Port).ChangePIN(v[0], v[1])
			}))
		}})
}

// ---- wireless ----

func radioLine(r espcrypt.RadioStatus) string {
	var parts []string
	switch {
	case r.Features["wifiMirror"] && r.WiFiConnected:
		parts = append(parts, fmt.Sprintf("Wi-Fi on %s (%s)", r.SSID, r.IP))
	case r.Features["wifiMirror"]:
		parts = append(parts, "Wi-Fi on, not on the network")
	case r.Features["ble"]:
		parts = append(parts, "Bluetooth")
		if r.BLEConnected {
			parts = append(parts, "connected")
		}
	default:
		parts = append(parts, "wireless off")
	}
	if r.Name != "" {
		parts = append(parts, "name "+r.Name)
	}
	if len(r.Clients) > 0 {
		parts = append(parts, fmt.Sprintf("%d paired computer(s)", len(r.Clients)))
	}
	if r.SafeMode {
		parts = append(parts, sWarn.Render("safe mode"))
	}
	return strings.Join(parts, " · ")
}

func (m *model) wirelessRows() []row {
	var r []row
	for _, b := range m.snap.Boards {
		b := b
		id := b.St.DeviceID
		_, paired := m.snap.Pairings[strings.ToUpper(id)]
		detail := "USB"
		if b.Remote {
			detail = b.Port
		}
		if paired {
			detail += " · paired"
		}
		if rv, ok := m.radio[id]; ok && rv.err == "" {
			detail += " · " + radioLine(rv.r)
		} else if ok {
			detail += " · " + sWarn.Render(rv.err)
		} else if b.St.Radio != nil {
			detail += " · " + radioLine(*b.St.Radio)
		} else {
			detail += " · enter reads its settings"
		}
		r = append(r, row{label: b.label() + via(b), detail: detail,
			enter: func(m *model) tea.Cmd { return m.readRadio(id) },
			keys: map[string]func(m *model) tea.Cmd{
				"m": func(m *model) tea.Cmd { return m.radioMode(b) },
				"p": func(m *model) tea.Cmd { return m.pairBoard(b) },
				"x": func(m *model) tea.Cmd { return m.unpairBoard(id) },
				"N": func(m *model) tea.Cmd {
					if b.Remote {
						m.notify("Wireless settings change over USB only", false)
						return nil
					}
					return m.ask(&confirm{title: "Give " + b.label() + " a new radio name?",
						message: "It restarts; paired computers keep working. Press BOOT on the board when it blinks.",
						yes: func(m *model) tea.Cmd {
							return m.radioSet(id, map[string]any{"features": map[string]bool{}, "newName": true})
						}})
				},
			}})
	}
	for id, p := range m.snap.Pairings {
		if m.snap.boardFor(id) != nil {
			continue
		}
		id, p := id, p
		last := p.LastIP
		if last == "" {
			last = "no address yet"
		}
		r = append(r, row{label: short(id) + " (not reached)", detail: fmt.Sprintf("paired by the %s · %s · last at %s", p.from, p.Name, last), style: sDim,
			keys: map[string]func(m *model) tea.Cmd{"x": func(m *model) tea.Cmd { return m.unpairBoard(id) }}})
	}
	ble := "off: only USB and Wi-Fi"
	if m.snap.BLE {
		ble = "on: paired boards with Bluetooth on are found too"
	}
	r = append(r,
		row{label: "Bluetooth search", detail: ble, style: sAccent, enter: func(m *model) tea.Cmd {
			m.s.setBLE(!m.snap.BLE)
			m.snap.BLE = !m.snap.BLE
			if m.snap.BLE {
				m.notify("Looking for paired boards over Bluetooth too (macOS may ask to allow Bluetooth)", true)
			}
			return refreshCmd(m.s, true)
		}},
		row{label: "Scan the network", detail: "every board that answers on this Wi-Fi network, paired or not", style: sAccent, enter: (*model).scanNetwork},
		row{label: "Search again", detail: "look for the paired boards over the air now", style: sAccent, enter: func(m *model) tea.Cmd {
			m.s.mu.Lock()
			m.s.forceRemote = true
			m.s.mu.Unlock()
			return m.start("Looking for boards…", func() tea.Msg {
				snap := m.s.snapshot(true)
				return doneMsg{OK: fmt.Sprintf("%d board(s) connected", len(snap.Boards)),
					After: func(m *model) tea.Cmd { m.snap, m.loaded = snap, true; return nil }}
			})
		}})
	return r
}

func (m *model) scanNetwork() tea.Cmd {
	return m.start("Scanning the network…", func() tea.Msg {
		list, err := espcrypt.DiscoverWiFi(2 * time.Second)
		if err != nil && len(list) == 0 {
			return doneMsg{Err: err}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
		pairs := knownPairings()
		var lines []string
		for _, wb := range list {
			paired := "not paired"
			if _, ok := pairs[strings.ToUpper(wb.ID)]; ok {
				paired = "paired"
			}
			lines = append(lines, fmt.Sprintf("%s  %s  %s  %s  %s  %s", short(wb.ID), wb.Name, wb.Chip, wb.IP, wb.Host, paired))
		}
		ok := fmt.Sprintf("%d board(s) on this network", len(list))
		if len(list) == 0 {
			ok = "No board answers on this network"
		}
		return doneMsg{OK: ok, After: func(m *model) tea.Cmd { m.nearby = lines; return nil }}
	})
}

func (m *model) readRadio(id string) tea.Cmd {
	return m.start("Reading the wireless settings…", func() tea.Msg {
		b, err := m.liveBoard(id)
		if err != nil {
			return doneMsg{Err: err}
		}
		rv := radioView{at: time.Now()}
		if remote(b) {
			st, err := b.dev.CachedStatus(5 * time.Second)
			if err != nil {
				rv.err = err.Error()
			} else if st.Radio != nil {
				rv.r = *st.Radio
			}
		} else if err := b.dev.Command("radio_get", "", "", "", "", &rv.r); err != nil {
			rv.err = err.Error()
			if strings.Contains(rv.err, "unknown command") {
				rv.err = "this firmware has no wireless"
			}
		}
		return doneMsg{After: func(m *model) tea.Cmd { m.radio[id] = rv; return nil }}
	})
}

func (m *model) radioSet(id string, body map[string]any) tea.Cmd {
	return m.start("Saving on the board: press BOOT when it blinks twice…", task(func(context.Context) (string, error) {
		b, err := m.liveBoard(id)
		if err != nil {
			return "", err
		}
		if remote(b) {
			return "", errors.New("wireless settings change over USB only: plug the board in")
		}
		data, _ := json.Marshal(body)
		if err := b.dev.Command("radio_set", "", string(data), "", "", nil); err != nil {
			return "", err
		}
		return b.label() + " saved its wireless settings and restarts", nil
	}))
}

func (m *model) radioMode(b boardView) tea.Cmd {
	if b.Remote {
		m.notify("Wireless settings change over USB only: plug the board in", false)
		return nil
	}
	cur := "Off"
	ssid := ""
	if rv, ok := m.radio[b.St.DeviceID]; ok {
		if rv.r.Features["wifiMirror"] {
			cur = "Wi-Fi"
		} else if rv.r.Features["ble"] {
			cur = "Bluetooth"
		}
		ssid = rv.r.SSID
	}
	f := &form{title: "Wireless for " + b.label(), note: "Bluetooth: vaults and SSH nearby. Wi-Fi: mirror sync and vaults on your network.",
		fields: []field{
			{label: "Mode", options: []string{"Off", "Bluetooth", "Wi-Fi"}},
			{label: "Network (SSID)", input: newInput("your Wi-Fi name", false), showIf: func(f *form) bool { return f.value(0) == "Wi-Fi" }},
			{label: "Wi-Fi password", input: newInput("empty = keep the saved one", true), showIf: func(f *form) bool { return f.value(0) == "Wi-Fi" }},
		},
		submit: func(m *model, v []string) tea.Cmd {
			body := map[string]any{"features": map[string]bool{"wifiMirror": v[0] == "Wi-Fi", "ble": v[0] == "Bluetooth"}}
			if v[0] == "Wi-Fi" {
				if strings.TrimSpace(v[1]) == "" {
					m.notify("Enter the network name", false)
					return nil
				}
				body["ssid"] = strings.TrimSpace(v[1])
				if v[2] != "" {
					body["password"] = v[2]
				}
			}
			return m.radioSet(b.St.DeviceID, body)
		}}
	f.fields[0].choice = choiceIndex(f.fields[0].options, cur)
	f.fields[1].input.SetValue(ssid)
	return m.openForm(f)
}

func (m *model) pairBoard(b boardView) tea.Cmd {
	if b.Remote {
		m.notify("Pairing goes over USB: plug the board in", false)
		return nil
	}
	id := b.St.DeviceID
	return m.start("Press BOOT on "+short(id)+" to confirm (the LED blinks white, 30 s)…", task(func(context.Context) (string, error) {
		bd, err := m.liveBoard(id)
		if err != nil {
			return "", err
		}
		s := loadCLIStore()
		key := strings.ToUpper(id)
		if old, ok := s.Pairings[key]; ok {
			_ = bd.dev.Command("radio_unpair", old.KeyID, "", "", "", nil)
		}
		var p espcrypt.Pairing
		if err := bd.dev.Command("radio_pair", pairLabel(), "", "", "", &p); err != nil {
			return "", err
		}
		if p.DeviceID == "" {
			p.DeviceID = id
		}
		s.Pairings[strings.ToUpper(p.DeviceID)] = pairing{Pairing: p}
		if err := s.save(); err != nil {
			return "", err
		}
		return fmt.Sprintf("Paired with %s as %q", bd.label(), pairLabel()), nil
	}))
}

func (m *model) unpairBoard(id string) tea.Cmd {
	key := strings.ToUpper(id)
	p, ok := m.snap.Pairings[key]
	if !ok {
		m.notify("This computer is not paired with "+short(id), false)
		return nil
	}
	if p.from == "app" {
		m.notify("The app made this pairing: remove it on the app's Wireless page", false)
		return nil
	}
	return m.ask(&confirm{title: "Unpair " + short(id) + "?", message: "This computer can then only reach it over USB.",
		yes: func(m *model) tea.Cmd {
			return m.start("Unpairing…", task(func(context.Context) (string, error) {
				s := loadCLIStore()
				msg := "Removed the pairing with " + short(id)
				if b, err := m.liveBoard(id); err == nil && !remote(b) {
					if err := b.dev.Command("radio_unpair", s.Pairings[key].KeyID, "", "", "", nil); err != nil && !strings.Contains(err.Error(), "unknown pairing") {
						return "", err
					}
				} else {
					msg += "; the board still lists it until you remove it over USB"
				}
				delete(s.Pairings, key)
				delete(s.Hosts, key)
				return msg, s.save()
			}))
		}})
}

// ---- mirror ----

func (m *model) mirrorRows() []row {
	c := m.snap.Mirror
	r := []row{}
	if c.Main == "" || c.Backup == "" {
		r = append(r, row{label: "Start a mirror", detail: "the backup board becomes a copy of the main board", style: sAccent, enter: (*model).startMirror})
		return r
	}
	r = append(r,
		row{label: "Mirror", detail: fmt.Sprintf("main %s · backup %s · last sync %s", short(serialOf(c.Main)), short(serialOf(c.Backup)), c.LastSync), style: sDim},
		row{label: "Check", detail: "compare the two boards (USB or Wi-Fi)", style: sAccent, enter: (*model).mirrorCheck},
		row{label: "Sync now", detail: "copy the newer board to the other", style: sAccent, enter: func(m *model) tea.Cmd {
			return m.ask(&confirm{title: "Sync the mirror?",
				message: "The board with newer data is copied to the other. If both changed, nothing is overwritten.",
				yes:     (*model).mirrorSync})
		}})
	if strings.HasPrefix(m.mirror.summary, "Both boards changed") {
		for _, side := range []string{"main", "backup"} {
			side := side
			r = append(r, row{label: "Keep " + side, detail: "copy " + side + " over the other board; the other's changes are lost", style: sWarn, enter: func(m *model) tea.Cmd {
				return m.ask(&confirm{title: "Keep " + side + "?", danger: true, word: strings.ToUpper(side),
					message: "The other board is overwritten with the data of " + side + ". Close the vaults that use it first.",
					yes:     func(m *model) tea.Cmd { return m.mirrorRun("Copying "+side+"…", side) }})
			}})
		}
	}
	r = append(r,
		row{label: "Swap main and backup", detail: "the backup becomes the main board", enter: func(m *model) tea.Cmd {
			return m.start("Saving…", task(func(context.Context) (string, error) {
				c := currentMirror()
				c.Main, c.Backup = c.Backup, c.Main
				return "Main and backup swapped", setMirror(c)
			}))
		}},
		row{label: "Stop the mirror", detail: "both boards keep their data", enter: func(m *model) tea.Cmd {
			return m.ask(&confirm{title: "Stop the mirror?", message: "Both boards keep their data; they are no longer kept the same.",
				yes: func(m *model) tea.Cmd {
					return m.start("Saving…", task(func(context.Context) (string, error) {
						return "Mirror stopped", setMirror(mirrorCfg{})
					}))
				}})
		}})
	return r
}

func (m *model) startMirror() tea.Cmd {
	opts := boardOptions(m.snap.Boards)
	if len(opts) < 2 {
		m.notify("Connect both boards first (USB or Wi-Fi)", false)
		return nil
	}
	f := &form{title: "Start a mirror", note: "Everything on the backup board is replaced by the main board's data.",
		fields: []field{{label: "Main", options: opts}, {label: "Backup", options: opts}},
		submit: func(m *model, v []string) tea.Cmd {
			if v[0] == v[1] {
				m.notify("Choose two different boards", false)
				return nil
			}
			return m.ask(&confirm{title: "Overwrite " + v[1] + "?", danger: true, word: "MIRROR",
				message: "The data on " + v[1] + " is replaced by the data on " + v[0] + ".",
				yes: func(m *model) tea.Cmd {
					return m.start("Copying "+v[0]+" to "+v[1]+"…", task(func(ctx context.Context) (string, error) {
						main, err := m.liveBoard(v[0])
						if err != nil {
							return "", err
						}
						backup, err := m.liveBoard(v[1])
						if err != nil {
							return "", err
						}
						if _, err := m.s.vm.LockForDevice(ctx, backup.st.Chip+" "+backup.st.DeviceID); err != nil {
							return "", fmt.Errorf("close the vaults that use %s first: %w", backup.label(), err)
						}
						return startMirror(main, backup)
					}))
				}})
		}}
	f.fields[1].choice = 1
	return m.openForm(f)
}

// mirrorRun checks the mirror, and with do "sync", "main" or "backup" copies.
func (m *model) mirrorRun(label, do string) tea.Cmd {
	return m.start(label, func() tea.Msg {
		st, err := mirrorCheck(m.s.list())
		mv := mirrorView{at: time.Now()}
		ok := ""
		if err == nil {
			defer st.close()
			switch do {
			case "sync":
				ok, err = st.sync()
			case "main", "backup":
				ok, err = st.keep(do)
			}
			mv.lines, mv.summary = st.lines(), st.summary()
		}
		if err != nil {
			mv.err = codePrefix.ReplaceAllString(err.Error(), "")
		}
		return doneMsg{OK: ok, Err: err, Refresh: do != "", After: func(m *model) tea.Cmd { m.mirror = mv; return nil }}
	})
}

func (m *model) mirrorCheck() tea.Cmd { return m.mirrorRun("Checking the mirror…", "") }
func (m *model) mirrorSync() tea.Cmd  { return m.mirrorRun("Syncing the mirror…", "sync") }
