package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/crypto/ssh"

	"espcrypt/internal/backup"
	"espcrypt/internal/esp"
	"espcrypt/internal/firmware"
	"espcrypt/internal/sshagent"
	"espcrypt/internal/vault"
)

// ---- session: flashing, restores, agent ----

// pause closes the board on port and keeps the scan away from it.
func (s *session) pause(port string) {
	s.mu.Lock()
	s.paused[port] = true
	var keep []*board
	for _, b := range s.boards {
		if b.port == port {
			b.dev.Close()
			continue
		}
		keep = append(keep, b)
	}
	s.boards = keep
	s.mu.Unlock()
}

func (s *session) resume(port string) {
	s.mu.Lock()
	delete(s.paused, port)
	s.mu.Unlock()
}

// applyPending puts back the passkeys and slots of a restored backup once
// the board is unlocked.
func (s *session) applyPending(id string) string {
	s.mu.Lock()
	pk, sl, pw := s.pendingPK[id], s.pendingSlots[id], s.pendingPW[id]
	s.mu.Unlock()
	if pk == "" && sl == "" && pw.passwords == "" {
		return ""
	}
	b := s.board(id)
	if b == nil {
		return ""
	}
	if st, err := b.dev.Status(); err != nil || !st.Unlocked {
		return ""
	}
	msg := pendingParts{pk, sl, pw.passwords, pw.passwordBytes}.putBack(b)
	s.mu.Lock()
	delete(s.pendingPK, id)
	delete(s.pendingSlots, id)
	delete(s.pendingPW, id)
	s.mu.Unlock()
	s.logf("info", "Backup on %s: %s", b.label(), msg)
	return msg
}

func (s *session) setPending(id, passkeys, slotData, passwords string, passwordBytes int) {
	s.mu.Lock()
	if passkeys != "" {
		s.pendingPK[id] = passkeys
	}
	if slotData != "" {
		s.pendingSlots[id] = slotData
	}
	if passwords != "" {
		s.pendingPW[id] = pendingParts{passwords: passwords, passwordBytes: passwordBytes}
	}
	s.mu.Unlock()
}

// The agent offers the SSH keys of every board it has seen unlocked; a sign
// request waits for the board to be unlocked.
type tuiAgent struct{ s *session }

func (a tuiAgent) Keys() ([]sshagent.Key, error) {
	var out []sshagent.Key
	for _, b := range a.s.list() {
		a.s.mu.Lock()
		keys := append([]sshEntry(nil), a.s.keys[b.st.DeviceID]...)
		a.s.mu.Unlock()
		for _, k := range keys {
			out = append(out, sshagent.Key{Comment: sshComment(k.Key.Label), Signer: b.dev.Signer(k.Key)})
		}
	}
	return out, nil
}

// agentAsk shows a question in the TUI on behalf of the agent and waits.
type agentAsk struct {
	title, message string
	answer         chan bool
}

// agentWait tells the TUI that SSH waits for a board to be unlocked.
type agentWait struct{ comment, board string }

func (a tuiAgent) Approve(comment string, pub ssh.PublicKey) error {
	var owner *board
	for _, b := range a.s.list() {
		a.s.mu.Lock()
		for _, k := range a.s.keys[b.st.DeviceID] {
			if sshComment(k.Key.Label) == comment {
				owner = b
			}
		}
		a.s.mu.Unlock()
	}
	if owner == nil {
		return errors.New("the board with this key is gone")
	}
	st, err := owner.dev.Status()
	if err != nil {
		return err
	}
	if !st.Unlocked {
		a.s.logf("warn", "SSH wants %s; waiting for %s to be unlocked", comment, owner.label())
		if program != nil {
			program.Send(agentWait{comment: comment, board: owner.st.DeviceID})
		}
		for deadline := time.Now().Add(90 * time.Second); !st.Unlocked; {
			if time.Now().After(deadline) {
				return fmt.Errorf("%s stayed locked", owner.label())
			}
			time.Sleep(time.Second)
			if st, err = owner.dev.Status(); err != nil {
				return err
			}
		}
	}
	if appSettingBool("confirmSign") && program == nil {
		return askOnTerminal(comment, pub)
	}
	if appSettingBool("confirmSign") {
		ask := agentAsk{title: "SSH sign-in", message: fmt.Sprintf("An application wants to sign in with SSH key\n%s\n(%s)\n\nAllow?", comment, ssh.FingerprintSHA256(pub)), answer: make(chan bool, 1)}
		program.Send(ask)
		select {
		case ok := <-ask.answer:
			if !ok {
				a.s.logf("warn", "SSH signature with %s denied", comment)
				return errors.New("denied by user")
			}
		case <-time.After(60 * time.Second):
			return errors.New("no answer")
		}
	}
	return nil
}

func (a tuiAgent) Signed(comment string) { a.s.logf("info", "SSH signature made with %s", comment) }

func (s *session) startAgent() error {
	s.mu.Lock()
	running := s.agent != nil
	s.mu.Unlock()
	if running {
		return nil
	}
	if sshagent.Answers() {
		return errors.New("an SSH agent already runs on " + sshagent.SocketPath() + " (the espcrypt app's): use that one")
	}
	srv, err := sshagent.Start(tuiAgent{s})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.agent = srv
	s.mu.Unlock()
	s.logf("info", "SSH agent running on %s until this is closed", srv.Path)
	return nil
}

func (s *session) stopAgent() {
	s.mu.Lock()
	srv := s.agent
	s.agent = nil
	s.mu.Unlock()
	if srv != nil {
		srv.Stop()
		s.logf("info", "SSH agent stopped")
	}
}

func (s *session) agentRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agent != nil
}

func (m *model) agentRows() []row {
	agentLabel, agentDetail := "Start SSH agent", "ssh signs with the board's keys while this window is open"
	if m.s.agentRunning() {
		agentLabel, agentDetail = "Stop SSH agent", "running on "+sshagent.SocketPath()
	} else if m.snap.AgentElsewhere {
		agentLabel, agentDetail = "SSH agent", "the espcrypt app's agent runs on "+sshagent.SocketPath()
	}
	cfg, cfgDetail := "Use the agent in ~/.ssh/config", "IdentityAgent "+sshagent.ConfigPath()+" for all hosts"
	if m.snap.SSHConfig {
		cfg, cfgDetail = "Remove the agent from ~/.ssh/config", "ssh uses the espcrypt agent now"
	}
	return []row{
		{label: agentLabel, detail: agentDetail, style: sAccent, enter: func(m *model) tea.Cmd {
			if m.s.agentRunning() {
				m.s.stopAgent()
				m.notify("SSH agent stopped", true)
				return nil
			}
			if err := m.s.startAgent(); err != nil {
				m.notify(err.Error(), false)
				return nil
			}
			m.notify("SSH agent running; it stops when you quit", true)
			return nil
		}},
		{label: cfg, detail: cfgDetail, style: sAccent, enter: func(m *model) tea.Cmd {
			on := !m.snap.SSHConfig
			return m.start("Updating ~/.ssh/config…", task(func(context.Context) (string, error) {
				if on {
					return "ssh now uses the espcrypt agent (backup: config.espcrypt.bak)", sshagent.SetConfig(true)
				}
				return "Removed the agent from ~/.ssh/config", sshagent.SetConfig(false)
			}))
		}},
	}
}

// ---- backup ----

func (m *model) backupRows() []row {
	var r []row
	for _, b := range m.snap.Boards {
		b := b
		id := b.St.DeviceID
		r = append(r,
			row{label: "Back up " + b.label() + via(b), detail: "save everything on it to a file (sealed with its passphrase)", style: sAccent,
				enter: func(m *model) tea.Cmd { return m.backupBoard(id) }},
			row{label: "Restore a backup to " + b.label() + via(b), detail: "replace what is on it with a whole backup", style: sAccent,
				enter: func(m *model) tea.Cmd { return m.restoreFull(id) }},
			row{label: "Restore part of a backup to " + b.label() + via(b), detail: "open a backup with its passphrase and choose entries", style: sAccent,
				enter: func(m *model) tea.Cmd { return m.restorePart(id) }})
	}
	for _, b := range m.snap.unlocked() {
		id := b.St.DeviceID
		folder, _ := backupSettings(m.snap.Settings)
		r = append(r, row{label: "Daily backup of " + b.label() + " now", detail: "in " + folder + "; every day by itself: Settings", style: sAccent,
			enter: func(m *model) tea.Cmd { return m.dailyBackup(id) }})
	}
	if len(r) == 0 {
		r = append(r, row{label: "No board", detail: "connect the board to back up or restore", style: sDim})
	}
	return r
}

func (m *model) backupBoard(id string) tea.Cmd {
	home, _ := os.UserHomeDir()
	f := &form{title: "Back up " + short(id), note: "The file opens only with the board's passphrase. Unlock the board first to include passkeys and codes.",
		fields: []field{{label: "Save in folder", input: newInput("", false)}},
		submit: func(m *model, v []string) tea.Cmd {
			dir := cleanPath(v[0])
			return m.start("Reading the board…", task(func(context.Context) (string, error) {
				b, err := m.liveBoard(id)
				if err != nil {
					return "", err
				}
				path, note, err := saveBackup(b, dir)
				return "Saved " + path + note, err
			}))
		}}
	f.fields[0].input.Width = 60
	f.fields[0].input.SetValue(filepath.Join(home, "Documents"))
	return m.openForm(f)
}

func readBackup(path string) (*backup.File, []byte, error) {
	raw, err := os.ReadFile(cleanPath(path))
	if err != nil {
		return nil, nil, err
	}
	return backup.Parse(raw)
}

func (m *model) restoreFull(id string) tea.Cmd {
	f := &form{title: "Restore a backup to " + short(id), note: "Everything on the board is replaced. Afterwards it opens with the passphrase that was in use when the backup was made.",
		fields: []field{{label: "Backup file", input: newInput("path to the .espcrypt file", false)}},
		submit: func(m *model, v []string) tea.Cmd {
			bf, data, err := readBackup(v[0])
			if err != nil {
				m.notify(err.Error(), false)
				return nil
			}
			return m.ask(&confirm{title: "Replace everything on " + short(id) + "?", danger: true, word: "RESTORE",
				message: fmt.Sprintf("The backup of %s %s from %s replaces all keyfiles, SSH keys, passkeys and codes on the board. Vaults that use the board are closed first.", bf.Chip, short(bf.DeviceID), bf.Created),
				yes: func(m *model) tea.Cmd {
					return m.start("Restoring…", task(func(ctx context.Context) (string, error) {
						b, err := m.liveBoard(id)
						if err != nil {
							return "", err
						}
						msg, rest, err := restoreAll(ctx, m.s.vm, b, bf, data)
						if err != nil {
							return "", err
						}
						id := b.st.DeviceID
						m.s.mu.Lock()
						delete(m.s.pins, id)
						m.s.mu.Unlock()
						m.s.setPending(id, rest.passkeys, rest.slots, rest.passwords, rest.passwordBytes)
						if b.st.Unlocked {
							if n := m.s.applyPending(id); n != "" {
								msg += " " + n + "."
							}
						} else if !rest.empty() {
							msg += " The passkeys and codes follow once you unlock it here."
						}
						m.s.logf("info", "Backup from %s (%s) restored to %s", bf.Created, bf.Chip, b.label())
						return msg, nil
					}))
				}})
		}}
	f.fields[0].input.Width = 60
	return m.openForm(f)
}

func (m *model) restorePart(id string) tea.Cmd {
	f := &form{title: "Restore part of a backup", note: "First the backup's passphrase: the one in use when it was made (empty if it had none).",
		fields: []field{{label: "Backup file", input: newInput("path to the .espcrypt file", false)},
			{label: "Backup passphrase", input: newInput("", true)}},
		submit: func(m *model, v []string) tea.Cmd {
			bf, sealed, err := readBackup(v[0])
			if err != nil {
				m.notify(err.Error(), false)
				return nil
			}
			pass := v[1]
			return m.start("Opening the backup…", func() tea.Msg {
				opened, entries, err := backup.Decrypt(bf, sealed, pass)
				if err != nil {
					return doneMsg{Err: err}
				}
				return doneMsg{After: func(m *model) tea.Cmd { return m.chooseEntries(id, opened, entries) }}
			})
		}}
	f.fields[0].input.Width = 60
	return m.openForm(f)
}

func (m *model) chooseEntries(id string, o *backup.Opened, entries []backup.Entry) tea.Cmd {
	var fields []field
	for _, e := range entries {
		fields = append(fields, field{label: fmt.Sprintf("%s · %s · %d bytes", e.Label, e.Kind, e.Bytes), options: []string{"yes", "no"}})
	}
	if o.File.Passkeys != "" {
		fields = append(fields, field{label: "Passkeys", options: []string{"yes", "no"}})
	}
	if o.File.Slots != "" {
		fields = append(fields, field{label: fmt.Sprintf("%d codes and passwords", o.File.SlotCount), options: []string{"yes", "no"}})
	}
	fields = append(fields, field{label: "The board's own passphrase (or a new one if it has none)", input: newInput("", true)})
	return m.openForm(&form{title: fmt.Sprintf("Restore to %s: choose (←→)", short(id)),
		note:   "The board keeps its own passphrase; the chosen entries are sealed with it. Everything else on the board is replaced.",
		fields: fields,
		submit: func(m *model, v []string) tea.Cmd {
			var picked []int
			for i := range entries {
				if v[i] == "yes" {
					picked = append(picked, i)
				}
			}
			k := len(entries)
			passkeys, slotsToo := false, false
			if o.File.Passkeys != "" {
				passkeys = v[k] == "yes"
				k++
			}
			if o.File.Slots != "" {
				slotsToo = v[k] == "yes"
			}
			target := v[len(v)-1]
			return m.start("Restoring…", task(func(ctx context.Context) (string, error) {
				defer o.Wipe()
				b, err := m.liveBoard(id)
				if err != nil {
					return "", err
				}
				msg, err := restoreSome(ctx, m.s.vm, b, o, picked, passkeys, slotsToo, target)
				if err == nil && b.st.Unlocked {
					m.s.remember(b.st.DeviceID, target, false)
				}
				return msg, err
			}))
		}})
}

// ---- firmware ----

func (m *model) firmwareRows() []row {
	var r []row
	for _, p := range boardPorts(m.snap.Ports) {
		p := p
		what := p.Product
		for _, b := range m.snap.Boards {
			if b.Port == p.Name {
				what = b.label() + " · " + firmware.DisplayName(firmware.Of(b.St)) + " " + b.St.Version
			}
		}
		if what == "" {
			what = p.Kind
		}
		r = append(r, row{label: "Install on " + p.Name, detail: what + " · i chip info", style: sAccent,
			enter: func(m *model) tea.Cmd { return m.flashForm(p.Name) },
			keys:  map[string]func(m *model) tea.Cmd{"i": func(m *model) tea.Cmd { return m.chipInfo(p.Name) }}})
	}
	if len(r) == 0 {
		r = append(r, row{label: "No ESP32 on USB", detail: "plug the board in; hold BOOT while plugging in if it does not show", style: sDim})
	}
	r = append(r, row{label: "Firmware releases", detail: "list the signed firmware that can be installed (downloads it once)", enter: func(m *model) tea.Cmd {
		return m.start("Checking the firmware releases…", func() tea.Msg {
			list, err := firmware.List()
			if err != nil {
				return doneMsg{Err: err}
			}
			var lines []string
			for _, rel := range list {
				ok := ""
				if !rel.Bootable {
					ok = "  (not bootable, skipped)"
				}
				lines = append(lines, fmt.Sprintf("%-14s %-9s %-10s %s%s", firmware.DisplayName(rel.Firmware), rel.Chip, rel.Version, rel.Built, ok))
			}
			body := strings.Join(lines, "\n")
			if err := firmware.LastError(); err != nil {
				body += "\n\nCould not check for a newer release: " + err.Error()
			}
			title := "Firmware release"
			if len(list) > 0 {
				title += " " + list[0].Release
			}
			return doneMsg{After: func(m *model) tea.Cmd { m.info = &infoBox{title: title, body: body}; return nil }}
		})
	}})
	return r
}

func (m *model) chipInfo(port string) tea.Cmd {
	return m.start("Reading the chip (it restarts)…", func() tea.Msg {
		m.s.pause(port)
		defer m.s.resume(port)
		body, err := chipInfo(port, esp.ResetAuto)
		if err != nil {
			return doneMsg{Err: err}
		}
		return doneMsg{Refresh: true, After: func(m *model) tea.Cmd { m.info = &infoBox{title: "Chip on " + port, body: body}; return nil }}
	})
}

func (m *model) flashForm(port string) tea.Cmd {
	chip := ""
	for _, b := range m.snap.Boards {
		if b.Port == port {
			chip = b.St.Chip
		}
	}
	kinds := map[string]string{"best for the chip": "", "Full · S3": firmware.VaultKey, "Lite · C3, C6": firmware.Vault, "file": ""}
	var resets []string
	for _, r := range resetModes {
		resets = append(resets, r.label)
	}
	f := &form{title: "Install firmware on " + port,
		note: "Full: espcrypt with passkeys and codes, for the ESP32-S3. Lite: espcrypt lite, for the ESP32-C3 and C6.",
		fields: []field{
			{label: "Firmware", options: []string{"best for the chip", "Full · S3", "Lite · C3, C6", "file"}},
			{label: "Factory image (.bin)", input: newInput("path to a signed factory image", false), showIf: func(f *form) bool { return f.value(0) == "file" }},
			{label: "Keep the data on the board", options: []string{"yes", "no"}},
			{label: "Passkeys wait for a BOOT press", options: []string{"yes", "no"}, showIf: func(f *form) bool {
				return f.value(2) == "no" && (f.value(0) == "Full · S3" || (f.value(0) == "best for the chip" && (chip == "" || chip == "ESP32-S3")))
			}},
			{label: "Speed", options: []string{"460800", "921600", "115200"}},
			{label: "Connect", options: resets},
		},
		submit: func(m *model, v []string) tea.Cmd {
			j := flashJob{port: port, fw: kinds[v[0]], keep: v[2] == "yes", noTouch: v[3] == "no", baud: atoi(v[4])}
			for _, r := range resetModes {
				if r.label == v[5] {
					j.mode = r.mode
				}
			}
			if v[0] == "file" {
				var err error
				if j.image, err = os.ReadFile(cleanPath(v[1])); err != nil {
					m.notify(err.Error(), false)
					return nil
				}
			}
			msg := "The board is erased and gets new firmware. Everything on it (keyfiles, SSH keys, passkeys, codes) is lost."
			word := "ERASE"
			if j.keep {
				msg, word = "The firmware is reinstalled; keyfiles, SSH keys, passkeys and codes are kept.", ""
			}
			return m.ask(&confirm{title: "Install on " + port + "?", danger: !j.keep, word: word, message: msg + " Vaults that use the board are closed first.",
				yes: func(m *model) tea.Cmd {
					return m.start("Connecting to the ROM bootloader…", task(func(ctx context.Context) (string, error) { return m.s.flash(ctx, j) }))
				}})
		}}
	f.fields[1].input.Width = 60
	return m.openForm(f)
}

// flash closes the board on the port of j and installs the firmware.
func (s *session) flash(ctx context.Context, j flashJob) (string, error) {
	for _, b := range s.list() {
		if b.port == j.port {
			if err := closeVaultsOf(ctx, s.vm, b); err != nil {
				return "", err
			}
		}
	}
	s.pause(j.port)
	defer s.resume(j.port)
	return j.flash(func(line string) { s.logf("info", "[ESP32] %s", line) })
}

// updateBoard installs a signed OTA update: the latest release, or a file.
func (m *model) updateBoard(id string) tea.Cmd {
	f := &form{title: "Update firmware of " + short(id), note: "A signed update keeps everything on the board. Vaults that use it are closed first.",
		fields: []field{{label: "Update", options: []string{"latest release", "file"}},
			{label: "OTA image (.bin)", input: newInput("path to a signed OTA image", false), showIf: func(f *form) bool { return f.value(0) == "file" }}},
		submit: func(m *model, v []string) tea.Cmd {
			var data []byte
			if v[0] == "file" {
				var err error
				if data, err = os.ReadFile(cleanPath(v[1])); err != nil {
					m.notify(err.Error(), false)
					return nil
				}
			}
			return m.start("Getting the update…", task(func(ctx context.Context) (string, error) {
				b, err := m.liveBoard(id)
				if err != nil {
					return "", err
				}
				return updateFirmware(ctx, m.s.vm, b, data)
			}))
		}}
	f.fields[1].input.Width = 60
	return m.openForm(f)
}

// ---- settings & updates ----

func (m *model) settingsRows() []row {
	var r []row
	r = append(r, m.updateRows()...)
	for _, st := range appSettings {
		st := st
		on := st.on(m.snap.Settings)
		r = append(r, row{label: st.label, detail: onWord(on), enter: func(m *model) tea.Cmd {
			if m.appBlocks() {
				return nil
			}
			if err := st.set(!on); err != nil {
				m.notify(err.Error(), false)
				return nil
			}
			return refreshCmd(m.s, false)
		}})
	}
	r = append(r, row{label: "Lock when nobody used the computer for", detail: lockAfterText(lockAfter(m.snap.Settings)), enter: func(m *model) tea.Cmd {
		if m.appBlocks() {
			return nil
		}
		f := &form{title: "Lock when nobody used the computer", note: "Empty: never.", fields: []field{{label: "Minutes", input: newInput("never", false)}},
			submit: func(m *model, v []string) tea.Cmd {
				if err := setLockAfter(v[0]); err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				m.notify("Saved", true)
				return refreshCmd(m.s, false)
			}}
		if n := lockAfter(m.snap.Settings); n > 0 {
			f.fields[0].input.SetValue(strconv.Itoa(n))
		}
		return m.openForm(f)
	}})
	r = append(r, m.backupSettingRows()...)
	var mb string
	_ = json.Unmarshal(m.snap.Settings["mountBase"], &mb)
	r = append(r, row{label: "Where vaults open", detail: mountFolder(m.snap.Settings), enter: func(m *model) tea.Cmd {
		if m.appBlocks() {
			return nil
		}
		f := &form{title: "Folder where vaults open", note: "Empty: the default.", fields: []field{{label: "Folder", input: newInput(vault.DefaultDir(), false)}},
			submit: func(m *model, v []string) tea.Cmd {
				p := cleanPath(v[0])
				if err := setAppSetting("mountBase", p); err != nil {
					m.notify(err.Error(), false)
					return nil
				}
				m.notify("Saved", true)
				return refreshCmd(m.s, false)
			}}
		f.fields[0].input.Width = 60
		f.fields[0].input.SetValue(mb)
		return m.openForm(f)
	}})
	if m.snap.AppRunning {
		r = append(r, row{label: "The espcrypt app is running", detail: "quit it to change these settings here", style: sWarn})
	}
	return r
}

const updateRepo = "espcrypt/manager"

type releaseInfo struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		API  string `json:"url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

func latestRelease(ctx context.Context) (*releaseInfo, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/"+updateRepo+"/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "espcrypt-cli")
	if t := os.Getenv("GITHUB_TOKEN"); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach GitHub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %s (a private repository needs GITHUB_TOKEN)", resp.Status)
	}
	var rel releaseInfo
	return &rel, json.NewDecoder(resp.Body).Decode(&rel)
}

func download(ctx context.Context, url, apiURL string, size int64, what string) ([]byte, error) {
	if os.Getenv("GITHUB_TOKEN") != "" && apiURL != "" {
		url = apiURL
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("User-Agent", "espcrypt-cli")
	if t := os.Getenv("GITHUB_TOKEN"); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
		req.Header.Set("Accept", "application/octet-stream")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download failed: %s", resp.Status)
	}
	if size <= 0 {
		size = resp.ContentLength
	}
	var buf bytes.Buffer
	chunk := make([]byte, 256*1024)
	for {
		n, rerr := resp.Body.Read(chunk)
		buf.Write(chunk[:n])
		report("Downloading "+what+"…", buf.Len(), int(size))
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
		if buf.Len() > 300<<20 {
			return nil, errors.New("download too large")
		}
	}
	return buf.Bytes(), nil
}

// cliAsset is the release file with this command for this computer.
func cliAsset() string {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "darwin/arm64", "darwin/amd64":
		return "-macOS-universal.tar.gz"
	case "linux/amd64":
		return "-linux-x64.tar.gz"
	case "linux/arm64":
		return "-linux-arm64.tar.gz"
	case "linux/arm":
		return "-linux-armv7.tar.gz"
	case "windows/amd64":
		return "-windows-x64.zip"
	case "windows/arm64":
		return "-windows-arm64.zip"
	}
	return ""
}

func extractBinary(archive []byte, name string) ([]byte, error) {
	if strings.HasSuffix(name, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == "espcrypt.exe" {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, 200<<20))
			}
		}
		return nil, errors.New("the archive has no espcrypt.exe")
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, errors.New("the archive has no espcrypt")
		}
		if filepath.Base(h.Name) == "espcrypt" && h.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(tr, 200<<20))
		}
	}
}

// replaceSelf puts the new binary where this one is: next to it first, then
// renamed over it (on Windows the running file is moved aside first).
func replaceSelf(bin []byte) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	tmp := exe + ".new"
	if err := os.WriteFile(tmp, bin, 0o755); err != nil {
		return "", fmt.Errorf("cannot write next to %s (%v): run the update script, or this again with sudo", exe, err)
	}
	if out, err := exec.Command(tmp, "version").Output(); err != nil || !strings.HasPrefix(string(out), "espcrypt") {
		os.Remove(tmp)
		return "", errors.New("the downloaded espcrypt does not run on this computer")
	}
	if runtime.GOOS == "darwin" {
		_ = exec.Command("xattr", "-c", tmp).Run()
	}
	if runtime.GOOS == "windows" {
		old := exe + ".old"
		_ = os.Remove(old)
		if err := os.Rename(exe, old); err != nil {
			os.Remove(tmp)
			return "", err
		}
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return exe, nil
}

func (m *model) updateRows() []row {
	return []row{
		{label: "Update this command", detail: "espcrypt " + version + ": download the latest release and replace it", style: sAccent, enter: func(m *model) tea.Cmd {
			return m.start("Checking for updates…", task(updateSelf))
		}},
		{label: "Update the app", detail: "download the latest espcrypt app and install it (it restarts)", style: sAccent, enter: func(m *model) tea.Cmd {
			return m.ask(&confirm{title: "Update the espcrypt app?", message: "The app quits (it closes the vaults it opened), is replaced by the latest release and starts again.",
				yes: func(m *model) tea.Cmd { return m.start("Checking for updates…", task(updateApp)) }})
		}},
	}
}

// updateSelf replaces this program with the latest release.
func updateSelf(ctx context.Context) (string, error) {
	rel, err := latestRelease(ctx)
	if err != nil {
		return "", err
	}
	latest := strings.TrimPrefix(rel.Tag, "v")
	if version != "dev" && !firmware.Newer(latest, version) {
		return "espcrypt " + version + " is up to date", nil
	}
	suffix := cliAsset()
	for _, as := range rel.Assets {
		if suffix == "" || !strings.HasPrefix(as.Name, "espcrypt-cli-") || !strings.HasSuffix(as.Name, suffix) {
			continue
		}
		archive, err := download(ctx, as.URL, as.API, as.Size, "espcrypt "+latest)
		if err != nil {
			return "", err
		}
		bin, err := extractBinary(archive, as.Name)
		if err != nil {
			return "", err
		}
		path, err := replaceSelf(bin)
		if err != nil {
			return "", err
		}
		renewFileTypes(path)
		return "espcrypt " + latest + " installed in " + path + "; start it again to use it", nil
	}
	return "", fmt.Errorf("release %s has no espcrypt for this computer", rel.Tag)
}

func appBundle() string {
	home, _ := os.UserHomeDir()
	for _, p := range []string{"/Applications/espcrypt.app", filepath.Join(home, "Applications/espcrypt.app"), "/Applications/ESP Crypt.app"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func updateApp(ctx context.Context) (string, error) {
	rel, err := latestRelease(ctx)
	if err != nil {
		return "", err
	}
	var suffix string
	switch runtime.GOOS {
	case "darwin":
		suffix = "-macOS-universal.zip"
	case "windows":
		suffix = "-windows-x64-setup.exe"
	default:
		return "", errors.New("the app updates itself on macOS and Windows; on Linux run the install script again")
	}
	for _, as := range rel.Assets {
		if !strings.HasSuffix(as.Name, suffix) || strings.HasPrefix(as.Name, "espcrypt-cli-") {
			continue
		}
		data, err := download(ctx, as.URL, as.API, as.Size, as.Name)
		if err != nil {
			return "", err
		}
		dir, err := os.MkdirTemp("", "espcrypt-update-")
		if err != nil {
			return "", err
		}
		file := filepath.Join(dir, as.Name)
		if err := os.WriteFile(file, data, 0o700); err != nil {
			return "", err
		}
		if runtime.GOOS == "windows" {
			// The installer closes the app, after its open vaults are saved.
			if out, err := exec.Command(file, "/S").CombinedOutput(); err != nil {
				return "", fmt.Errorf("the installer failed: %v %s", err, out)
			}
			return "espcrypt app " + rel.Tag + " installed", nil
		}
		if out, err := exec.Command("ditto", "-x", "-k", file, dir).CombinedOutput(); err != nil {
			return "", fmt.Errorf("unpacking the update failed: %v %s", err, out)
		}
		newApp := ""
		for _, name := range []string{"espcrypt.app", "ESP Crypt.app"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				newApp = filepath.Join(dir, name)
			}
		}
		if newApp == "" {
			return "", errors.New("the update does not contain the espcrypt app")
		}
		bundle := appBundle()
		if bundle == "" {
			bundle = "/Applications/espcrypt.app"
		}
		_ = exec.Command("pkill", "-f", "/espcrypt.app/Contents/MacOS/").Run()
		_ = exec.Command("pkill", "-f", "/ESP Crypt.app/Contents/MacOS/").Run()
		time.Sleep(time.Second)
		dest := filepath.Join(filepath.Dir(bundle), "espcrypt.app")
		if err := os.RemoveAll(bundle); err != nil {
			return "", fmt.Errorf("cannot replace %s: %w", bundle, err)
		}
		if out, err := exec.Command("ditto", newApp, dest).CombinedOutput(); err != nil {
			return "", fmt.Errorf("installing failed: %v %s", err, out)
		}
		_ = exec.Command("xattr", "-dr", "com.apple.quarantine", dest).Run()
		_ = exec.Command("open", dest).Start()
		os.RemoveAll(dir)
		return "espcrypt app " + rel.Tag + " installed in " + dest, nil
	}
	return "", fmt.Errorf("release %s has no app for this computer", rel.Tag)
}
