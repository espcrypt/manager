package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"espcrypt/internal/esp"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
)

// session holds the boards the TUI has open. It scans the USB ports on every
// refresh: boards that were unplugged are closed, new ones are opened.
type session struct {
	scanMu sync.Mutex
	mu     sync.Mutex
	boards []*board
	busy   []string
	vm     *vault.Manager
	logs   []string

	keys map[string][]sshEntry
	kfs  map[string][]*espcrypt.DataObject
}

type sshEntry struct {
	Board string
	Key   espcrypt.SSHKey
	Line  string
}

type kfEntry struct {
	Board string
	Obj   *espcrypt.DataObject
}

func newSession() *session {
	s := &session{keys: map[string][]sshEntry{}, kfs: map[string][]*espcrypt.DataObject{}}
	s.vm = vault.NewManager(s.pick)
	s.vm.Devices = func() []vault.KeyStore {
		var out []vault.KeyStore
		for _, b := range s.list() {
			out = append(out, b.dev)
		}
		return out
	}
	s.vm.Log = func(level, f string, a ...any) { s.logf(level, f, a...) }
	return s
}

func (s *session) list() []*board {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*board(nil), s.boards...)
}

// pick is the board vault operations use when they don't name one: the only
// board, or else the only unlocked one.
func (s *session) pick() (vault.KeyStore, error) {
	bs := s.list()
	switch len(bs) {
	case 0:
		return nil, errors.New("no espvault on USB")
	case 1:
		return bs[0].dev, nil
	}
	var unlocked []*board
	for _, b := range bs {
		if b.st.Unlocked {
			unlocked = append(unlocked, b)
		}
	}
	if len(unlocked) == 1 {
		return unlocked[0].dev, nil
	}
	return nil, errors.New("several boards connected: unlock only the one to use, or unplug the others")
}

func (s *session) board(id string) *board {
	for _, b := range s.list() {
		if b.st.DeviceID == id {
			return b
		}
	}
	return nil
}

func (s *session) logf(level, format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := fmt.Sprintf("%s %-5s %s", time.Now().Format("15:04:05"), strings.ToUpper(level), fmt.Sprintf(format, args...))
	s.logs = append(s.logs, line)
	if len(s.logs) > 500 {
		s.logs = s.logs[len(s.logs)-500:]
	}
}

func (s *session) logLines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.logs...)
}

func (s *session) scan() {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	ports, _ := esp.ListPorts()
	present := map[string]bool{}
	for _, p := range ports {
		if p.USBJTAG || p.Vault {
			present[p.Name] = true
		}
	}
	var keep []*board
	have := map[string]bool{}
	for _, b := range s.list() {
		if !present[b.port] {
			b.dev.Close()
			s.logf("warn", "%s unplugged", b.label())
			continue
		}
		st, err := b.dev.CachedStatus(2 * time.Second)
		if err != nil {
			b.dev.Close()
			s.logf("warn", "%s stopped answering: %v", b.label(), err)
			continue
		}
		b.st = st
		keep = append(keep, b)
		have[b.port] = true
	}
	var busy []string
	for _, p := range ports {
		if !present[p.Name] || have[p.Name] {
			continue
		}
		d := &espcrypt.Device{Port: p.Name}
		st, err := d.Status()
		if err != nil {
			d.Close()
			if strings.Contains(err.Error(), "in use") {
				busy = append(busy, p.Name)
			}
			continue
		}
		if !espcrypt.SupportedChip(st.Chip) {
			d.Close()
			continue
		}
		b := &board{port: p.Name, dev: d, st: st}
		keep = append(keep, b)
		s.logf("info", "Connected to %s on %s", b.label(), p.Name)
	}
	sort.Slice(keep, func(i, j int) bool { return keep[i].st.DeviceID < keep[j].st.DeviceID })
	s.mu.Lock()
	s.boards, s.busy = keep, busy
	s.mu.Unlock()
}

func (s *session) close() {
	for _, b := range s.list() {
		b.dev.Close()
	}
}

type boardView struct {
	Port string
	St   espcrypt.DeviceStatus
}

func (b boardView) label() string { return b.St.Chip + " · " + short(b.St.DeviceID) }

func short(id string) string {
	if len(id) > 6 {
		return id[len(id)-6:]
	}
	return id
}

type snapshot struct {
	Boards   []boardView
	Busy     []string
	VC       veracrypt.Info
	Vaults   []vault.View
	Keys     []sshEntry
	Keyfiles []kfEntry
}

func (s snapshot) boardFor(serial string) *boardView {
	for i, b := range s.Boards {
		if serial != "" && (strings.HasSuffix(serial, b.St.DeviceID) || strings.Contains(serial, b.St.DeviceID)) {
			return &s.Boards[i]
		}
	}
	return nil
}

// snapshot reads everything the pages show. With full it also lists the SSH
// keys and keyfiles of the unlocked boards; otherwise it reuses the last list.
func (s *session) snapshot(full bool) snapshot {
	s.scan()
	snap := snapshot{VC: veracrypt.Detect()}
	bs := s.list()
	unlocked := map[string]bool{}
	for _, b := range bs {
		snap.Boards = append(snap.Boards, boardView{Port: b.port, St: b.st})
		if b.st.Unlocked {
			unlocked[b.st.DeviceID] = true
		}
	}
	s.mu.Lock()
	snap.Busy = append([]string(nil), s.busy...)
	s.mu.Unlock()
	if full {
		for _, b := range bs {
			if !b.st.Unlocked {
				continue
			}
			var entries []sshEntry
			if keys, err := b.dev.ListSSHKeys(); err == nil {
				for _, k := range keys {
					line, _ := espcrypt.AuthorizedKey(k)
					entries = append(entries, sshEntry{Board: b.st.DeviceID, Key: k, Line: line})
				}
			}
			objs, _ := b.dev.ListDataObjects()
			s.mu.Lock()
			s.keys[b.st.DeviceID], s.kfs[b.st.DeviceID] = entries, objs
			s.mu.Unlock()
		}
	}
	s.mu.Lock()
	for _, b := range bs {
		if !unlocked[b.st.DeviceID] {
			continue
		}
		snap.Keys = append(snap.Keys, s.keys[b.st.DeviceID]...)
		for _, o := range s.kfs[b.st.DeviceID] {
			snap.Keyfiles = append(snap.Keyfiles, kfEntry{Board: b.st.DeviceID, Obj: o})
		}
	}
	s.mu.Unlock()
	snap.Vaults = s.vm.List()
	return snap
}

type progressMsg struct {
	Text        string
	Done, Total int
}

type doneMsg struct {
	OK      string
	Err     error
	After   func(m *model) tea.Cmd
	Refresh bool
}

type snapMsg snapshot

var program *tea.Program

func report(text string, done, total int) {
	if program != nil {
		program.Send(progressMsg{Text: text, Done: done, Total: total})
	}
}

func task(fn func(ctx context.Context) (string, error)) tea.Cmd {
	return func() tea.Msg {
		ok, err := fn(context.Background())
		return doneMsg{OK: ok, Err: err, Refresh: true}
	}
}

func refreshCmd(s *session, full bool) tea.Cmd {
	return func() tea.Msg { return snapMsg(s.snapshot(full)) }
}

func openPath(p string) {
	if p == "" {
		return
	}
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", p).Start()
	case "windows":
		if len(p) <= 3 {
			p = p[:1] + `:\`
		}
		_ = exec.Command("explorer.exe", p).Start()
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return
		}
		_ = exec.Command("xdg-open", p).Start()
	}
}

func copyToClipboard(s string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbcopy")
	case "windows":
		cmd = exec.Command("clip")
	default:
		if _, err := exec.LookPath("wl-copy"); err == nil && os.Getenv("WAYLAND_DISPLAY") != "" {
			cmd = exec.Command("wl-copy")
		} else {
			cmd = exec.Command("xclip", "-selection", "clipboard")
		}
	}
	cmd.Stdin = strings.NewReader(s)
	return cmd.Run()
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d B", n)
}

func cleanPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, `"'`)
	p = strings.ReplaceAll(p, `\ `, " ")
	if strings.HasPrefix(p, "~") {
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, p[1:])
	}
	return p
}
