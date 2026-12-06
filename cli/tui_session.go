package main

import (
	"context"
	"encoding/json"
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
	"espcrypt/internal/passkey"
	"espcrypt/internal/slots"
	"espcrypt/internal/sshagent"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
)

// session holds the boards the TUI has open: on USB, and paired boards over
// Wi-Fi or Bluetooth. Every refresh checks them; boards that are gone are
// closed and new ones opened.
type session struct {
	scanMu sync.Mutex
	mu     sync.Mutex
	boards []*board
	busy   []string
	vm     *vault.Manager
	logs   []string

	// ble: look for paired boards over Bluetooth too (the user turns it on).
	ble         bool
	lastRemote  time.Time
	forceRemote bool
	// reaching: a search over the air is running in the background.
	reaching bool
	// searchWiFi, searchBLE, connecting: what that search does right now,
	// for the header; waiting: paired boards it looks for.
	searchWiFi, searchBLE bool
	connecting            string
	waiting               int
	// missing: paired boards already reported as not found over the air.
	missing map[string]bool
	// firstScan is closed once the first USB scan is done.
	firstScan chan struct{}
	firstOnce sync.Once

	keys     map[string][]sshEntry
	kfs      map[string][]*espcrypt.DataObject
	slots    map[string][]slots.Slot
	slotErr  map[string]string
	passkeys []pkView

	// paused: ports the TUI leaves alone while it flashes them.
	paused map[string]bool
	// pending: passkeys and slots of a restored backup, put back once the
	// board is unlocked.
	pendingPK    map[string]string
	pendingSlots map[string]string

	agent *sshagent.Server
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

type slotRow struct {
	Board string
	Slot  slots.Slot
}

// pkView is a security key: a standalone passkey board, or an espvault with
// passkeys built in.
type pkView struct {
	Port   string
	Board  string
	Status passkey.Status
	Creds  []passkey.Credential
	Err    string
}

func newSession() *session {
	s := &session{keys: map[string][]sshEntry{}, kfs: map[string][]*espcrypt.DataObject{},
		slots: map[string][]slots.Slot{}, slotErr: map[string]string{},
		paused: map[string]bool{}, pendingPK: map[string]string{}, pendingSlots: map[string]string{}}
	s.firstScan = make(chan struct{})
	if st := loadCLIStore(); st.BLE == nil || *st.BLE {
		s.ble = true
	}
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
		return nil, errors.New("no espvault on USB or over Wi-Fi")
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

func remote(b *board) bool { return b.dev.Link != nil }

func (s *session) setBLE(on bool) {
	s.mu.Lock()
	s.ble, s.forceRemote = on, true
	s.mu.Unlock()
	st := loadCLIStore()
	st.BLE = &on
	_ = st.save()
}

func (s *session) bleOn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ble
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
	havePort, haveID := map[string]bool{}, map[string]bool{}
	for _, b := range s.list() {
		if remote(b) {
			continue
		}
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
		havePort[b.port], haveID[strings.ToUpper(st.DeviceID)] = true, true
	}
	var busy []string
	for _, p := range ports {
		s.mu.Lock()
		paused := s.paused[p.Name]
		s.mu.Unlock()
		if !present[p.Name] || havePort[p.Name] || paused {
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
		haveID[strings.ToUpper(st.DeviceID)] = true
		s.logf("info", "Connected to %s on %s", b.label(), p.Name)
	}
	// Boards over the air: kept while they answer, dropped once on USB.
	for _, b := range s.list() {
		if !remote(b) {
			continue
		}
		if haveID[strings.ToUpper(b.st.DeviceID)] {
			b.dev.Close()
			continue
		}
		st, err := b.dev.CachedStatus(20 * time.Second)
		if err != nil {
			b.dev.Close()
			s.logf("warn", "Lost %s (%s): %v", b.label(), b.port, err)
			continue
		}
		b.st = st
		keep = append(keep, b)
		haveID[strings.ToUpper(st.DeviceID)] = true
	}
	s.mu.Lock()
	due := !s.reaching && (s.forceRemote || time.Since(s.lastRemote) >= remoteEvery)
	if due {
		s.lastRemote, s.forceRemote, s.reaching = time.Now(), false, true
	}
	ble := s.ble
	s.boards, s.busy = keep, busy
	s.mu.Unlock()
	// Finding boards over the air takes seconds (a Bluetooth connection alone
	// about two): never while the screen waits for this scan.
	s.firstOnce.Do(func() { close(s.firstScan) })
	if due {
		go s.reach(ble)
	}
}

// remoteEvery: how often the TUI looks for paired boards that are not
// connected, over Wi-Fi and Bluetooth. The first search starts with the TUI.
const remoteEvery = 15 * time.Second

// remoteFound tells the TUI that boards were reached over the air.
type remoteFound struct{}

// reach connects the paired boards that are not connected yet and adds them.
func (s *session) reach(ble bool) {
	found := s.reachRemote(ble)
	s.scanMu.Lock()
	s.mu.Lock()
	for _, b := range found {
		dup := false
		for _, o := range s.boards {
			if strings.EqualFold(o.st.DeviceID, b.st.DeviceID) {
				dup = true
			}
		}
		if dup {
			b.dev.Close()
			continue
		}
		s.boards = append(s.boards, b)
	}
	sort.Slice(s.boards, func(i, j int) bool { return s.boards[i].st.DeviceID < s.boards[j].st.DeviceID })
	s.reaching = false
	s.mu.Unlock()
	s.scanMu.Unlock()
	if len(found) > 0 && program != nil {
		program.Send(remoteFound{})
	}
}

// notNearby logs once that a paired board does not advertise over Bluetooth.
func (s *session) notNearby(id string) {
	s.mu.Lock()
	first := !s.missing[id]
	if s.missing == nil {
		s.missing = map[string]bool{}
	}
	s.missing[id] = true
	s.mu.Unlock()
	if first {
		s.logf("info", "%s is not on Wi-Fi and not advertising over Bluetooth (off, out of range, or connected to another app); looking again every %s", short(id), remoteEvery)
	}
}

// startReach begins the first search over the air when the TUI opens,
// alongside the first USB scan instead of after it.
func (s *session) startReach() {
	s.mu.Lock()
	if s.reaching {
		s.mu.Unlock()
		return
	}
	s.reaching, s.lastRemote = true, time.Now()
	ble := s.ble
	s.mu.Unlock()
	go s.reach(ble)
}

// reachNow searches over the air at once and waits for it.
func (s *session) reachNow() {
	for {
		s.mu.Lock()
		busy := s.reaching
		if !busy {
			s.reaching, s.lastRemote = true, time.Now()
		}
		ble := s.ble
		s.mu.Unlock()
		if !busy {
			s.reach(ble)
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// setSearch changes the search state under the lock and redraws the header.
func (s *session) setSearch(f func()) {
	s.mu.Lock()
	f()
	s.mu.Unlock()
	if program != nil {
		program.Send(searchChanged{})
	}
}

// searchChanged redraws the header when the search over the air changes.
type searchChanged struct{}

// searchState: what the header shows about the search over the air.
type searchState struct {
	WiFi, BLE  bool
	Connecting string
	Waiting    int
	Next       time.Time
}

func (s *session) search() searchState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return searchState{WiFi: s.searchWiFi, BLE: s.searchBLE, Connecting: s.connecting, Waiting: s.waiting, Next: s.lastRemote.Add(remoteEvery)}
}

// connectedIDs: the boards the TUI has open, by device ID.
func (s *session) connectedIDs() map[string]bool {
	have := map[string]bool{}
	for _, b := range s.list() {
		have[strings.ToUpper(b.st.DeviceID)] = true
	}
	return have
}

// reachRemote connects the paired boards that are not connected yet: over
// Wi-Fi where they answer, and over Bluetooth where they advertise nearby.
// It looks on both at once, and only then (after the first USB scan) decides
// which boards to connect, so a board on USB is not reached a second time.
func (s *session) reachRemote(ble bool) []*board {
	pairs := knownPairings()
	missing := 0
	have0 := s.connectedIDs()
	for id := range pairs {
		if !have0[id] {
			missing++
		}
	}
	s.setSearch(func() { s.waiting = missing })
	if missing == 0 {
		return nil
	}
	s.setSearch(func() { s.searchWiFi, s.searchBLE = true, ble })
	defer s.setSearch(func() { s.searchWiFi, s.searchBLE, s.connecting = false, false, "" })
	found := map[string]espcrypt.WiFiBoard{}
	nearby := map[string]bool{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer s.setSearch(func() { s.searchWiFi = false })
		if list, err := espcrypt.DiscoverWiFi(1500 * time.Millisecond); err == nil {
			for _, wb := range list {
				found[strings.ToUpper(wb.ID)] = wb
			}
		}
	}()
	if ble {
		// One scan shows which boards have Bluetooth on: the app's "ble"
		// flag is missing for pairings made before it existed.
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.setSearch(func() { s.searchBLE = false })
			list, err := espcrypt.DiscoverBLE(3 * time.Second)
			if err != nil {
				s.logf("warn", "Bluetooth: %v", err)
				return
			}
			for _, b := range list {
				nearby[strings.ToUpper(b.ID)] = true
			}
		}()
	}
	wg.Wait()
	<-s.firstScan
	have := s.connectedIDs()
	var out []*board
	for id, p := range pairs {
		if have[id] {
			continue
		}
		s.setSearch(func() { s.connecting = short(id) })
		if wb, ok := found[id]; ok {
			if b, err := connectWiFi(p.pairing, wb.IP, wb.Host); err == nil {
				s.logf("info", "Connected to %s over Wi-Fi (%s)", b.label(), wb.IP)
				out = append(out, b)
				continue
			} else {
				s.logf("warn", "%s answers on Wi-Fi but did not connect: %v", short(id), err)
			}
		}
		if !ble {
			continue
		}
		if !nearby[id] {
			s.notNearby(id)
			continue
		}
		s.mu.Lock()
		delete(s.missing, id)
		s.mu.Unlock()
		start := time.Now()
		d := &espcrypt.Device{Link: &espcrypt.BLEDialer{Pairing: p.Pairing}}
		st, err := d.Status()
		if err != nil || !espcrypt.SupportedChip(st.Chip) {
			d.Close()
			if err != nil {
				s.logf("warn", "%s is nearby over Bluetooth but did not connect: %v", short(id), err)
			}
			continue
		}
		b := &board{port: "Bluetooth", dev: d, st: st}
		s.logf("info", "Connected to %s over Bluetooth in %.1f s", b.label(), time.Since(start).Seconds())
		out = append(out, b)
	}
	return out
}

func (s *session) close() {
	s.stopAgent()
	for _, b := range s.list() {
		b.dev.Close()
	}
}

type boardView struct {
	Port   string
	St     espcrypt.DeviceStatus
	Remote bool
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
	Slots    []slotRow
	SlotErr  map[string]string
	Passkeys []pkView
	Pairings map[string]knownPairing
	BLE      bool
	At       time.Time

	// Read once per refresh, not on every redraw.
	Ports          []esp.PortInfo
	AppRunning     bool
	Settings       map[string]json.RawMessage
	Mirror         mirrorCfg
	AgentElsewhere bool
	SSHConfig      bool
}

func (s snapshot) boardFor(serial string) *boardView {
	for i, b := range s.Boards {
		if serial != "" && (strings.HasSuffix(serial, b.St.DeviceID) || strings.Contains(serial, b.St.DeviceID)) {
			return &s.Boards[i]
		}
	}
	return nil
}

func (s snapshot) unlocked() []boardView {
	var out []boardView
	for _, b := range s.Boards {
		if b.St.Unlocked {
			out = append(out, b)
		}
	}
	return out
}

// snapshot reads everything the pages show. With full it also lists the SSH
// keys, keyfiles, slots and passkeys; otherwise it reuses the last lists.
func (s *session) snapshot(full bool) snapshot {
	s.scan()
	snap := snapshot{VC: veracrypt.Detect(), Pairings: knownPairings(), BLE: s.bleOn(), At: time.Now()}
	bs := s.list()
	connected := map[string]bool{}
	for _, b := range bs {
		snap.Boards = append(snap.Boards, boardView{Port: b.port, St: b.st, Remote: remote(b)})
		connected[b.st.DeviceID] = true
	}
	s.mu.Lock()
	snap.Busy = append([]string(nil), s.busy...)
	s.mu.Unlock()
	if full {
		for _, b := range bs {
			id := b.st.DeviceID
			var entries []sshEntry
			var objs []*espcrypt.DataObject
			if b.st.Unlocked {
				if keys, err := b.dev.ListSSHKeys(); err == nil {
					for _, k := range keys {
						line, _ := espcrypt.AuthorizedKey(k)
						entries = append(entries, sshEntry{Board: id, Key: k, Line: line})
					}
				}
				objs, _ = b.dev.ListDataObjects()
			}
			var list []slots.Slot
			slotErr := ""
			if store, err := slots.For(b.dev, s.logf); err != nil {
				slotErr = err.Error()
			} else if list, err = slots.List(store); err != nil {
				slotErr = err.Error()
			}
			s.mu.Lock()
			s.keys[id], s.kfs[id], s.slots[id], s.slotErr[id] = entries, objs, list, slotErr
			s.mu.Unlock()
		}
		pks := s.listPasskeys(bs)
		s.mu.Lock()
		s.passkeys = pks
		s.mu.Unlock()
	}
	s.mu.Lock()
	snap.SlotErr = map[string]string{}
	for _, b := range bs {
		id := b.st.DeviceID
		for _, sl := range s.slots[id] {
			snap.Slots = append(snap.Slots, slotRow{Board: id, Slot: sl})
		}
		if e := s.slotErr[id]; e != "" {
			snap.SlotErr[id] = e
		}
		if !b.st.Unlocked {
			continue
		}
		snap.Keys = append(snap.Keys, s.keys[id]...)
		for _, o := range s.kfs[id] {
			if o.App == slots.App {
				continue
			}
			snap.Keyfiles = append(snap.Keyfiles, kfEntry{Board: id, Obj: o})
		}
	}
	snap.Passkeys = append([]pkView(nil), s.passkeys...)
	s.mu.Unlock()
	snap.Vaults = s.vm.List()
	snap.Ports, _ = esp.ListPorts()
	snap.AppRunning = appRunning()
	snap.Settings = loadRawSettings()
	_ = json.Unmarshal(snap.Settings["mirror"], &snap.Mirror)
	snap.AgentElsewhere = !s.agentRunning() && agentAnswers()
	snap.SSHConfig = sshagent.ConfigInstalled()
	return snap
}

// passkeyDevice talks to the security key on port: through the open board
// when it is one of ours, else on its own.
func (s *session) passkeyDevice(port string) *passkey.Device {
	for _, b := range s.list() {
		if b.port == port {
			return &passkey.Device{Port: port, Via: b.dev.Command}
		}
	}
	return &passkey.Device{Port: port}
}

func (s *session) listPasskeys(bs []*board) []pkView {
	var out []pkView
	seen := map[string]bool{}
	ports, _ := esp.ListPorts()
	for _, p := range ports {
		if !p.Passkey {
			continue
		}
		seen[p.Name] = true
		out = append(out, s.readPasskey(p.Name, ""))
	}
	for _, b := range bs {
		if remote(b) && b.st.Passkey && !seen[b.port] {
			out = append(out, s.readPasskey(b.port, b.st.DeviceID))
		}
	}
	return out
}

func (s *session) readPasskey(port, board string) pkView {
	v := pkView{Port: port, Board: board}
	d := s.passkeyDevice(port)
	st, err := d.Status()
	if err != nil {
		v.Err = err.Error()
		return v
	}
	v.Status = st
	if v.Board == "" {
		v.Board = st.DeviceID
	}
	if creds, err := d.List(); err == nil {
		v.Creds = creds
	} else {
		v.Err = err.Error()
	}
	return v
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

func readClipboard() (string, error) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("pbpaste")
	case "windows":
		cmd = exec.Command("powershell", "-NoProfile", "-Command", "Get-Clipboard")
	default:
		if _, err := exec.LookPath("wl-paste"); err == nil && os.Getenv("WAYLAND_DISPLAY") != "" {
			cmd = exec.Command("wl-paste", "-n")
		} else {
			cmd = exec.Command("xclip", "-selection", "clipboard", "-o")
		}
	}
	out, err := cmd.Output()
	return strings.TrimRight(string(out), "\r\n"), err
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
