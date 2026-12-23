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
	"espcrypt/internal/statickeys"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
	"espcrypt/internal/vmachine"
)

// session holds the boards the TUI has open: on USB, and paired boards over
// Wi-Fi. Every refresh checks them; boards that are gone are
// closed and new ones opened.
type session struct {
	scanMu sync.Mutex
	mu     sync.Mutex
	boards []*board
	busy   []string
	vm     *vault.Manager
	logs   []string
	// echo: `espcrypt agent` has no activity page, so it prints the log.
	echo bool

	lastRemote  time.Time
	forceRemote bool
	// reaching: a search over the air is running in the background.
	reaching bool
	// searchWiFi, connecting: what that search does right now,
	// for the header; waiting: paired boards it looks for.
	searchWiFi bool
	connecting string
	waiting    int
	// firstScan is closed once the first USB scan is done.
	firstScan chan struct{}
	firstOnce sync.Once

	keys     map[string][]sshEntry
	kfs      map[string][]*espcrypt.DataObject
	led      map[string]espcrypt.LEDSettings
	slots    map[string][]slots.Slot
	slotErr  map[string]string
	passkeys []pkView
	data     map[string]*boardData
	machines []vmachine.Status

	// paused: ports the TUI leaves alone while it flashes them.
	paused map[string]bool
	// pending: passkeys and slots of a restored backup, put back once the
	// board is unlocked.
	pendingPK    map[string]string
	pendingSlots map[string]string
	pendingPW    map[string]pendingParts

	// pins: passphrases kept in memory while Stay unlocked is on; held: boards
	// the user locked, which stay locked.
	pins map[string]string
	held map[string]bool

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
	s := &session{data: map[string]*boardData{}, keys: map[string][]sshEntry{}, kfs: map[string][]*espcrypt.DataObject{},
		slots: map[string][]slots.Slot{}, slotErr: map[string]string{},
		led: map[string]espcrypt.LEDSettings{}, pins: map[string]string{}, held: map[string]bool{},
		paused: map[string]bool{}, pendingPK: map[string]string{}, pendingSlots: map[string]string{}, pendingPW: map[string]pendingParts{}}
	s.firstScan = make(chan struct{})
	s.vm = vault.NewManager(s.pick)
	s.vm.Devices = func() []vault.KeyStore {
		var out []vault.KeyStore
		for _, b := range s.list() {
			out = append(out, b.dev)
		}
		return out
	}
	s.vm.SameData = mirrorPartners
	s.vm.UsedElsewhere = func(v vault.Vault) string { return servers(s.list()).drives.UsesKeyfile(v) }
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
	if s.echo {
		fmt.Fprintln(os.Stderr, line)
	}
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
	var keep, lost []*board
	havePort, haveID := map[string]bool{}, map[string]bool{}
	for _, b := range s.list() {
		if remote(b) {
			continue
		}
		if !present[b.port] {
			b.dev.Close()
			s.logf("warn", "%s unplugged", b.label())
			lost = append(lost, b)
			continue
		}
		st, err := b.dev.CachedStatus(2 * time.Second)
		if err != nil {
			b.dev.Close()
			s.logf("warn", "%s stopped answering: %v", b.label(), err)
			lost = append(lost, b)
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
		if b.dev.Gone() {
			continue // watchLinks closes its vaults
		}
		if err != nil && b.dev.LinkAlive() && time.Since(b.dev.LastStatusAt()) < time.Minute {
			st, err = b.st, nil // still there, only slow to answer
		}
		if err != nil {
			b.dev.Retire()
			s.logf("warn", "Lost %s (%s): %v", b.label(), b.port, err)
			lost = append(lost, b)
			continue
		}
		b.st = st
		keep = append(keep, b)
		haveID[strings.ToUpper(st.DeviceID)] = true
	}
	for _, b := range keep {
		s.keepUnlocked(b)
	}
	s.mu.Lock()
	due := !s.reaching && (s.forceRemote || time.Since(s.lastRemote) >= remoteEvery)
	if due {
		s.lastRemote, s.forceRemote, s.reaching = time.Now(), false, true
	}
	// A board that went away during this scan stays away.
	there := make([]*board, 0, len(keep))
	for _, b := range keep {
		if !b.dev.Gone() {
			there = append(there, b)
		}
	}
	keep = there
	s.boards, s.busy = keep, busy
	for _, b := range lost {
		delete(s.led, b.st.DeviceID)
	}
	s.mu.Unlock()
	for _, b := range lost {
		s.gone(b, keep)
	}
	// Finding boards over the air takes seconds: never while the screen waits for this scan.
	s.firstOnce.Do(func() { close(s.firstScan) })
	if due {
		go s.reach()
	}
}

// remoteEvery: how often the TUI looks for paired boards that are not
// connected, over Wi-Fi. The first search starts with the TUI.
const remoteEvery = 5 * time.Second

// remoteFound tells the TUI that boards were reached over the air.
type remoteFound struct{}

// reach connects the paired boards that are not connected yet and adds them.
func (s *session) reach() {
	found := s.reachRemote()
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

// startReach begins the first search over the air when the TUI opens,
// alongside the first USB scan instead of after it.
func (s *session) startReach() {
	s.mu.Lock()
	if s.reaching {
		s.mu.Unlock()
		return
	}
	s.reaching, s.lastRemote = true, time.Now()
	s.mu.Unlock()
	go s.reach()
}

// reachNow searches over the air at once and waits for it.
func (s *session) reachNow() {
	for {
		s.mu.Lock()
		busy := s.reaching
		if !busy {
			s.reaching, s.lastRemote = true, time.Now()
		}
		s.mu.Unlock()
		if !busy {
			s.reach()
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
	WiFi       bool
	Connecting string
	Waiting    int
	Next       time.Time
}

func (s *session) search() searchState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return searchState{WiFi: s.searchWiFi, Connecting: s.connecting, Waiting: s.waiting, Next: s.lastRemote.Add(remoteEvery)}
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
// Wi-Fi where they answer. It only decides which boards to connect after the
// first USB scan, so a board on USB is not reached a second time.
func (s *session) reachRemote() []*board {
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
	s.setSearch(func() { s.searchWiFi = true })
	defer s.setSearch(func() { s.searchWiFi, s.connecting = false, "" })
	found := map[string]espcrypt.WiFiBoard{}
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
	// StaticKeys without their values.
	StaticKeys []kfEntry
	LED        map[string]espcrypt.LEDSettings
	Slots      []slotRow
	SlotErr    map[string]string
	Passkeys   []pkView
	Logins     []loginRow
	Servers    []serverRow
	RSA        []rsaRow
	Machines   []vmachine.Status
	Pairings   map[string]knownPairing
	At         time.Time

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
	snap := snapshot{VC: veracrypt.Detect(), Pairings: knownPairings(), At: time.Now()}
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
						line, _, _ := publicKeyLine(k)
						entries = append(entries, sshEntry{Board: id, Key: k, Line: line})
					}
				}
				objs, _ = b.dev.ListDataObjects()
			} else {
				// The agent still offers the keys of a locked board: the ones seen
				// here, or else the ones the app remembers.
				s.mu.Lock()
				entries = s.keys[id]
				s.mu.Unlock()
				if len(entries) == 0 {
					for _, k := range rememberedSSHKeys(b.st, loadRawSettings()) {
						entries = append(entries, sshEntry{Board: id, Key: k})
					}
				}
			}
			s.mu.Lock()
			_, known := s.led[id]
			s.mu.Unlock()
			if !known {
				// Firmware without this answers with an error: not adjustable.
				led, _ := b.dev.LEDSettings()
				s.mu.Lock()
				s.led[id] = led
				s.mu.Unlock()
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
		for _, b := range bs {
			s.readData(b)
		}
		pks, machines := s.listPasskeys(bs), vmachine.NewManager(s.vm).List()
		s.mu.Lock()
		s.passkeys, s.machines = pks, machines
		s.mu.Unlock()
	}
	s.mu.Lock()
	snap.SlotErr, snap.LED = map[string]string{}, map[string]espcrypt.LEDSettings{}
	for id, l := range s.led {
		snap.LED[id] = l
	}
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
		snap.addData(id, s.data[id])
		snap.Keys = append(snap.Keys, s.keys[id]...)
		for _, o := range s.kfs[id] {
			if o.App == statickeys.App {
				snap.StaticKeys = append(snap.StaticKeys, kfEntry{Board: id, Obj: o})
			}
			if !statickeys.IsKeyfile(o.App) {
				continue
			}
			snap.Keyfiles = append(snap.Keyfiles, kfEntry{Board: id, Obj: o})
		}
	}
	snap.Passkeys, snap.Machines = append([]pkView(nil), s.passkeys...), s.machines
	s.mu.Unlock()
	snap.Vaults = s.vm.List()
	snap.Ports, _ = esp.ListPorts()
	snap.AppRunning = appRunning()
	snap.Settings = loadRawSettings()
	_ = json.Unmarshal(snap.Settings["mirror"], &snap.Mirror)
	snap.AgentElsewhere = !s.agentRunning() && sshagent.Answers()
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

// revealPath shows a file in the file manager.
func revealPath(p string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", "-R", p).Start()
	case "windows":
		_ = exec.Command("explorer.exe", "/select,"+p).Start()
	default:
		openPath(filepath.Dir(p))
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
