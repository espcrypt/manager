package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type Manager struct {
	Records  *Records
	Active   func() (Board, error)
	Log      func(level, format string, args ...any)
	OnChange func()
	PC       string
	WorkDir  string
	Dial     func(ctx context.Context, address string) (net.Conn, error)

	OnTransfer func(Transfer)
	OnWork     func(OpenFile)
	OnTaken    func(server, id string)

	mu        sync.Mutex
	conns     map[string]*Conn
	revs      map[string]int
	last      map[string]Health
	vaults    map[string]*openVault
	transfers []*transfer
	work      map[string]*work
	leases    map[string]context.CancelFunc
	known     map[string]Record
}

type Health struct {
	Connected bool   `json:"connected"`
	Error     string `json:"error"`
	Free      int64  `json:"free"`
	Total     int64  `json:"total"`
	Checked   int64  `json:"checked"`
}

type View struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	Folder      string `json:"folder"`
	Fingerprint string `json:"fingerprint"`
	Key         string `json:"key"`
	Board       string `json:"board"`
	Health
}

func NewManager(boards func() []Board, active func() (Board, error)) *Manager {
	return &Manager{Records: &Records{Boards: boards}, Active: active, conns: map[string]*Conn{}, revs: map[string]int{}, last: map[string]Health{}, vaults: map[string]*openVault{}, work: map[string]*work{}, leases: map[string]context.CancelFunc{}, known: map[string]Record{}}
}

func (m *Manager) logf(level, format string, args ...any) {
	if m.Log != nil {
		m.Log(level, format, args...)
	}
}

func (m *Manager) changed() {
	if m.OnChange != nil {
		m.OnChange()
	}
}

func (m *Manager) pc() string {
	if m.PC != "" {
		return m.PC
	}
	return PCName()
}

func (m *Manager) ComputerName() string { return m.pc() }

func (m *Manager) active() (Board, error) {
	b, err := m.Active()
	if err != nil {
		return nil, err
	}
	if !b.PinVerified() {
		return nil, ErrLocked
	}
	return b, nil
}

func (r Record) Target() Target {
	return Target{Host: r.Host, Port: r.Port, User: r.User, HostKey: r.HostKey}
}

func (m *Manager) forget(id string) {
	m.mu.Lock()
	c := m.conns[id]
	delete(m.conns, id)
	delete(m.revs, id)
	delete(m.last, id)
	delete(m.known, id)
	m.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

func (m *Manager) lookup(id string) (Record, error) {
	m.mu.Lock()
	have, ok := m.known[id]
	m.mu.Unlock()
	if !ok || m.Records.Chosen == nil {
		return m.Records.Get(id)
	}
	r, err := m.Records.at(have.serial, id)
	if err == nil {
		return r, nil
	}
	if r, other := m.Records.Get(id); other == nil {
		return r, nil
	}
	return Record{}, err
}

func (m *Manager) Meet(id string) error {
	if _, err := m.lookup(id); err == nil {
		return nil
	}
	r, err := m.Records.anywhere(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.known[r.ID] = r
	m.mu.Unlock()
	return nil
}

func (m *Manager) record(id string) (Record, error) {
	r, err := m.lookup(id)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		m.known[r.ID] = r
		return r, nil
	}
	if have, ok := m.known[id]; ok && !errors.Is(err, ErrNoServer) {
		return have, nil
	}
	return r, err
}

func (m *Manager) Open(id string) (Record, *Conn, error) {
	r, err := m.record(id)
	if err != nil {
		return r, nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.conns[r.ID]; c != nil && m.revs[r.ID] == r.Rev {
		return r, c, nil
	} else if c != nil {
		go c.Close()
	}
	target := r.Target()
	target.dial = m.Dial
	// Every sign-in looks up the board that is there now. The one of r is
	// closed for good once it was plugged in again or went from Wi-Fi to USB,
	// and this connection outlives that.
	serverID := r.ID
	c := newConn(target, r.Folder, func() ([]ssh.AuthMethod, error) {
		now, err := m.lookup(serverID)
		if err != nil {
			return nil, err
		}
		return now.keyAuth()
	})
	c.Lost = func() {
		m.note(r.ID, func(h *Health) { h.Connected, h.Error = false, "the connection was lost" })
		m.logf("warn", "[Server] The connection to %s was lost", r.Name)
		m.changed()
	}
	m.conns[r.ID], m.revs[r.ID] = c, r.Rev
	return r, c, nil
}

func (m *Manager) note(id string, fn func(*Health)) {
	m.mu.Lock()
	h := m.last[id]
	fn(&h)
	h.Checked = time.Now().Unix()
	m.last[id] = h
	m.mu.Unlock()
}

func parseFree(out string) (free, total int64) {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "free" {
			free, _ = strconv.ParseInt(f[1], 10, 64)
			total, _ = strconv.ParseInt(f[2], 10, 64)
		}
	}
	return
}

func (m *Manager) Check(ctx context.Context, id string) (View, error) {
	r, c, err := m.Open(id)
	if err != nil {
		return View{}, err
	}
	out, err := c.Helper(ctx, "check")
	if err != nil {
		m.note(r.ID, func(h *Health) { h.Connected, h.Error = false, err.Error() })
		return m.view(r), err
	}
	free, total := parseFree(out)
	m.note(r.ID, func(h *Health) { *h = Health{Connected: true, Free: free, Total: total} })
	if strings.Contains(out, "qemu-nbd missing") {
		m.note(r.ID, func(h *Health) { h.Error = "qemu-nbd is missing on the server; set the server up again" })
	}
	return m.view(r), nil
}

func (m *Manager) view(r Record) View {
	m.mu.Lock()
	h := m.last[r.ID]
	c := m.conns[r.ID]
	m.mu.Unlock()
	h.Connected = c != nil && c.Connected()
	v := View{ID: r.ID, Name: r.Name, Host: r.Host, Port: r.Port, User: r.User, Folder: r.Folder, Fingerprint: Fingerprint(r.HostKey), Key: r.Key, Health: h}
	v.Board = r.serial
	return v
}

func (m *Manager) List() ([]View, error) {
	list, err := m.Records.List()
	if err != nil {
		return []View{}, err
	}
	out := make([]View, 0, len(list))
	for _, r := range list {
		out = append(out, m.view(r))
	}
	return out, nil
}

func (m *Manager) Rename(id, name string) error {
	if err := m.Records.Rename(id, name); err != nil {
		return err
	}
	m.changed()
	return nil
}

func (m *Manager) Move(ctx context.Context, id, host string, port int) error {
	r, err := m.Records.Get(id)
	if err != nil {
		return err
	}
	check := SetupRequest{Host: host, Port: port, User: r.User}
	if err := CleanRequest(&check); err != nil {
		return err
	}
	r.Host, r.Port = check.Host, check.Port
	line, err := ProbeHostKey(ctx, r.Target())
	if err != nil {
		return err
	}
	if line != r.HostKey {
		return fmt.Errorf("the server at %s has another host key (%s), so it is not the same server", r.Address(), Fingerprint(line))
	}
	if err := m.Records.save(&r); err != nil {
		return err
	}
	m.forget(r.ID)
	m.changed()
	return nil
}

func (m *Manager) Measure(ctx context.Context, id string, say func(string)) (Speed, error) {
	r, c, err := m.Open(id)
	if err != nil {
		return Speed{}, err
	}
	if say == nil {
		say = func(string) {}
	}
	return m.measure(ctx, r, c, say)
}

type RemoveOptions struct {
	ServerKey bool `json:"serverKey"`
	BoardKey  bool `json:"boardKey"`
	Data      bool `json:"data"`
}

type Contents struct {
	Machines   int  `json:"machines"`
	Vaults     int  `json:"vaults"`
	Containers int  `json:"containers"`
	Reachable  bool `json:"reachable"`
	Busy       bool `json:"busy"`
}

func (m *Manager) Contents(ctx context.Context, id string) (Contents, error) {
	var c Contents
	r, conn, err := m.Open(id)
	if err != nil {
		return c, err
	}
	for kind, n := range map[string]*int{Machines: &c.Machines, Containers: &c.Containers} {
		items, err := m.Items(ctx, r, conn, kind)
		if err != nil {
			return c, err
		}
		*n = len(items)
		for _, it := range items {
			m.Settle(it.Owner)
			c.Busy = c.Busy || it.Owner != nil && !it.Owner.Here
		}
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return c, err
	}
	if list, err := files.ReadDir(r.Path("vaults")); err == nil {
		c.Vaults = len(list)
	}
	c.Reachable = true
	return c, nil
}

func (m *Manager) Remove(ctx context.Context, id string, o RemoveOptions) error {
	r, conn, err := m.Open(id)
	if err != nil {
		return err
	}
	if o.ServerKey || o.Data {
		client, err := conn.Client(ctx)
		if err != nil {
			return fmt.Errorf("the key is still on the server, because it could not be reached: %w", err)
		}
		if o.Data {
			c, err := m.Contents(ctx, id)
			if err != nil {
				return err
			}
			if c.Busy {
				return errors.New("something on this server is still in use on a computer; close it first")
			}
			if _, err := runOn(ctx, client, withArgs(`[ -f "$1/.espcrypt/server.json" ] || exit 1; rm -rf "$1/machines" "$1/containers" "$1/vaults" "$1/.espcrypt"; rmdir "$1" 2>/dev/null; true`, r.Folder), nil); err != nil {
				return fmt.Errorf("the files on the server could not be deleted: %w", err)
			}
		}
		if o.ServerKey {
			if err := removeKey(ctx, client, r.Key); err != nil {
				return fmt.Errorf("the key could not be taken off the server: %w", err)
			}
		}
	}
	m.forget(r.ID)
	if o.BoardKey {
		list, _ := m.Records.List()
		for _, other := range list {
			if other.ID != r.ID && other.Key == r.Key {
				o.BoardKey = false
			}
		}
	}
	if err := m.Records.remove(r, o.BoardKey); err != nil {
		return err
	}
	m.logf("info", "[Server] %s was removed from your espvault", r.Name)
	m.changed()
	return nil
}

func (m *Manager) CloseAll() { m.CloseFor("") }

func (m *Manager) CloseFor(serial string) {
	mine := map[string]bool{}
	m.mu.Lock()
	for id, r := range m.known {
		if serial == "" || r.serial == serial {
			mine[id] = true
		}
	}
	m.mu.Unlock()
	m.stopTransfers(mine)
	m.shelveWork(mine)
	m.mu.Lock()
	for k, stop := range m.leases {
		if id, _, _ := strings.Cut(k, "/"); mine[id] {
			stop()
			delete(m.leases, k)
		}
	}
	for place := range m.vaults {
		if mine[placeServer(place)] {
			delete(m.vaults, place)
		}
	}
	var conns []*Conn
	for id := range mine {
		if c := m.conns[id]; c != nil {
			conns = append(conns, c)
		}
		delete(m.conns, id)
		delete(m.revs, id)
		delete(m.last, id)
		delete(m.known, id)
	}
	m.mu.Unlock()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		for _, c := range conns {
			c.Close()
		}
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
	}
	m.Records.Forget()
	if len(mine) > 0 {
		m.changed()
	}
}

func (m *Manager) Unsaved(serial string) []string {
	var out []string
	for _, f := range m.OpenFiles() {
		m.mu.Lock()
		r, ok := m.known[placeServer(f.Place)]
		m.mu.Unlock()
		if ok && (serial == "" || r.serial == serial) && (f.State == WorkWaiting || f.State == WorkFailed) {
			out = append(out, f.Name)
		}
	}
	return out
}

type BoardKey struct {
	Label string `json:"label"`
	Type  string `json:"type"`
	Line  string `json:"line"`
}

func (m *Manager) BoardKeys() ([]BoardKey, error) {
	b, err := m.active()
	if err != nil {
		return nil, err
	}
	keys, err := b.ListSSHKeys()
	if err != nil {
		return nil, err
	}
	out := []BoardKey{}
	for _, k := range keys {
		if pub, err := ssh.NewPublicKey(k.Public); err == nil {
			out = append(out, BoardKey{Label: k.Label, Type: k.Type(), Line: keyLine(pub)})
		}
	}
	return out, nil
}
