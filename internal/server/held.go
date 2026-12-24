package server

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"context"
)

// Which process of this computer holds which lease. A lease that was taken here
// and whose process is gone (a crash, an update, a lost connection) is stale:
// nothing uses it, so espcrypt may take it again without asking.
var held = struct {
	sync.Mutex
	sessions map[string]bool
}{sessions: map[string]bool{}}

func (m *Manager) heldFile(session string) string {
	if m == nil || m.WorkDir == "" {
		return ""
	}
	return filepath.Join(m.WorkDir, "sessions", session)
}

func (m *Manager) hold(session string) {
	held.Lock()
	held.sessions[session] = true
	held.Unlock()
	if f := m.heldFile(session); f != "" {
		_ = os.MkdirAll(filepath.Dir(f), 0o700)
		_ = os.WriteFile(f, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
}

// unhold forgets a lease. When the server could not be told, the file stays, so
// that this computer still recognises the lease as its own later.
func (m *Manager) unhold(session string, released bool) {
	held.Lock()
	delete(held.sessions, session)
	held.Unlock()
	if f := m.heldFile(session); f != "" && released {
		_ = os.Remove(f)
	}
}

func holding(session string) bool {
	held.Lock()
	defer held.Unlock()
	return held.sessions[session]
}

// stale tells whether a lease was left behind by this computer.
func (m *Manager) stale(o Owner) bool {
	if holding(o.Session) {
		return false
	}
	if f := m.heldFile(o.Session); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			pid, _ := heldBy(b)
			return pid == os.Getpid() || !processAlive(pid)
		}
	}
	// No trace of it here: an older espcrypt, or another computer with the same
	// name. Only the first is silent for long.
	return o.Silent() && (samePC(o.PC, m.pc()) || samePC(o.PC, PCName()))
}

// Settle fills in whose lease this is.
func (m *Manager) Settle(o *Owner) {
	if o == nil {
		return
	}
	o.Mine = o.Mine || holding(o.Session)
	o.Here = !o.Mine && (m.stale(*o) || m.closing(o.Session))
}

// heldBy reads a file of hold: the process, and whether it is a keeper that is
// closing the vault because espcrypt itself is gone.
func heldBy(b []byte) (pid int, closing bool) {
	f := strings.Fields(string(b))
	if len(f) > 0 {
		pid, _ = strconv.Atoi(f[0])
	}
	return pid, len(f) > 1
}

// lend says that a keeper has the vault of this lease; it stays ours.
func (l *Lease) lend(pid int) {
	if f := l.m.heldFile(l.Session); f != "" {
		_ = os.WriteFile(f, []byte(strconv.Itoa(pid)), 0o600)
	}
}

// closing tells whether a keeper of an espcrypt that is gone is still closing
// this lease.
func (m *Manager) closing(session string) bool {
	f := m.heldFile(session)
	if f == "" || session == "" {
		return false
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return false
	}
	pid, closing := heldBy(b)
	return closing && processAlive(pid)
}

// waitClosed waits until a keeper has closed this lease; false when it takes
// too long.
func (m *Manager) waitClosed(ctx context.Context, session string, long time.Duration) bool {
	for end := time.Now().Add(long); m.closing(session); {
		if ctx.Err() != nil || time.Now().After(end) {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
	return true
}

// AcquireHere takes a lease like Acquire, and takes over a stale one of this
// computer without asking.
func (m *Manager) AcquireHere(ctx context.Context, r Record, conn *Conn, kind, id, session, publicKey string, take bool) (*Lease, error) {
	l, err := m.Acquire(ctx, r, conn, kind, id, session, publicKey, take)
	var busy *BusyError
	if errors.As(err, &busy) && m.closing(busy.Owner.Session) {
		m.logf("info", "[Server] Waiting until this vault is closed after espcrypt was stopped")
		if !m.waitClosed(ctx, busy.Owner.Session, 2*time.Minute) {
			return nil, errors.New("espcrypt was stopped while this was open, and it is still saving the last changes on the server. Try again in a moment")
		}
		l, err = m.Acquire(ctx, r, conn, kind, id, session, publicKey, take)
	}
	if !take && errors.As(err, &busy) && busy.Owner.Session != "" && m.stale(busy.Owner) {
		m.logf("info", "[Server] Taking back something this computer left open")
		old := busy.Owner.Session
		if l, err = m.Acquire(ctx, r, conn, kind, id, session, publicKey, true); err == nil {
			m.unhold(old, true)
		}
	}
	return l, err
}

// DropItem deletes a vault or machine from the server. A lease of this
// computer that nothing uses does not stand in the way; one of another
// computer does, unless force is set.
func (m *Manager) DropItem(ctx context.Context, r Record, conn *Conn, kind, id string, force bool) error {
	out, err := conn.Helper(ctx, "drop", kind, id, "0")
	if exitCode(err) != 3 {
		return err
	}
	busy := r.busy(id, out)
	l, err := m.AcquireHere(ctx, r, conn, kind, id, NewSession(), "", force)
	if err != nil {
		var still *BusyError
		if errors.As(err, &still) {
			return busy
		}
		return err
	}
	if err := l.Drop(ctx); err != nil {
		_ = l.Release(context.WithoutCancel(ctx))
		return err
	}
	return nil
}

// othersHold tells whether another process of this computer holds a lease.
func (m *Manager) othersHold() bool {
	files, _ := filepath.Glob(m.heldFile("*"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if holding(filepath.Base(f)) {
			continue
		}
		if pid, _ := heldBy(b); pid != os.Getpid() && processAlive(pid) {
			return true
		}
	}
	return false
}

// ProcessAlive reports whether a program with this id runs.
func ProcessAlive(pid int) bool { return processAlive(pid) }
