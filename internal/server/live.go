package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LiveDisk is a VeraCrypt vault that stays on the server: every read and
// write goes to it block by block through qemu-nbd over SSH, so nothing is
// downloaded or uploaded as a whole. The data is encrypted by VeraCrypt on
// this computer; the server only sees encrypted blocks.
type LiveDisk struct {
	name   string
	export string
	size   int64
	// dial makes a connection to the disk service; again after an earlier one.
	dial  func(ctx context.Context, again bool) (net.Conn, error)
	log   func(level, format string, args ...any)
	moved moved

	mu     sync.Mutex
	nbd    *nbdClient
	tries  int // failed since the last request that worked
	closed bool
	writes *writeBack
	reads  *readCache
	order  sync.Mutex // writes reach the server's list and the cache in one order
	saves  atomic.Int64
	saving atomic.Int64 // time spent on saves, in nanoseconds
	loose  atomic.Int64 // bytes the server has, but maybe not on its disk yet
	ahead  sync.Mutex   // held while a save ahead runs
	lost   error        // what a save ahead said, for the next Flush; with ahead
	// closing is when closing began, in Unix seconds; 0 before that. patience is
	// how long closing keeps trying to reach the server.
	closing  atomic.Int64
	patience atomic.Int64
}

const (
	// So much may be waiting for the disk of the server before it is told to
	// save. It would do nothing until the next Flush, which then takes long,
	// with the connection doing nothing meanwhile.
	saveAhead = 8 << 20
	// A laptop that slept or changed networks needs a while to get back.
	liveRetry = 5 * time.Minute
	// Closing waits less long: the user is waiting for it.
	liveRetryClosing = 30 * time.Second
)

// openDisk connects to the disk service of a vault.
func openDisk(ctx context.Context, name, export string, size int64, dial func(context.Context, bool) (net.Conn, error), log func(string, string, ...any)) (*LiveDisk, error) {
	d := &LiveDisk{name: name, export: export, size: size, dial: dial, log: log}
	d.patience.Store(int64(liveRetryClosing))
	d.writes = newWriteBack(d.send)
	d.reads = newReadCache(size, d.receive, d.writes.pending)
	if err := d.connect(ctx, false); err != nil {
		return nil, err
	}
	// The size is in the sealed settings; the server does not get to say it.
	if d.size <= 0 || d.nbd.size < d.size {
		_ = d.nbd.Close()
		return nil, errors.New("the vault file on the server is not complete")
	}
	return d, nil
}

// grip is a server vault that this computer holds, so nobody else opens it.
type grip struct {
	m          *Manager
	r          Record
	conn       *Conn
	lease      *Lease
	server, id string
	config     ContainerConfig
	seed       []byte // the key of a keeper, when there is one
}

// grab takes a vault on the server. With own it also gets a key of its own,
// with which a keeper reaches this vault and nothing else.
func (m *Manager) grab(ctx context.Context, server, id string, take, own bool) (*grip, error) {
	r, conn, err := m.Open(server)
	if err != nil {
		return nil, err
	}
	// A working copy from the old way of opening: send it back first, or
	// drop it if it never finished downloading.
	if have, err := m.loadCheckout(r, id); err == nil {
		if have.Ready {
			if _, err := m.CheckIn(ctx, server, id, nil); err != nil {
				return nil, fmt.Errorf("the changes made in the old working copy could not be sent first: %w", err)
			}
		} else {
			old := &Lease{Kind: Containers, ID: id, Session: have.Session, record: r, conn: conn, m: m}
			_ = old.Release(ctx)
			m.stopLease(r, id)
			_ = os.RemoveAll(m.checkoutDir(r, id))
		}
	}
	g := &grip{m: m, r: r, conn: conn, server: server, id: id}
	if err := m.ReadConfig(ctx, r, conn, Containers, id, &g.config); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = errors.New("this vault is no longer on the server")
		}
		return nil, err
	}
	public := ""
	if own {
		if g.seed, public, err = NewSessionKey(); err != nil {
			return nil, err
		}
	}
	session := NewSession()
	g.lease, err = m.AcquireHere(ctx, r, conn, Containers, id, session, public, take)
	if err != nil && own && strings.Contains(err.Error(), "session key") {
		// Its sign-in file cannot be written: this vault goes without a keeper.
		g.seed = nil
		g.lease, err = m.AcquireHere(ctx, r, conn, Containers, id, session, "", take)
	}
	if err != nil {
		return nil, err
	}
	return g, nil
}

// free gives the vault free on the server.
func (g *grip) free(ctx context.Context) error {
	g.m.stopLease(g.r, g.id)
	err := g.lease.Release(ctx)
	g.m.changed()
	return err
}

// open connects to the vault from this process.
func (g *grip) open(ctx context.Context) (*LiveDisk, error) {
	dial := func(ctx context.Context, again bool) (net.Conn, error) {
		_, conn, err := g.m.Open(g.server)
		if err != nil {
			return nil, err
		}
		g.lease.conn = conn
		disks, err := g.lease.Serve(ctx)
		if err != nil {
			return nil, err
		}
		for _, x := range disks {
			if x.Name == "disk" {
				pipe, err := conn.Dial(ctx, x.Socket)
				if err != nil {
					return nil, fmt.Errorf("%w (%v)", errNoForward, err)
				}
				return pipe, nil
			}
		}
		return nil, errors.New("the server did not open the vault")
	}
	d, err := openDisk(ctx, g.config.Name, g.lease.Session, g.config.Size, dial, g.m.logf)
	if err == nil {
		g.m.keepLease(g.r, g.lease)
		g.m.changed()
	}
	return d, err
}

func (d *LiveDisk) connect(ctx context.Context, again bool) error {
	pipe, err := d.dial(ctx, again)
	if err != nil {
		return err
	}
	// A service that never answers must not hold this up for ever.
	stop := context.AfterFunc(ctx, func() { _ = pipe.Close() })
	c, err := openNBD(countedConn{pipe, &d.moved}, d.export)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = pipe.Close()
		return err
	}
	if again {
		d.log("info", "[Server] %s is connected again", d.name)
	}
	d.nbd = c
	return nil
}

func (d *LiveDisk) Size() int64 { return d.size }

// client gives the connection to the disk, making it again when it is gone.
// One caller does that; the others wait for it.
func (d *LiveDisk) client(start time.Time) (*nbdClient, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	over := func() bool {
		if since := d.closing.Load(); since > 0 && time.Since(time.Unix(since, 0)) > time.Duration(d.patience.Load()) {
			return true
		}
		// Time spent asleep counts too, so also ask for a few real tries.
		return d.tries >= 8 && time.Since(start) > liveRetry
	}
	for wait := 250 * time.Millisecond; ; wait = min(wait*2, 4*time.Second) {
		if d.closed {
			return nil, ErrClosed
		}
		if d.nbd != nil {
			return d.nbd, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := d.connect(ctx, true)
		cancel()
		if err == nil {
			return d.nbd, nil
		}
		if d.tries++; errors.Is(err, ErrLost) || over() {
			return nil, err
		}
		time.Sleep(wait)
	}
}

// do runs one block request, reconnecting while the server is briefly gone.
// Block reads and writes are safe to repeat.
func (d *LiveDisk) do(fn func(*nbdClient) error) error {
	start := time.Now()
	for {
		c, err := d.client(start)
		if err != nil {
			return err
		}
		err = fn(c)
		var refused nbdError
		answered := err == nil || errors.As(err, &refused)
		d.mu.Lock()
		if answered {
			d.tries = 0
			d.mu.Unlock()
			return err
		}
		first := d.nbd == c
		if first {
			_ = c.conn.Close()
			d.nbd = nil
			d.tries++
		}
		since := d.closing.Load()
		stop := d.tries >= 8 && time.Since(start) > liveRetry || since > 0 && time.Since(time.Unix(since, 0)) > time.Duration(d.patience.Load())
		d.mu.Unlock()
		if first {
			d.log("warn", "[Server] The connection to %s broke: %v", d.name, err)
		}
		if stop {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (d *LiveDisk) send(p []byte, off int64) error {
	err := d.do(func(c *nbdClient) error { _, err := c.WriteAt(p, off); return err })
	if err == nil && d.loose.Add(int64(len(p))) >= saveAhead && d.ahead.TryLock() {
		go d.saveEarly()
	}
	return err
}

// saveEarly makes the server save while the next writes are on their way.
func (d *LiveDisk) saveEarly() {
	defer d.ahead.Unlock()
	d.loose.Store(0)
	// The server tells only once that saving failed.
	var refused nbdError
	if err := d.do((*nbdClient).Flush); errors.As(err, &refused) {
		d.lost = err
	}
}

func (d *LiveDisk) receive(p []byte, off int64) error {
	return d.do(func(c *nbdClient) error { _, err := c.ReadAt(p, off); return err })
}

func (d *LiveDisk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > d.size {
		return 0, errors.New("outside the vault")
	}
	if err := d.reads.read(p, off); err != nil {
		return 0, err
	}
	return len(p), nil
}

// WriteAt returns before the server has the data; Flush waits for it.
func (d *LiveDisk) WriteAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	d.order.Lock()
	defer d.order.Unlock()
	if err := d.writes.write(p, off); err != nil {
		return 0, err
	}
	d.reads.wrote(p, off)
	return len(p), nil
}

// Flush makes everything written before it durable on the server.
func (d *LiveDisk) Flush() error {
	start := time.Now()
	defer func() { d.saves.Add(1); d.saving.Add(int64(time.Since(start))) }()
	if err := d.writes.flush(); err != nil {
		return err
	}
	d.loose.Store(0)
	if err := d.do((*nbdClient).Flush); err != nil {
		return err
	}
	d.ahead.Lock()
	defer d.ahead.Unlock()
	err := d.lost
	d.lost = nil
	return err
}

// Close makes every write durable on the server and disconnects.
func (d *LiveDisk) Close() error {
	d.closing.Store(time.Now().Unix())
	d.writes.end()
	err := d.Flush()
	d.mu.Lock()
	if d.nbd != nil {
		_ = d.nbd.Close()
		d.nbd = nil
	}
	d.closed = true
	d.mu.Unlock()
	if n := d.saves.Load(); n > 0 {
		d.log("info", "[Server] %s: saved %d times, %d ms each", d.name, n, d.saving.Load()/n/1e6)
	}
	return err
}
