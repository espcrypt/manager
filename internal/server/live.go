package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// LiveDisk is a VeraCrypt vault that stays on the server: every read and
// write goes to it block by block through qemu-nbd over SSH, so nothing is
// downloaded or uploaded as a whole. The data is encrypted by VeraCrypt on
// this computer; the server only sees encrypted blocks.
type LiveDisk struct {
	m      *Manager
	r      Record
	lease  *Lease
	server string
	id     string
	size   int64
	Config ContainerConfig
	moved  moved

	mu     sync.Mutex
	nbd    *nbdClient
	closed bool
	// closing is when closing began, in Unix seconds; 0 before that.
	closing atomic.Int64
}

const (
	// A laptop that slept or changed networks needs a while to get back.
	liveRetry = 5 * time.Minute
	// Closing waits less long: the user is waiting for it.
	liveRetryClosing = 30 * time.Second
)

func (m *Manager) AttachLive(ctx context.Context, server, id string, take bool) (*LiveDisk, error) {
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
	var c ContainerConfig
	if err := m.ReadConfig(ctx, r, conn, Containers, id, &c); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = errors.New("this vault is no longer on the server")
		}
		return nil, err
	}
	lease, err := m.AcquireHere(ctx, r, conn, Containers, id, NewSession(), "", take)
	if err != nil {
		return nil, err
	}
	d := &LiveDisk{m: m, r: r, lease: lease, server: server, id: id, Config: c}
	if err := d.connect(ctx, false); err != nil {
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, err
	}
	// The size is in the sealed settings; the server does not get to say it.
	if d.size = c.Size; d.size <= 0 || d.nbd.size < d.size {
		_ = d.nbd.Close()
		_ = lease.Release(context.WithoutCancel(ctx))
		return nil, errors.New("the vault file on the server is not complete")
	}
	m.keepLease(r, lease)
	m.changed()
	return d, nil
}

func (d *LiveDisk) connect(ctx context.Context, again bool) error {
	_, conn, err := d.m.Open(d.server)
	if err != nil {
		return err
	}
	d.lease.conn = conn
	disks, err := d.lease.Serve(ctx)
	if err != nil {
		return err
	}
	socket := ""
	for _, x := range disks {
		if x.Name == "disk" {
			socket = x.Socket
		}
	}
	if socket == "" {
		return errors.New("the server did not open the vault")
	}
	pipe, err := conn.Dial(ctx, socket)
	if err != nil {
		return fmt.Errorf("%w (%v)", errNoForward, err)
	}
	c, err := openNBD(countedConn{pipe, &d.moved}, d.lease.Session)
	if err != nil {
		_ = pipe.Close()
		return err
	}
	if again {
		d.m.logf("info", "[Server] %s is connected again", d.Config.Name)
	}
	d.nbd = c
	return nil
}

func (d *LiveDisk) Size() int64 { return d.size }

// do runs one block request, reconnecting while the server is briefly gone.
// Block reads and writes are safe to repeat.
func (d *LiveDisk) do(fn func(*nbdClient) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	var err error
	start := time.Now()
	over := func(tries int) bool {
		if since := d.closing.Load(); since > 0 && time.Since(time.Unix(since, 0)) > liveRetryClosing {
			return true
		}
		// Time spent asleep counts too, so also ask for a few real tries.
		return tries >= 8 && time.Since(start) > liveRetry
	}
	tries := 0
	for wait := 250 * time.Millisecond; ; wait = min(wait*2, 4*time.Second) {
		if d.nbd != nil {
			if err = fn(d.nbd); err == nil {
				return nil
			}
			_ = d.nbd.conn.Close()
			d.nbd = nil
			d.m.logf("warn", "[Server] The connection to %s broke: %v", d.Config.Name, err)
		}
		if tries++; over(tries) {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		if cerr := d.connect(ctx, true); cerr != nil {
			err = cerr
			if errors.Is(cerr, ErrLost) {
				cancel()
				return cerr
			}
		}
		cancel()
		if d.nbd == nil {
			time.Sleep(wait)
		}
	}
}

func (d *LiveDisk) ReadAt(p []byte, off int64) (int, error) {
	err := d.do(func(c *nbdClient) error { _, err := c.ReadAt(p, off); return err })
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (d *LiveDisk) WriteAt(p []byte, off int64) (int, error) {
	err := d.do(func(c *nbdClient) error { _, err := c.WriteAt(p, off); return err })
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (d *LiveDisk) Flush() error { return d.do(func(c *nbdClient) error { return c.Flush() }) }

// Close makes every write durable on the server and gives the vault free.
func (d *LiveDisk) Close(ctx context.Context) error {
	d.closing.Store(time.Now().Unix())
	err := d.Flush()
	d.mu.Lock()
	if d.nbd != nil {
		_ = d.nbd.Close()
		d.nbd = nil
	}
	d.closed = true
	d.mu.Unlock()
	d.m.stopLease(d.r, d.id)
	if rerr := d.lease.Release(ctx); err == nil {
		err = rerr
	}
	d.m.changed()
	return err
}
