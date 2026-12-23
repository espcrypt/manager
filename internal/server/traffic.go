package server

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// Traffic is what a live vault or machine disk has moved over the network
// since it was opened. Speeds follow from two of these.
type Traffic struct {
	Kind    string  `json:"kind"`
	Server  string  `json:"server"`
	ID      string  `json:"id"`
	Read    int64   `json:"read"`
	Written int64   `json:"written"`
	Ms      float64 `json:"ms"` // round trip to the server; 0 is not known
	Up      bool    `json:"up"`
	At      int64   `json:"at"` // Unix milliseconds
}

type moved struct{ read, written atomic.Int64 }

type countedConn struct {
	net.Conn
	n *moved
}

func (c countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.read.Add(int64(n))
	return n, err
}

// Write goes in pieces, so that a big block does not count all at once.
func (c countedConn) Write(p []byte) (int, error) {
	done := 0
	for {
		n, err := c.Conn.Write(p[done:min(done+32<<10, len(p))])
		c.n.written.Add(int64(n))
		if done += n; err != nil || done >= len(p) {
			return done, err
		}
	}
}

const pingEvery = 2 * time.Second

// pinger measures the round trip to a server, only while someone asks for it.
type pinger struct {
	mu         sync.Mutex
	last       time.Duration
	sent, done time.Time
	busy       bool
}

// ms gives the last round trip and starts a new one when it is time. A server
// that is slow to answer shows the time waited so far.
func (p *pinger) ms(client *ssh.Client) float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if client == nil {
		p.last = 0
		return 0
	}
	if !p.busy && time.Since(p.done) > pingEvery {
		p.busy, p.sent = true, time.Now()
		go func() {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			p.mu.Lock()
			p.busy, p.done = false, time.Now()
			if p.last = p.done.Sub(p.sent); err != nil {
				p.last = 0
			}
			p.mu.Unlock()
		}()
	}
	d := p.last
	if wait := time.Since(p.sent); p.busy && wait > time.Second && wait > d {
		d = wait
	}
	return float64(d.Microseconds()) / 1000
}

func (c *Conn) ms() float64 {
	// A sign-in holds the lock for long; there is nothing to measure then.
	if !c.mu.TryLock() {
		return 0
	}
	client := c.client
	c.mu.Unlock()
	return c.ping.ms(client)
}

// Traffic lists every vault that is open live on this computer.
func (d *Drives) Traffic() []Traffic {
	out := []Traffic{}
	liveMu.Lock()
	for key, open := range liveOpen {
		server, id, _ := strings.Cut(key, "/")
		n := open.moved()
		out = append(out, Traffic{Kind: "vault", Server: server, ID: id, Read: n.Read, Written: n.Written, Ms: n.Ms, Up: n.Up, At: n.At})
	}
	liveMu.Unlock()
	for i := range out {
		if out[i].At != 0 {
			continue // from a keeper, which has its own connection
		}
		out[i].At = time.Now().UnixMilli()
		d.Servers.mu.Lock()
		c := d.Servers.conns[out[i].Server]
		d.Servers.mu.Unlock()
		if c != nil {
			out[i].Up, out[i].Ms = c.Connected(), c.ms()
		}
	}
	return out
}

// Moved is what went through this bridge so far.
func (b *Bridge) Moved() (read, written int64) { return b.moved.read.Load(), b.moved.written.Load() }

// Ms is the round trip to the server of this link.
func (l *Link) Ms() float64 { return l.ping.ms(l.current()) }
