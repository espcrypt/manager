package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type Session struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	HostKey string `json:"hostKey"`
	Folder  string `json:"folder"`
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Token   string `json:"token"`
	Seed    []byte `json:"seed"`

	Outside     string `json:"outside,omitempty"`
	OutsidePort int    `json:"outsidePort,omitempty"`
	NoAES       bool   `json:"noAES,omitempty"`
}

func NewSessionKey() ([]byte, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	line, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", err
	}
	return priv.Seed(), keyLine(line), nil
}

func (r Record) Session(kind, id, token string, seed []byte) Session {
	return Session{Host: r.Host, Port: r.Port, Outside: r.Outside, OutsidePort: r.OutsidePort, User: r.User, HostKey: r.HostKey, Folder: r.Folder, Kind: kind, ID: id, Token: token, Seed: seed}
}

type Link struct {
	Session Session
	Log     func(format string, args ...any)

	mu      sync.Mutex
	client  *ssh.Client
	sockets map[string]string
	up      chan struct{}
	served  bool
	// anyBoot goes on after the server restarted, instead of saying so.
	anyBoot bool
	reason  string
	ping    pinger
}

func NewLink(s Session) *Link { return &Link{Session: s, up: make(chan struct{})} }

func (l *Link) logf(format string, args ...any) {
	if l.Log != nil {
		l.Log(format, args...)
	}
}

func (l *Link) sign(ctx context.Context) (*ssh.Client, error) {
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(l.Session.Seed))
	if err != nil {
		return nil, err
	}
	s := l.Session
	return dial(ctx, Target{Host: s.Host, Port: s.Port, Outside: s.Outside, OutsidePort: s.OutsidePort, NoAES: s.NoAES, User: s.User, HostKey: s.HostKey}, []ssh.AuthMethod{ssh.PublicKeys(signer)})
}

func (l *Link) command(ctx context.Context, client *ssh.Client, input []byte, line string) (string, error) {
	var in io.Reader
	if input != nil {
		in = bytes.NewReader(input)
	}
	out, err := readHelper(runOn(ctx, client, line, in))
	return out, leaseError(nil, l.Session.ID, out, err)
}

func (l *Link) Connect(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client, err := l.sign(ctx)
	if err != nil {
		return err
	}
	line := "serve"
	if l.served && !l.anyBoot {
		line = "serve again"
	}
	out, err := l.command(ctx, client, nil, line)
	if err != nil {
		_ = client.Close()
		return err
	}
	sockets := map[string]string{}
	for _, d := range parseDisks(out) {
		sockets[d.Name] = d.Socket
	}
	l.mu.Lock()
	l.client, l.sockets, l.served, l.reason = client, sockets, true, ""
	close(l.up)
	l.mu.Unlock()
	watch(client, func() {
		l.mu.Lock()
		if l.client == client {
			l.client, l.up = nil, make(chan struct{})
		}
		l.mu.Unlock()
	})
	return nil
}

func (l *Link) Up() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.client != nil
}

func (l *Link) Reason() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reason
}

func (l *Link) wait(ctx context.Context) (*ssh.Client, map[string]string, error) {
	l.mu.Lock()
	up := l.up
	l.mu.Unlock()
	select {
	case <-up:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.client == nil {
		return nil, nil, ErrOffline
	}
	return l.client, l.sockets, nil
}

func (l *Link) DialDisk(name string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		client, sockets, err := l.wait(ctx)
		if err != nil {
			return nil, err
		}
		if sockets[name] == "" {
			return nil, fmt.Errorf("the server has no disk %s", name)
		}
		return client.DialContext(ctx, "unix", sockets[name])
	}
}

func (l *Link) Keep(ctx context.Context) error {
	refused := 0
	for ctx.Err() == nil {
		client, _, err := l.wait(shortly(ctx, 10*time.Millisecond))
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			err = l.Connect(ctx)
			switch {
			case err == nil:
				refused = 0
				l.logf("the connection to the server is back")
				continue
			case errors.Is(err, ErrLost), errors.Is(err, ErrRestarted):
				return err
			case errors.Is(err, ErrAuth):
				if refused++; refused >= 2 {
					return ErrLost
				}
			}
			l.mu.Lock()
			l.reason = err.Error()
			l.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
			}
			continue
		}
		next := time.NewTimer(beatEvery)
		gone := make(chan struct{})
		go func() { _ = client.Wait(); close(gone) }()
		select {
		case <-ctx.Done():
			next.Stop()
			return nil
		case <-gone:
			next.Stop()
			for l.current() == client {
				time.Sleep(5 * time.Millisecond)
			}
			l.logf("the connection to the server was lost")
		case <-next.C:
			beat, cancel := context.WithTimeout(ctx, beatEvery)
			_, err := l.command(beat, client, nil, "beat")
			cancel()
			if errors.Is(err, ErrLost) {
				return err
			}
		}
	}
	return nil
}

func shortly(ctx context.Context, d time.Duration) context.Context {
	c, cancel := context.WithTimeout(ctx, d)
	context.AfterFunc(c, cancel)
	return c
}

func (l *Link) current() *ssh.Client {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.client
}

func (l *Link) Config(ctx context.Context, sealed []byte) error {
	client, _, err := l.wait(ctx)
	if err != nil {
		return err
	}
	_, err = l.command(ctx, client, sealed, "config")
	return err
}

func (l *Link) Release(ctx context.Context) error {
	for {
		client, _, err := l.wait(shortly(ctx, 10*time.Millisecond))
		if err != nil {
			if client, err = l.sign(ctx); err == nil {
				defer client.Close()
			}
		}
		if err == nil {
			_, err = l.command(ctx, client, nil, "release")
		}
		if err == nil || errors.Is(err, ErrLost) || errors.Is(err, ErrAuth) {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(2 * time.Second):
		}
	}
}

// Drop breaks the connection, so that Keep makes a new one.
func (l *Link) Drop() {
	if c := l.current(); c != nil {
		_ = c.Close()
	}
}

func (l *Link) Close() {
	l.mu.Lock()
	client := l.client
	l.client, l.up = nil, make(chan struct{})
	l.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
}

type Bridge struct {
	dir   string
	l     net.Listener
	dial  func(context.Context) (net.Conn, error)
	stop  context.CancelFunc
	conns sync.WaitGroup
	moved moved
	after func()
}

func NewBridge(dial func(context.Context) (net.Conn, error)) (*Bridge, error) {
	b := &Bridge{dial: dial}
	var err error
	if runtime.GOOS == "windows" {
		b.l, err = net.Listen("tcp", "127.0.0.1:0")
	} else {
		if b.dir, err = os.MkdirTemp("", "ec"); err != nil {
			return nil, err
		}
		b.l, err = net.Listen("unix", filepath.Join(b.dir, "d"))
	}
	if err != nil {
		if b.dir != "" {
			_ = os.RemoveAll(b.dir)
		}
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.stop = cancel
	go b.accept(ctx)
	return b, nil
}

func (b *Bridge) accept(ctx context.Context) {
	for {
		c, err := b.l.Accept()
		if err != nil {
			return
		}
		b.conns.Add(1)
		go func() {
			defer b.conns.Done()
			defer c.Close()
			wait, cancel := context.WithTimeout(ctx, 8*time.Second)
			remote, err := b.dial(wait)
			cancel()
			if err != nil {
				return
			}
			defer remote.Close()
			remote = countedConn{remote, &b.moved}
			stop := context.AfterFunc(ctx, func() { _ = c.Close(); _ = remote.Close() })
			defer stop()
			done := make(chan struct{}, 2)
			pipe := func(to, from net.Conn) {
				_, _ = io.CopyBuffer(struct{ io.Writer }{to}, struct{ io.Reader }{from}, make([]byte, 256<<10))
				done <- struct{}{}
			}
			go pipe(remote, c)
			go pipe(c, remote)
			<-done
		}()
	}
}

// Options are the QEMU options of this disk, each one starting with prefix.
func (b *Bridge) Options(prefix, export string) string {
	place := "server.type=unix," + prefix + "server.path=" + strings.ReplaceAll(b.l.Addr().String(), ",", ",,")
	if a, ok := b.l.Addr().(*net.TCPAddr); ok {
		place = fmt.Sprintf("server.type=inet,%sserver.host=127.0.0.1,%sserver.port=%d", prefix, prefix, a.Port)
	}
	return prefix + "driver=nbd," + prefix + place + "," + prefix + "export=" + export
}

func (b *Bridge) URL(export string) string {
	if a, ok := b.l.Addr().(*net.TCPAddr); ok {
		return fmt.Sprintf("nbd://127.0.0.1:%d/%s", a.Port, export)
	}
	return "nbd+unix:///" + export + "?socket=" + b.l.Addr().String()
}

func (b *Bridge) Close() {
	b.stop()
	_ = b.l.Close()
	b.conns.Wait()
	if b.after != nil {
		b.after()
	}
	if b.dir != "" {
		_ = os.RemoveAll(b.dir)
	}
}

func (l *Lease) Bridge(d Disk) (*Bridge, error) {
	return NewBridge(func(ctx context.Context) (net.Conn, error) { return l.conn.Dial(ctx, d.Socket) })
}
