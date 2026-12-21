package testboard

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"espcrypt/internal/espcrypt"
)

type Board struct {
	mu      sync.Mutex
	serial  string
	objects []*espcrypt.DataObject
	data    map[int][]byte
	keys    []espcrypt.SSHKey
	private map[int]ed25519.PrivateKey
	next    int
	Locked  bool
	Max     int
}

func New(serial string) *Board {
	return &Board{serial: serial, data: map[int][]byte{}, private: map[int]ed25519.PrivateKey{}, next: 1, Max: 32}
}

func (b *Board) Clone() *Board {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := New(b.serial)
	c.next, c.Max = b.next, b.Max
	for _, o := range b.objects {
		o := *o
		c.objects = append(c.objects, &o)
		c.data[o.ID] = bytes.Clone(b.data[o.ID])
	}
	c.keys = append(c.keys, b.keys...)
	for id, k := range b.private {
		c.private[id] = k
	}
	return c
}

func (b *Board) PinVerified() bool { return !b.Locked }
func (b *Board) Serial() string    { return b.serial }
func (b *Board) NewKeyfileBytes(n int) ([]byte, error) {
	k := make([]byte, n)
	_, err := rand.Read(k)
	return k, err
}

func (b *Board) ListDataObjects() ([]*espcrypt.DataObject, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]*espcrypt.DataObject, len(b.objects))
	for i, o := range b.objects {
		c := *o
		out[i] = &c
	}
	return out, nil
}

func (b *Board) full() bool { return len(b.objects)+len(b.keys) >= b.Max }

func (b *Board) CreateDataObject(label, app string, private bool, data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.full() {
		return 0, errors.New("all storage places are in use; delete an item first")
	}
	if len(data) > 4096 {
		return 0, errors.New("invalid keyfile, empty name, or storage limit reached")
	}
	id := b.next
	b.next++
	b.objects = append(b.objects, &espcrypt.DataObject{ID: id, FID: fmt.Sprintf("EV%04X", id), Label: label, App: app, Private: private, Size: len(data)})
	b.data[id] = bytes.Clone(data)
	return id, nil
}

func (b *Board) ReadDataObject(id byte) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d, ok := b.data[int(id)]; ok {
		return bytes.Clone(d), nil
	}
	return nil, errors.New("no such object")
}

func (b *Board) DeleteDataObject(id byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, o := range b.objects {
		if o.ID == int(id) {
			b.objects = append(b.objects[:i:i], b.objects[i+1:]...)
			delete(b.data, int(id))
			return nil
		}
	}
	for i, k := range b.keys {
		if k.ID == int(id) {
			b.keys = append(b.keys[:i:i], b.keys[i+1:]...)
			delete(b.private, int(id))
			return nil
		}
	}
	return errors.New("no such object")
}

func (b *Board) RenameDataObject(id byte, label string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, o := range b.objects {
		if o.ID == int(id) {
			o.Label = label
			return nil
		}
	}
	return errors.New("no such object")
}

func (b *Board) ListSSHKeys() ([]espcrypt.SSHKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]espcrypt.SSHKey(nil), b.keys...), nil
}

func (b *Board) NewSSHKey(label, alg string, _ int) (espcrypt.SSHKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.full() {
		return espcrypt.SSHKey{}, errors.New("all storage places are in use; delete an item first")
	}
	if alg != espcrypt.AlgEd25519 {
		return espcrypt.SSHKey{}, errors.New("this test board makes only Ed25519 keys")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return espcrypt.SSHKey{}, err
	}
	id := b.next
	b.next++
	k := espcrypt.SSHKey{ID: id, Label: label, Public: pub, Key: &espcrypt.RSAKey{ID: id, Label: label, Alg: alg, Private: true, SSH: true, Public: pub}}
	b.keys = append(b.keys, k)
	b.private[id] = priv
	return k, nil
}

func (b *Board) Signer(k espcrypt.SSHKey) crypto.Signer { return signer{b, k} }

func (b *Board) Objects() int { b.mu.Lock(); defer b.mu.Unlock(); return len(b.objects) }
func (b *Board) Keys() int    { b.mu.Lock(); defer b.mu.Unlock(); return len(b.keys) }

type signer struct {
	b *Board
	k espcrypt.SSHKey
}

func (s signer) Public() crypto.PublicKey { return s.k.Public }

func (s signer) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	if s.b.Locked {
		return nil, errors.New("VAULT_LOCKED")
	}
	p, ok := s.b.private[s.k.ID]
	if !ok {
		return nil, errors.New("no such key")
	}
	return ed25519.Sign(p, digest), nil
}

type Wire struct {
	l      net.Listener
	target string
	mu     sync.Mutex
	conns  map[net.Conn]bool
	cut    bool
	delay  time.Duration
	rate   int
}

func NewWire(target string) (*Wire, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	w := &Wire{l: l, target: target, conns: map[net.Conn]bool{}}
	go w.accept()
	return w, nil
}

func (w *Wire) Port() int { return w.l.Addr().(*net.TCPAddr).Port }

func (w *Wire) Slow(delay time.Duration, bytesPerSecond int) {
	w.mu.Lock()
	w.delay, w.rate = delay, bytesPerSecond
	w.mu.Unlock()
}

func (w *Wire) Cut(on bool) {
	w.mu.Lock()
	w.cut = on
	w.mu.Unlock()
}

func (w *Wire) Kill() {
	w.mu.Lock()
	for c := range w.conns {
		_ = c.Close()
	}
	w.conns = map[net.Conn]bool{}
	w.mu.Unlock()
}

func (w *Wire) Close() { _ = w.l.Close(); w.Kill() }

func (w *Wire) isCut() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.cut }

func (w *Wire) accept() {
	for {
		c, err := w.l.Accept()
		if err != nil {
			return
		}
		go func() {
			for w.isCut() {
				time.Sleep(50 * time.Millisecond)
			}
			s, err := net.Dial("tcp", w.target)
			if err != nil {
				_ = c.Close()
				return
			}
			w.mu.Lock()
			w.conns[c], w.conns[s] = true, true
			w.mu.Unlock()
			go w.pump(c, s)
			go w.pump(s, c)
		}()
	}
}

type parcel struct {
	data []byte
	due  time.Time
}

func (w *Wire) pump(from, to net.Conn) {
	queue := make(chan parcel, 4096)
	go func() {
		defer to.Close()
		free := time.Now()
		for p := range queue {
			w.mu.Lock()
			rate := w.rate
			w.mu.Unlock()
			if d := time.Until(p.due); d > 0 {
				time.Sleep(d)
			}
			if rate > 0 {
				if now := time.Now(); free.Before(now) {
					free = now
				}
				free = free.Add(time.Duration(float64(len(p.data)) / float64(rate) * float64(time.Second)))
				if d := time.Until(free); d > time.Millisecond {
					time.Sleep(d)
				}
			}
			for w.isCut() {
				time.Sleep(20 * time.Millisecond)
			}
			if _, err := to.Write(p.data); err != nil {
				_ = from.Close()
				for range queue {
				}
				return
			}
		}
	}()
	defer close(queue)
	buf := make([]byte, 64<<10)
	for {
		n, err := from.Read(buf)
		if n > 0 {
			w.mu.Lock()
			d := w.delay
			w.mu.Unlock()
			queue <- parcel{bytes.Clone(buf[:n]), time.Now().Add(d)}
		}
		if err != nil {
			return
		}
	}
}
