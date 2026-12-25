package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"espcrypt/internal/vault"

	"github.com/pkg/sftp"
)

const chunkSize = 1 << 20

type ContainerConfig struct {
	Name    string          `json:"name"`
	Size    int64           `json:"size"`
	Created int64           `json:"created"`
	Meta    json.RawMessage `json:"meta"`
}

type ContainerView struct {
	ID         string `json:"id"`
	Server     string `json:"server"`
	ServerName string `json:"serverName"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	Used       int64  `json:"used"`
	Created    int64  `json:"created"`
	Owner      *Owner `json:"owner"`
	Open       bool   `json:"open"`
	Path       string `json:"path"`
	Error      string `json:"error"`

	Meta json.RawMessage `json:"-"`
}

type checkout struct {
	Session string          `json:"session"`
	Config  ContainerConfig `json:"config"`
	Hashes  []byte          `json:"hashes"`
	File    string          `json:"file"`
	Ready   bool            `json:"ready"`
}

type Progress func(done, total int64)

func (m *Manager) checkoutDir(r Record, id string) string {
	return filepath.Join(m.WorkDir, "containers", r.ID+"-"+id)
}

func (m *Manager) loadCheckout(r Record, id string) (*checkout, error) {
	data, err := os.ReadFile(filepath.Join(m.checkoutDir(r, id), "state"))
	if err != nil {
		return nil, err
	}
	plain, err := Open(r.Derive("checkout", id), id, data)
	if err != nil {
		return nil, err
	}
	var c checkout
	return &c, json.Unmarshal(plain, &c)
}

func (m *Manager) saveCheckout(r Record, id string, c *checkout) error {
	plain, err := json.Marshal(c)
	if err != nil {
		return err
	}
	sealed, err := Seal(r.Derive("checkout", id), id, plain)
	if err != nil {
		return err
	}
	dir := m.checkoutDir(r, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "state.new")
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "state"))
}

func (m *Manager) Containers(ctx context.Context, server string) ([]ContainerView, error) {
	r, conn, err := m.Open(server)
	if err != nil {
		return nil, err
	}
	items, err := m.Items(ctx, r, conn, Containers)
	if err != nil {
		return nil, err
	}
	found := make([]*ContainerView, len(items))
	index := make([]int, len(items))
	for i := range items {
		index[i] = i
	}
	each(index, 8, func(i int) {
		it := items[i]
		if it.Version == ExpectNone {
			return
		}
		v := &ContainerView{ID: it.ID, Server: r.ID, ServerName: r.Name, Owner: it.Owner, Used: it.Used}
		var c ContainerConfig
		if err := m.ReadConfig(ctx, r, conn, Containers, it.ID, &c); err != nil {
			v.Name, v.Error = "Vault "+it.ID, err.Error()
		} else {
			v.Name, v.Size, v.Created, v.Meta = c.Name, c.Size, c.Created, c.Meta
		}
		if out, err := m.loadCheckout(r, it.ID); err == nil && it.Owner != nil && it.Owner.Session == out.Session {
			it.Owner.Mine, v.Open = true, out.Ready
			v.Path = filepath.Join(m.checkoutDir(r, it.ID), out.File)
		}
		m.Settle(it.Owner)
		found[i] = v
	})
	out := []ContainerView{}
	for _, v := range found {
		if v != nil {
			out = append(out, *v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

var zeroChunk = sha256.Sum256(make([]byte, chunkSize))

func chunks(size int64) int { return int((size + chunkSize - 1) / chunkSize) }

func hashChunks(ctx context.Context, f io.ReaderAt, size int64) ([]byte, error) {
	out := make([]byte, chunks(size)*sha256.Size)
	var failed atomic.Pointer[error]
	index := make([]int, chunks(size))
	for i := range index {
		index[i] = i
	}
	each(index, 6, func(i int) {
		if ctx.Err() != nil || failed.Load() != nil {
			return
		}
		buf := make([]byte, min(chunkSize, size-int64(i)*chunkSize))
		if _, err := f.ReadAt(buf, int64(i)*chunkSize); err != nil && !errors.Is(err, io.EOF) {
			failed.Store(&err)
			return
		}
		sum := sha256.Sum256(buf)
		copy(out[i*sha256.Size:], sum[:])
	})
	if p := failed.Load(); p != nil {
		return nil, *p
	}
	return out, ctx.Err()
}

func emptyHashes(size int64) []byte {
	out := bytes.Repeat(zeroChunk[:], chunks(size))
	if rest := size % chunkSize; rest != 0 {
		sum := sha256.Sum256(make([]byte, rest))
		copy(out[len(out)-sha256.Size:], sum[:])
	}
	return out
}

// inOrder is for a copy with several blocks at once: one report at a time, and
// never back.
func (p Progress) inOrder() Progress {
	if p == nil {
		return func(int64, int64) {}
	}
	var mu sync.Mutex
	var most int64
	return func(done, total int64) {
		mu.Lock()
		defer mu.Unlock()
		if done > most {
			most = done
			p(done, total)
		}
	}
}

// sendChunks sends every block of f that is not in target yet. Without after,
// the hashes of f, it finds out while it reads.
func sendChunks(ctx context.Context, files *sftp.Client, target string, f io.ReaderAt, size int64, before, after []byte, progress Progress) error {
	remote, err := files.OpenFile(target, os.O_RDWR)
	if err != nil {
		return err
	}
	defer remote.Close()
	var changed []int
	for i := range chunks(size) {
		if after == nil || !bytes.Equal(before[i*sha256.Size:(i+1)*sha256.Size], after[i*sha256.Size:(i+1)*sha256.Size]) {
			changed = append(changed, i)
		}
	}
	var done atomic.Int64
	var failed atomic.Pointer[error]
	total := int64(len(changed)) * chunkSize
	progress = progress.inOrder()
	each(changed, 8, func(i int) {
		if ctx.Err() != nil || failed.Load() != nil {
			return
		}
		at := int64(i) * chunkSize
		buf := make([]byte, min(chunkSize, size-at))
		_, err := f.ReadAt(buf, at)
		if err == nil || errors.Is(err, io.EOF) {
			err = nil
			there := false
			if after == nil {
				sum := sha256.Sum256(buf)
				there = bytes.Equal(before[i*sha256.Size:(i+1)*sha256.Size], sum[:])
			}
			if !there {
				_, err = remote.WriteAt(buf, at)
			}
		}
		if err != nil {
			failed.Store(&err)
			return
		}
		progress(done.Add(chunkSize), total)
	})
	if p := failed.Load(); p != nil {
		return *p
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	syncFile(files, remote)
	return nil
}

func (m *Manager) AddContainer(ctx context.Context, server, file string, c ContainerConfig, progress Progress) (string, error) {
	name, err := cleanName(c.Name)
	if err != nil {
		return "", err
	}
	r, conn, err := m.Open(server)
	if err != nil {
		return "", err
	}
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	c.Name, c.Size = name, info.Size()
	if c.Created == 0 {
		c.Created = time.Now().Unix()
	}
	out, err := conn.Helper(ctx, "check")
	if err != nil {
		return "", err
	}
	if free, _ := parseFree(out); free < c.Size {
		return "", fmt.Errorf("the server has %s free, and this vault needs %s", human(free), human(c.Size))
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return "", err
	}
	id := newID()
	if err := m.MakeImage(ctx, conn, Containers, id, "disk", c.Size); err != nil {
		return "", err
	}
	err = sendChunks(ctx, files, r.Path(Containers, id, "disk.img"), f, c.Size, emptyHashes(c.Size), nil, progress)
	if err == nil {
		err = m.WriteConfig(ctx, r, conn, Containers, id, "0", c)
	}
	if err != nil {
		_, _ = conn.Helper(context.WithoutCancel(ctx), "drop", Containers, id, "0")
		return "", err
	}
	m.logf("info", "[Server] The vault %s is now on %s", c.Name, r.Name)
	m.changed()
	return id, nil
}

func human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%d MB", n>>20)
	}
	return fmt.Sprintf("%d KB", n>>10)
}

func (m *Manager) CheckOut(ctx context.Context, server, id string, take bool, progress Progress) (string, ContainerConfig, error) {
	var c ContainerConfig
	if m.WorkDir == "" {
		return "", c, errors.New("no folder for working copies")
	}
	r, conn, err := m.Open(server)
	if err != nil {
		return "", c, err
	}
	dir := m.checkoutDir(r, id)
	if have, err := m.loadCheckout(r, id); err == nil && have.Ready {
		file := filepath.Join(dir, have.File)
		if _, err := os.Stat(file); err == nil {
			lease := &Lease{Kind: Containers, ID: id, Session: have.Session, record: r, conn: conn, m: m}
			if err := lease.Beat(ctx); err == nil {
				m.keepLease(r, lease)
				return file, have.Config, nil
			} else if !errors.Is(err, ErrLost) {
				return "", c, err
			}
			if _, err := m.CheckIn(ctx, server, id, progress); err != nil {
				return "", c, err
			}
		}
	}
	if err := m.ReadConfig(ctx, r, conn, Containers, id, &c); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = errors.New("this vault is no longer on the server")
		}
		return "", c, err
	}
	if free, ok := vault.FreeSpace(m.WorkDir); ok && free < c.Size+(64<<20) {
		return "", c, fmt.Errorf("this computer has %s free, and a working copy of this vault needs %s", human(free), human(c.Size))
	}
	session := NewSession()
	lease, err := m.AcquireHere(ctx, r, conn, Containers, id, session, "", take)
	if err != nil {
		return "", c, err
	}
	state := &checkout{Session: session, Config: c, File: SafeLocalName(c.Name, "windows") + ".hc32"}
	target := filepath.Join(dir, state.File)
	err = func() error {
		_ = os.RemoveAll(dir)
		if err := m.saveCheckout(r, id, state); err != nil {
			return err
		}
		m.keepLease(r, lease)
		size, hashes, err := fetch(ctx, conn, r.Path(Containers, id, "disk.img"), target, progress)
		if err != nil {
			return err
		}
		if state.Hashes = hashes; size != c.Size {
			f, err := os.Open(target)
			if err != nil {
				return err
			}
			defer f.Close()
			if state.Hashes, err = hashChunks(ctx, f, c.Size); err != nil {
				return err
			}
		}
		state.Ready = true
		return m.saveCheckout(r, id, state)
	}()
	if err != nil {
		m.stopLease(r, id)
		_ = lease.Release(context.WithoutCancel(ctx))
		_ = os.RemoveAll(dir)
		return "", c, err
	}
	m.changed()
	return target, c, nil
}

// fetch copies a file of the server to this computer, eight blocks at a time,
// and gives its size and the hash of every block.
func fetch(ctx context.Context, conn *Conn, from, to string, progress Progress) (int64, []byte, error) {
	files, err := conn.SFTP(ctx)
	if err != nil {
		return 0, nil, err
	}
	src, err := files.Open(from)
	if err != nil {
		return 0, nil, err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return 0, nil, err
	}
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, nil, err
	}
	size := info.Size()
	progress = progress.inOrder()
	hashes := make([]byte, chunks(size)*sha256.Size)
	index := make([]int, chunks(size))
	for i := range index {
		index[i] = i
	}
	var done atomic.Int64
	var failed atomic.Pointer[error]
	spare := sync.Pool{New: func() any { return new([chunkSize]byte) }}
	each(index, 8, func(i int) {
		if ctx.Err() != nil || failed.Load() != nil {
			return
		}
		block := spare.Get().(*[chunkSize]byte)
		defer spare.Put(block)
		at := int64(i) * chunkSize
		buf := block[:min(chunkSize, size-at)]
		n, err := src.ReadAt(buf, at)
		if n == len(buf) {
			sum := sha256.Sum256(buf)
			copy(hashes[i*sha256.Size:], sum[:])
			_, err = dst.WriteAt(buf, at)
		} else if err == nil || errors.Is(err, io.EOF) {
			err = fmt.Errorf("the file on the server ended after %d of %d bytes", at+int64(n), size)
		}
		if err != nil {
			failed.Store(&err)
			return
		}
		progress(done.Add(int64(n)), size)
	})
	err = dst.Close()
	if p := failed.Load(); p != nil {
		err = *p
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return size, hashes, err
}

func (m *Manager) keepLease(r Record, l *Lease) {
	ctx, cancel := context.WithCancel(context.Background())
	key := r.ID + "/" + l.ID
	m.mu.Lock()
	if old := m.leases[key]; old != nil {
		old()
	}
	m.leases[key] = cancel
	m.mu.Unlock()
	go l.keep(ctx, func(error) {
		m.logf("warn", "[Server] A vault that was open here was taken over by another computer")
		if m.OnTaken != nil {
			m.OnTaken(r.ID, l.ID)
		}
	})
}

func (m *Manager) stopLease(r Record, id string) {
	key := r.ID + "/" + id
	m.mu.Lock()
	if stop := m.leases[key]; stop != nil {
		stop()
		delete(m.leases, key)
	}
	m.mu.Unlock()
}

func (m *Manager) CheckIn(ctx context.Context, server, id string, progress Progress) (string, error) {
	r, conn, err := m.Open(server)
	if err != nil {
		return "", err
	}
	state, err := m.loadCheckout(r, id)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	dir := m.checkoutDir(r, id)
	lease := &Lease{Kind: Containers, ID: id, Session: state.Session, record: r, conn: conn, m: m}
	finish := func() error {
		m.stopLease(r, id)
		if err := lease.Release(ctx); err != nil {
			return err
		}
		m.changed()
		return os.RemoveAll(dir)
	}
	if !state.Ready {
		return "", finish()
	}
	f, err := os.Open(filepath.Join(dir, state.File))
	if errors.Is(err, os.ErrNotExist) {
		return "", finish()
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	after, err := hashChunks(ctx, f, state.Config.Size)
	if err != nil {
		return "", err
	}
	same := bytes.Equal(after, state.Hashes)
	err = lease.Beat(ctx)
	if err == nil && !same {
		err = m.sendBack(ctx, r, conn, lease, f, state, after, progress)
	}
	if errors.Is(err, ErrLost) {
		_ = f.Close()
		m.stopLease(r, id)
		if same {
			return "", os.RemoveAll(dir)
		}
		copied := state.Config
		copied.Name = conflictName(copied.Name, m.pc(), time.Now(), 0)
		if _, err := m.AddContainer(ctx, server, filepath.Join(dir, state.File), copied, progress); err != nil {
			return "", err
		}
		m.logf("warn", "[Server] %s was taken over by another computer; your version is saved as %s", state.Config.Name, copied.Name)
		return copied.Name, os.RemoveAll(dir)
	}
	if err != nil {
		return "", err
	}
	_ = f.Close()
	return "", finish()
}

func (m *Manager) sendBack(ctx context.Context, r Record, conn *Conn, lease *Lease, f *os.File, state *checkout, after []byte, progress Progress) error {
	files, err := conn.SFTP(ctx)
	if err != nil {
		return err
	}
	tmp := r.Path(".espcrypt", "tmp", randomToken(12))
	if _, err := conn.Helper(ctx, "copy", r.Path(Containers, lease.ID, "disk.img"), tmp); err != nil {
		return err
	}
	err = sendChunks(ctx, files, tmp, f, state.Config.Size, state.Hashes, after, progress)
	if err == nil {
		err = lease.Swap(ctx, tmp)
	}
	if err != nil {
		_, _ = conn.Helper(context.WithoutCancel(ctx), "rm", tmp)
	}
	return err
}

func (m *Manager) RenameContainer(ctx context.Context, server, id, name string) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	r, conn, err := m.Open(server)
	if err != nil {
		return err
	}
	var c ContainerConfig
	if err := m.ReadConfig(ctx, r, conn, Containers, id, &c); err != nil {
		return err
	}
	c.Name = name
	if err := m.writeContainer(ctx, r, conn, id, c); err != nil {
		return err
	}
	m.changed()
	return nil
}

// writeContainer saves the settings of a vault that is free, or that is in use
// by this computer.
func (m *Manager) writeContainer(ctx context.Context, r Record, conn *Conn, id string, c ContainerConfig) error {
	session := "0"
	liveMu.Lock()
	if open := liveOpen[liveKey(r.ID, id)]; open != nil {
		session = open.session
	}
	liveMu.Unlock()
	if session == "0" {
		if have, err := m.loadCheckout(r, id); err == nil {
			session = have.Session
		}
	}
	return m.WriteItem(ctx, r, conn, Containers, id, session, c)
}

// SaveMeta replaces what the vault itself needs to open (which keyfile, and
// whether it has a password).
func (m *Manager) SaveMeta(ctx context.Context, server, id string, meta json.RawMessage) error {
	r, conn, err := m.Open(server)
	if err != nil {
		return err
	}
	var c ContainerConfig
	if err := m.ReadConfig(ctx, r, conn, Containers, id, &c); err != nil {
		return err
	}
	c.Meta = meta
	return m.writeContainer(ctx, r, conn, id, c)
}

// WriteItem saves settings with the given session. A lease this computer left
// behind does not stand in the way.
func (m *Manager) WriteItem(ctx context.Context, r Record, conn *Conn, kind, id, session string, c any) error {
	err := m.WriteConfig(ctx, r, conn, kind, id, session, c)
	if !errors.Is(err, ErrLost) {
		return err
	}
	l, err := m.AcquireHere(ctx, r, conn, kind, id, NewSession(), "", false)
	if err != nil {
		return err
	}
	err = m.WriteConfig(ctx, r, conn, kind, id, l.Session, c)
	if rerr := l.Release(context.WithoutCancel(ctx)); err == nil {
		err = rerr
	}
	return err
}

// DropContainer deletes a vault from the server; force also when another
// computer has it open.
func (m *Manager) DropContainer(ctx context.Context, server, id string, force bool) error {
	r, conn, err := m.Open(server)
	if err != nil {
		return err
	}
	if have, err := m.loadCheckout(r, id); err == nil {
		m.stopLease(r, id)
		old := &Lease{Kind: Containers, ID: id, Session: have.Session, record: r, conn: conn, m: m}
		if err := old.Release(ctx); err != nil {
			return err
		}
		_ = os.RemoveAll(m.checkoutDir(r, id))
	}
	if err := m.DropItem(ctx, r, conn, Containers, id, force); err != nil {
		return err
	}
	m.changed()
	return nil
}

func (m *Manager) FreeContainer(ctx context.Context, server, id string) error {
	r, conn, err := m.Open(server)
	if err != nil {
		return err
	}
	state, err := m.loadCheckout(r, id)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	m.stopLease(r, id)
	lease := &Lease{Kind: Containers, ID: id, Session: state.Session, record: r, conn: conn, m: m}
	if err := lease.Release(ctx); err != nil && !errors.Is(err, ErrLost) {
		return err
	}
	m.changed()
	return os.RemoveAll(m.checkoutDir(r, id))
}

func (m *Manager) ContainerConfig(ctx context.Context, server, id string) (ContainerConfig, error) {
	var c ContainerConfig
	r, conn, err := m.Open(server)
	if err != nil {
		return c, err
	}
	return c, m.ReadConfig(ctx, r, conn, Containers, id, &c)
}

type Pending struct {
	Server string `json:"server"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	File   string `json:"file"`
}

func (m *Manager) PendingContainers(server string) []Pending {
	r, err := m.record(server)
	if err != nil {
		return nil
	}
	dirs, _ := filepath.Glob(filepath.Join(m.WorkDir, "containers", r.ID+"-*"))
	var out []Pending
	for _, d := range dirs {
		id := strings.TrimPrefix(filepath.Base(d), r.ID+"-")
		c, err := m.loadCheckout(r, id)
		if err != nil {
			continue
		}
		out = append(out, Pending{Server: r.ID, ID: id, Name: c.Config.Name, File: filepath.Join(d, c.File)})
	}
	return out
}

// samePC compares computer names loosely: case, spaces and a domain suffix do
// not matter.
func samePC(a, b string) bool {
	norm := func(s string) string {
		s, _, _ = strings.Cut(strings.TrimSpace(s), ".")
		return strings.ToLower(s)
	}
	return norm(a) != "" && norm(a) == norm(b)
}
