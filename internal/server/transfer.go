package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pkg/sftp"
)

const (
	PolicyReplace = "replace"
	PolicyKeep    = "keep"
	PolicySkip    = "skip"

	TransferRunning   = "running"
	TransferDone      = "done"
	TransferFailed    = "failed"
	TransferCancelled = "cancelled"
)

var (
	transferWorkers = 4
	patience        = 5 * time.Minute
)

type TransferRequest struct {
	Kind   string   `json:"kind"`
	From   string   `json:"from"`
	Paths  []string `json:"paths"`
	To     string   `json:"to"`
	Dir    string   `json:"dir"`
	Policy string   `json:"policy"`
}

type Transfer struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	From      string   `json:"from"`
	To        string   `json:"to"`
	Dir       string   `json:"dir"`
	Title     string   `json:"title"`
	State     string   `json:"state"`
	Current   string   `json:"current"`
	Note      string   `json:"note"`
	Done      int64    `json:"done"`
	Total     int64    `json:"total"`
	FilesDone int      `json:"filesDone"`
	Files     int      `json:"files"`
	Skipped   int      `json:"skipped"`
	Speed     float64  `json:"speed"`
	Errors    []string `json:"errors"`
	Names     []string `json:"names"`
	Started   int64    `json:"started"`
	Ended     int64    `json:"ended"`
}

type transfer struct {
	m      *Manager
	req    TransferRequest
	cancel context.CancelFunc
	done   chan struct{}

	mu    sync.Mutex
	state Transfer
	told  time.Time
	begun time.Time
}

func (t *transfer) snapshot() Transfer {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.state
	s.Errors = append([]string{}, s.Errors...)
	s.Names = append([]string{}, s.Names...)
	return s
}

func (t *transfer) change(now bool, fn func(*Transfer)) {
	t.mu.Lock()
	fn(&t.state)
	if passed := time.Since(t.begun).Seconds(); passed > 0.5 {
		t.state.Speed = float64(t.state.Done) / passed
	}
	tell := now || time.Since(t.told) > 200*time.Millisecond
	if tell {
		t.told = time.Now()
	}
	t.mu.Unlock()
	if tell && t.m.OnTransfer != nil {
		t.m.OnTransfer(t.snapshot())
	}
}

func (m *Manager) Conflicts(ctx context.Context, req TransferRequest) ([]string, error) {
	if req.Kind == "delete" {
		return []string{}, nil
	}
	src, err := m.Place(req.From)
	if err != nil {
		return nil, err
	}
	dst, err := m.Place(req.To)
	if err != nil {
		return nil, err
	}
	have, err := dst.List(ctx, req.Dir)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, e := range have {
		names[e.Name] = true
	}
	out := []string{}
	for _, p := range req.Paths {
		dir, base := src.Split(p)
		if req.From == req.To && dir == cleanDir(req.To, req.Dir) {
			continue
		}
		if names[dst.SafeName(base)] {
			out = append(out, dst.SafeName(base))
		}
	}
	return out, nil
}

func cleanDir(place, dir string) string {
	if place == LocalPlace {
		return filepath.Clean(dir)
	}
	return cleanRemote(dir)
}

func (m *Manager) StartTransfer(req TransferRequest) (Transfer, error) {
	if len(req.Paths) == 0 {
		return Transfer{}, errors.New("nothing is selected")
	}
	switch req.Kind {
	case "copy", "move":
	case "delete":
		req.To, req.Dir = req.From, ""
	default:
		return Transfer{}, errors.New("unknown action")
	}
	if req.From == LocalPlace && (req.Kind != "copy" || req.To == LocalPlace) {
		return Transfer{}, errors.New("files on this computer stay where they are")
	}
	src, err := m.Place(req.From)
	if err != nil {
		return Transfer{}, err
	}
	if _, err := m.Place(req.To); err != nil {
		return Transfer{}, err
	}
	_, first := src.Split(req.Paths[0])
	title := first
	if len(req.Paths) > 1 {
		title = fmt.Sprintf("%d items", len(req.Paths))
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &transfer{m: m, req: req, cancel: cancel, done: make(chan struct{}), begun: time.Now()}
	t.state = Transfer{ID: newID(), Kind: req.Kind, From: req.From, To: req.To, Dir: req.Dir, Title: title, State: TransferRunning, Started: time.Now().Unix()}
	m.mu.Lock()
	m.transfers = append(m.transfers, t)
	m.mu.Unlock()
	go func() {
		defer close(t.done)
		defer cancel()
		err := t.run(ctx)
		t.change(true, func(s *Transfer) {
			s.Ended, s.Current, s.Note = time.Now().Unix(), "", ""
			switch {
			case ctx.Err() != nil:
				s.State = TransferCancelled
			case err != nil:
				s.State = TransferFailed
				s.Errors = append([]string{err.Error()}, s.Errors...)
			case len(s.Errors) > 0:
				s.State = TransferFailed
			default:
				s.State = TransferDone
			}
		})
		if s := t.snapshot(); s.State == TransferFailed {
			m.logf("error", "[Server] %s of %s failed: %s", s.Kind, s.Title, strings.Join(s.Errors, "; "))
		}
	}()
	return t.snapshot(), nil
}

func (m *Manager) findTransfer(id string) *transfer {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.transfers {
		if t.state.ID == id {
			return t
		}
	}
	return nil
}

func (m *Manager) Transfers() []Transfer {
	m.mu.Lock()
	list := append([]*transfer{}, m.transfers...)
	m.mu.Unlock()
	out := make([]Transfer, 0, len(list))
	for _, t := range list {
		out = append(out, t.snapshot())
	}
	return out
}

func (m *Manager) CancelTransfer(id string) {
	if t := m.findTransfer(id); t != nil {
		t.cancel()
	}
}

func (m *Manager) ClearTransfers() {
	m.mu.Lock()
	defer m.mu.Unlock()
	keep := m.transfers[:0]
	for _, t := range m.transfers {
		select {
		case <-t.done:
		default:
			keep = append(keep, t)
		}
	}
	m.transfers = keep
}

func (m *Manager) WaitTransfer(ctx context.Context, id string) (Transfer, error) {
	t := m.findTransfer(id)
	if t == nil {
		return Transfer{}, errors.New("there is no such transfer")
	}
	select {
	case <-t.done:
		return t.snapshot(), nil
	case <-ctx.Done():
		t.cancel()
		<-t.done
		return t.snapshot(), ctx.Err()
	}
}

func (m *Manager) busyWith(place string) bool {
	for _, t := range m.Transfers() {
		if t.State == TransferRunning && (t.From == place || t.To == place) {
			return true
		}
	}
	return false
}

func (m *Manager) stopTransfers(servers map[string]bool) {
	var list, keep []*transfer
	m.mu.Lock()
	for _, t := range m.transfers {
		if servers[placeServer(t.req.From)] || servers[placeServer(t.req.To)] {
			list = append(list, t)
		} else {
			keep = append(keep, t)
		}
	}
	m.transfers = keep
	m.mu.Unlock()
	for _, t := range list {
		t.cancel()
	}
	for _, t := range list {
		select {
		case <-t.done:
		case <-time.After(5 * time.Second):
		}
	}
}

func offline(err error) bool {
	if err == nil || errors.Is(err, ErrClosed) || errors.Is(err, ErrHostKey) || errors.Is(err, ErrAuth) || errors.Is(err, context.Canceled) {
		return false
	}
	var op *net.OpError
	return errors.Is(err, ErrOffline) || errors.Is(err, sftp.ErrSSHFxConnectionLost) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) || errors.As(err, &op) || errors.Is(err, syscall.EPIPE) || strings.Contains(err.Error(), "connection lost")
}

func again(ctx context.Context, waiting func(bool), fn func() error) error {
	till := time.Now().Add(patience)
	for wait := 500 * time.Millisecond; ; wait = min(wait*2, 5*time.Second) {
		err := fn()
		if err == nil || ctx.Err() != nil || !offline(err) || time.Now().After(till) {
			waiting(false)
			return err
		}
		waiting(true)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (t *transfer) again(ctx context.Context, fn func() error) error {
	return again(ctx, func(on bool) {
		t.change(on, func(s *Transfer) {
			s.Note = ""
			if on {
				s.Note = "Waiting for the server"
			}
		})
	}, fn)
}

func (t *transfer) fail(name string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	t.change(false, func(s *Transfer) {
		if len(s.Errors) < 50 {
			s.Errors = append(s.Errors, name+": "+plainError(err))
		}
	})
}

func plainError(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "you have no permission for this"
	case errors.Is(err, os.ErrNotExist):
		return "it is no longer there"
	case errors.Is(err, syscall.ENOSPC):
		return "the disk is full"
	}
	return err.Error()
}

func unique(ctx context.Context, fs FS, dir, name string) (string, error) {
	list, err := fs.List(ctx, dir)
	if err != nil {
		return "", err
	}
	have := map[string]bool{}
	for _, e := range list {
		have[strings.ToLower(e.Name)] = true
	}
	return freeName(have, name), nil
}

func freeName(have map[string]bool, name string) string {
	if !have[strings.ToLower(name)] {
		return name
	}
	ext := extension(name)
	stem := strings.TrimSuffix(name, ext)
	for n := 2; ; n++ {
		if next := shorten(stem, fmt.Sprintf(" (%d)", n)+ext); !have[strings.ToLower(next)] {
			return next
		}
	}
}

func extension(name string) string {
	ext := filepath.Ext(name)
	if ext == name || len(ext) > 12 {
		return ""
	}
	if strings.HasSuffix(strings.TrimSuffix(name, ext), ".tar") {
		return ".tar" + ext
	}
	return ext
}

func shorten(stem, tail string) string {
	for len(stem)+len(tail) > 255 {
		r := []rune(stem)
		stem = string(r[:len(r)-1])
	}
	return stem + tail
}

func (t *transfer) place(name string) (FS, error) { return t.m.Place(name) }

func (t *transfer) run(ctx context.Context) error {
	src, err := t.place(t.req.From)
	if err != nil {
		return err
	}
	if t.req.Kind == "delete" {
		t.change(true, func(s *Transfer) { s.Files = len(t.req.Paths) })
		for _, p := range t.req.Paths {
			_, base := src.Split(p)
			t.change(false, func(s *Transfer) { s.Current = base })
			err := t.again(ctx, func() error {
				src, err := t.place(t.req.From)
				if err != nil {
					return err
				}
				if err := src.Remove(ctx, p, false); !errors.Is(err, os.ErrNotExist) {
					return err
				}
				return nil
			})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				t.fail(base, err)
				continue
			}
			t.change(false, func(s *Transfer) { s.FilesDone++ })
		}
		return nil
	}
	if t.req.From == t.req.To {
		t.change(true, func(s *Transfer) { s.Files = len(t.req.Paths) })
		for _, p := range t.req.Paths {
			_, base := src.Split(p)
			t.change(true, func(s *Transfer) { s.Current = base })
			if err := t.inside(ctx, src, p, src.Join(t.req.Dir, base)); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				t.fail(base, err)
				continue
			}
			t.change(false, func(s *Transfer) { s.FilesDone++ })
		}
		return nil
	}
	return t.across(ctx)
}

func (t *transfer) named(name string) {
	t.change(false, func(s *Transfer) { s.Names = append(s.Names, name) })
}

func (t *transfer) inside(ctx context.Context, fs FS, from, to string) error {
	if from == to && t.req.Kind == "move" {
		return nil
	}
	dir, base := fs.Split(to)
	have, err := fs.Stat(ctx, to)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	policy := t.req.Policy
	if from == to {
		policy = PolicyKeep
	}
	if exists {
		is, err := fs.Stat(ctx, from)
		if err != nil {
			return err
		}
		switch {
		case policy == PolicySkip && !(have.Dir && is.Dir):
			t.change(false, func(s *Transfer) { s.Skipped++ })
			return nil
		case (policy == PolicyReplace || policy == PolicySkip) && have.Dir && is.Dir:
			list, err := fs.List(ctx, from)
			if err != nil {
				return err
			}
			for _, e := range list {
				if err := t.inside(ctx, fs, fs.Join(from, e.Name), fs.Join(to, e.Name)); err != nil {
					return err
				}
			}
			if t.req.Kind == "copy" {
				return nil
			}
			if left, err := fs.List(ctx, from); err == nil && len(left) == 0 {
				return fs.Remove(ctx, from, true)
			}
			return nil
		case policy == PolicyReplace && !have.Dir && !is.Dir:
			if t.req.Kind == "move" {
				t.named(base)
				return fs.Rename(ctx, from, to, true)
			}
			spare, err := unique(ctx, fs, dir, base)
			if err != nil {
				return err
			}
			spare = fs.Join(dir, spare)
			if err := fs.Copy(ctx, from, spare); err != nil {
				return err
			}
			if err := fs.Rename(ctx, spare, to, true); err != nil {
				_ = fs.Remove(context.WithoutCancel(ctx), spare, false)
				return err
			}
			t.named(base)
			return nil
		}
		if base, err = unique(ctx, fs, dir, base); err != nil {
			return err
		}
		to = fs.Join(dir, base)
	}
	for range 20 {
		if t.req.Kind == "move" {
			err = fs.Rename(ctx, from, to, false)
		} else {
			err = fs.Copy(ctx, from, to)
		}
		if !errors.Is(err, ErrExists) {
			break
		}
		var uerr error
		if base, uerr = unique(ctx, fs, dir, base); uerr != nil {
			return uerr
		}
		to = fs.Join(dir, base)
	}
	if err == nil {
		t.named(base)
	}
	return err
}

type node struct {
	from, to string
	base     string
	dir      bool
	size     int64
	modified int64
}

func (t *transfer) scan(ctx context.Context, src, dst FS, from, to string, e Entry, out *[]node) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.HasPrefix(e.Name, tempPrefix) {
		return nil
	}
	*out = append(*out, node{from: from, to: to, base: e.Name, dir: e.Dir, size: e.Size, modified: e.Modified})
	if !e.Dir {
		t.change(false, func(s *Transfer) { s.Files++; s.Total += e.Size })
		return nil
	}
	if e.Link && len(*out) > 1 {
		*out = (*out)[:len(*out)-1]
		return nil
	}
	var list []Entry
	err := t.again(ctx, func() (err error) { list, err = src.List(ctx, from); return })
	if err != nil {
		t.fail(e.Name, err)
		return nil
	}
	taken := map[string]bool{}
	for _, c := range list {
		name := dst.SafeName(c.Name)
		if name != c.Name {
			name = freeName(taken, name)
		}
		taken[strings.ToLower(name)] = true
		if err := t.scan(ctx, src, dst, src.Join(from, c.Name), dst.Join(to, name), c, out); err != nil {
			return err
		}
	}
	return nil
}

func (t *transfer) across(ctx context.Context) error {
	src, err := t.place(t.req.From)
	if err != nil {
		return err
	}
	dst, err := t.place(t.req.To)
	if err != nil {
		return err
	}
	var all []node
	for _, p := range t.req.Paths {
		dir, base := src.Split(p)
		if base == dir || base == "/" || base == "." {
			t.fail(p, errors.New("a whole disk cannot be copied"))
			continue
		}
		var e Entry
		if err := t.again(ctx, func() (err error) { e, err = src.Stat(ctx, p); return }); err != nil {
			t.fail(base, err)
			continue
		}
		e.Name = base
		name := dst.SafeName(base)
		if t.req.Policy == PolicyKeep || t.req.Policy == "" {
			err := t.again(ctx, func() (err error) { name, err = unique(ctx, dst, t.req.Dir, name); return })
			if err != nil {
				return err
			}
		}
		t.named(name)
		if err := t.scan(ctx, src, dst, p, dst.Join(t.req.Dir, name), e, &all); err != nil {
			return err
		}
	}
	bad := map[string]bool{}
	var files []node
	for _, n := range all {
		dir, _ := dst.Split(n.to)
		if bad[dir] {
			if n.dir {
				bad[n.to] = true
			}
			continue
		}
		if !n.dir {
			files = append(files, n)
			continue
		}
		err := t.again(ctx, func() error {
			err := dst.Mkdir(ctx, n.to)
			if errors.Is(err, ErrExists) {
				if e, serr := dst.Stat(ctx, n.to); serr == nil && e.Dir {
					return nil
				}
			}
			return err
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			bad[n.to] = true
			t.fail(n.base, err)
		}
	}
	queue := make(chan node)
	var wg sync.WaitGroup
	for range transferWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range queue {
				if ctx.Err() != nil {
					continue
				}
				if err := t.file(ctx, n); err != nil {
					t.fail(n.base, err)
				}
			}
		}()
	}
	for _, n := range files {
		select {
		case queue <- n:
		case <-ctx.Done():
		}
	}
	close(queue)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.req.Kind == "move" {
		for i := len(all) - 1; i >= 0; i-- {
			if n := all[i]; n.dir {
				if left, err := src.List(ctx, n.from); err == nil && len(left) == 0 {
					_ = src.Remove(ctx, n.from, true)
				}
			}
		}
	}
	return nil
}

type counter struct {
	r   io.Reader
	add func(int64)
	n   int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.add(int64(n))
	return n, err
}

func (t *transfer) file(ctx context.Context, n node) error {
	t.change(false, func(s *Transfer) { s.Current = n.base })
	version := ""
	err := t.again(ctx, func() error {
		src, err := t.place(t.req.From)
		if err != nil {
			return err
		}
		dst, err := t.place(t.req.To)
		if err != nil {
			return err
		}
		for range 20 {
			dir, base := dst.Split(n.to)
			have, err := dst.Stat(ctx, n.to)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			expect := ExpectNone
			if err == nil {
				switch {
				case t.req.Policy == PolicySkip:
					t.change(false, func(s *Transfer) { s.Skipped++; s.Total -= n.size })
					return nil
				case t.req.Policy == PolicyReplace && !have.Dir:
					expect = ExpectAny
				default:
					if base, err = unique(ctx, dst, dir, base); err != nil {
						return err
					}
					n.to = dst.Join(dir, base)
				}
			}
			if t.req.Kind == "move" {
				if version, err = src.Version(ctx, n.from); err != nil {
					return err
				}
			}
			r, e, err := src.Open(ctx, n.from)
			if err != nil {
				return err
			}
			c := &counter{r: r, add: func(d int64) { t.change(false, func(s *Transfer) { s.Done += d }) }}
			err = dst.Write(ctx, n.to, c, time.Unix(e.Modified, 0), expect)
			_ = r.Close()
			if err == nil {
				t.change(false, func(s *Transfer) { s.FilesDone++; s.Total += c.n - n.size })
				if t.req.Kind == "move" {
					if now, err := src.Version(ctx, n.from); err != nil || now != version {
						return fmt.Errorf("%w, so it was copied but not removed", ErrChanged)
					}
					return src.Remove(ctx, n.from, false)
				}
				return nil
			}
			t.change(false, func(s *Transfer) { s.Done -= c.n })
			if !errors.Is(err, ErrExists) {
				return err
			}
		}
		return ErrExists
	})
	return err
}
