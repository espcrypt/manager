package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
)

const (
	ExpectNone = "none"
	ExpectAny  = "any"
	tempPrefix = ".~espcrypt-"
)

var (
	ErrExists    = errors.New("something with this name is there already")
	ErrChanged   = errors.New("the file was changed on another computer")
	ErrProtected = errors.New("espcrypt keeps your server vaults and machines here; change them on their own pages")
)

type Entry struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	Modified  int64  `json:"modified"`
	Dir       bool   `json:"dir"`
	Link      bool   `json:"link"`
	Protected bool   `json:"protected"`
}

type FS interface {
	Join(dir, name string) string
	Split(name string) (dir, base string)
	SafeName(name string) string
	List(ctx context.Context, dir string) ([]Entry, error)
	Stat(ctx context.Context, name string) (Entry, error)
	Open(ctx context.Context, name string) (io.ReadCloser, Entry, error)
	Version(ctx context.Context, name string) (string, error)
	Write(ctx context.Context, name string, r io.Reader, modified time.Time, expect string) error
	Mkdir(ctx context.Context, name string) error
	Rename(ctx context.Context, from, to string, replace bool) error
	Copy(ctx context.Context, from, to string) error
	Remove(ctx context.Context, name string, dir bool) error
}

func sortEntries(list []Entry) []Entry {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Dir != list[j].Dir {
			return list[i].Dir
		}
		a, b := strings.ToLower(list[i].Name), strings.ToLower(list[j].Name)
		if a != b {
			return a < b
		}
		return list[i].Name < list[j].Name
	})
	return list
}

func cleanRemote(name string) string { return path.Clean("/" + name) }

type remote struct {
	conn   *Conn
	folder string
}

func (r remote) tmp() string { return path.Join(r.folder, ".espcrypt", "tmp", randomToken(12)) }

type streamed struct {
	io.Reader
	close func()
}

func (s streamed) Close() error { s.close(); return nil }

func (r remote) open(ctx context.Context, stored string) (io.ReadCloser, os.FileInfo, error) {
	files, err := r.conn.SFTP(ctx)
	if err != nil {
		return nil, nil, err
	}
	f, err := files.Open(stored)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, nil, errors.New("this is a folder")
	}
	pr, pw := io.Pipe()
	stop := context.AfterFunc(ctx, func() { _ = pr.CloseWithError(ctx.Err()) })
	go func() {
		_, err := f.WriteTo(pw)
		if err == nil {
			err = io.EOF
		}
		_ = pw.CloseWithError(err)
		_ = f.Close()
	}()
	return streamed{Reader: pr, close: func() { stop(); _ = pr.Close() }}, info, nil
}

type stopReader struct {
	ctx context.Context
	r   io.Reader
}

func (s stopReader) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	return s.r.Read(p)
}

func (r remote) put(ctx context.Context, tmp, stored string, body io.Reader, modified time.Time, mode os.FileMode, expect string) error {
	files, err := r.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	f, err := files.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_ = files.Remove(tmp)
		}
	}()
	want, err := f.ReadFromWithConcurrency(stopReader{ctx, body}, 64)
	if err == nil && mode != 0 {
		_ = f.Chmod(mode)
	}
	if err == nil {
		syncFile(files, f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	info, err := files.Stat(tmp)
	if err != nil {
		return err
	}
	if info.Size() != want {
		return fmt.Errorf("the server stored %d of %d bytes", info.Size(), want)
	}
	if !modified.IsZero() {
		_ = files.Chtimes(tmp, modified, modified)
	}
	if err := r.commit(ctx, files, tmp, stored, expect); err != nil {
		return err
	}
	done = true
	return nil
}

func (r remote) commit(ctx context.Context, files *sftp.Client, tmp, stored, expect string) error {
	switch expect {
	case ExpectNone:
		if _, err := files.Lstat(stored); err == nil {
			return ErrExists
		}
		err := files.Rename(tmp, stored)
		if err != nil {
			if _, serr := files.Lstat(stored); serr == nil {
				return ErrExists
			}
		}
		return err
	case ExpectAny:
		if info, err := files.Stat(stored); err == nil && info.IsDir() {
			return ErrExists
		}
		return files.PosixRename(tmp, stored)
	}
	_, err := r.conn.Helper(ctx, "commit", tmp, stored, expect)
	if exitCode(err) == 3 {
		return ErrChanged
	}
	return err
}

func (r remote) version(ctx context.Context, stored string) (string, error) {
	out, err := r.conn.Helper(ctx, "ver", stored)
	return strings.TrimSpace(out), err
}

func (r remote) removeAll(ctx context.Context, stored string) error {
	_, err := r.conn.Helper(ctx, "rm", stored)
	return err
}

type PlainFS struct {
	remote
}

func (m *Manager) Files(id string) (*PlainFS, error) {
	r, conn, err := m.Open(id)
	if err != nil {
		return nil, err
	}
	return &PlainFS{remote{conn: conn, folder: r.Folder}}, nil
}

func (p *PlainFS) Home(ctx context.Context) (string, error) {
	files, err := p.conn.SFTP(ctx)
	if err != nil {
		return "", err
	}
	return files.Getwd()
}

func (p *PlainFS) Join(dir, name string) string { return path.Join(cleanRemote(dir), name) }
func (p *PlainFS) Split(name string) (string, string) {
	name = cleanRemote(name)
	return path.Dir(name), path.Base(name)
}
func (p *PlainFS) SafeName(name string) string { return name }

func (p *PlainFS) protected(name string) bool {
	name = cleanRemote(name)
	if name == "/" || strings.HasPrefix(p.folder+"/", name+"/") {
		return true
	}
	for _, d := range protectedDir {
		d = path.Join(p.folder, d)
		if name == d || strings.HasPrefix(name, d+"/") {
			return true
		}
	}
	return false
}

func (p *PlainFS) guard(names ...string) error {
	for _, n := range names {
		if p.protected(n) {
			return ErrProtected
		}
		if base := path.Base(cleanRemote(n)); len(base) > 255 {
			return errors.New("this name is too long")
		}
	}
	return nil
}

func (p *PlainFS) List(ctx context.Context, dir string) ([]Entry, error) {
	files, err := p.conn.SFTP(ctx)
	if err != nil {
		return nil, err
	}
	dir = cleanRemote(dir)
	infos, err := files.ReadDirContext(ctx, dir)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(infos))
	var links []int
	for _, i := range infos {
		if strings.HasPrefix(i.Name(), tempPrefix) {
			continue
		}
		e := entry(i)
		e.Protected = p.protected(path.Join(dir, i.Name()))
		out = append(out, e)
		if e.Link {
			links = append(links, len(out)-1)
		}
	}
	each(links, 16, func(i int) {
		if info, err := files.Stat(path.Join(dir, out[i].Name)); err == nil {
			out[i].Dir, out[i].Size = info.IsDir(), info.Size()
		}
	})
	return sortEntries(out), nil
}

func each[T any](items []T, limit int, fn func(T)) {
	var wg sync.WaitGroup
	gate := make(chan struct{}, limit)
	for _, it := range items {
		wg.Add(1)
		gate <- struct{}{}
		go func() { defer wg.Done(); fn(it); <-gate }()
	}
	wg.Wait()
}

func entry(i fs.FileInfo) Entry {
	return Entry{Name: i.Name(), Size: i.Size(), Modified: i.ModTime().Unix(), Dir: i.IsDir(), Link: i.Mode()&fs.ModeSymlink != 0}
}

func (p *PlainFS) Stat(ctx context.Context, name string) (Entry, error) {
	files, err := p.conn.SFTP(ctx)
	if err != nil {
		return Entry{}, err
	}
	info, err := files.Lstat(cleanRemote(name))
	if err != nil {
		return Entry{}, err
	}
	e := entry(info)
	if e.Link {
		if to, err := files.Stat(cleanRemote(name)); err == nil {
			e.Dir, e.Size = to.IsDir(), to.Size()
		}
	}
	e.Name = path.Base(cleanRemote(name))
	return e, nil
}

func (p *PlainFS) Open(ctx context.Context, name string) (io.ReadCloser, Entry, error) {
	r, info, err := p.open(ctx, cleanRemote(name))
	if err != nil {
		return nil, Entry{}, err
	}
	e := entry(info)
	e.Name = path.Base(cleanRemote(name))
	return r, e, nil
}

func (p *PlainFS) Version(ctx context.Context, name string) (string, error) {
	return p.version(ctx, cleanRemote(name))
}

func (p *PlainFS) beside(name string) string {
	return path.Join(path.Dir(name), tempPrefix+randomToken(6))
}

func (p *PlainFS) Write(ctx context.Context, name string, body io.Reader, modified time.Time, expect string) error {
	name = cleanRemote(name)
	if err := p.guard(name); err != nil {
		return err
	}
	files, err := p.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	mode := os.FileMode(0)
	if expect != ExpectNone {
		if to, err := files.RealPath(name); err == nil && to != "" {
			name = to
		}
		if info, err := files.Stat(name); err == nil {
			mode = info.Mode().Perm()
		}
	}
	if err := p.guard(name); err != nil {
		return err
	}
	return p.put(ctx, p.beside(name), name, body, modified, mode, expect)
}

func (p *PlainFS) Mkdir(ctx context.Context, name string) error {
	name = cleanRemote(name)
	if err := p.guard(name); err != nil {
		return err
	}
	files, err := p.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	if err := files.Mkdir(name); err != nil {
		if _, serr := files.Lstat(name); serr == nil {
			return ErrExists
		}
		return err
	}
	return nil
}

func (r remote) move(files *sftp.Client, from, to string, replace bool) error {
	if from == to {
		return nil
	}
	if info, err := files.Lstat(to); err == nil {
		if !replace || info.IsDir() {
			return ErrExists
		}
		return files.PosixRename(from, to)
	}
	return files.Rename(from, to)
}

func (p *PlainFS) Rename(ctx context.Context, from, to string, replace bool) error {
	from, to = cleanRemote(from), cleanRemote(to)
	if err := p.guard(from, to); err != nil {
		return err
	}
	if strings.HasPrefix(to, from+"/") {
		return errors.New("a folder cannot be moved into itself")
	}
	files, err := p.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	if err := p.move(files, from, to, replace); err == nil || errors.Is(err, ErrExists) || errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := p.Copy(ctx, from, to); err != nil {
		return err
	}
	return p.removeAll(ctx, from)
}

func (p *PlainFS) Copy(ctx context.Context, from, to string) error {
	from, to = cleanRemote(from), cleanRemote(to)
	if err := p.guard(to); err != nil {
		return err
	}
	if from == to || strings.HasPrefix(to, from+"/") {
		return errors.New("a folder cannot be copied into itself")
	}
	tmp := p.beside(to)
	if _, err := p.conn.Helper(ctx, "copy", from, tmp); err != nil {
		return err
	}
	files, err := p.conn.SFTP(ctx)
	if err == nil {
		err = p.move(files, tmp, to, false)
	}
	if err != nil {
		_ = p.removeAll(context.WithoutCancel(ctx), tmp)
	}
	return err
}

func (p *PlainFS) Remove(ctx context.Context, name string, dir bool) error {
	name = cleanRemote(name)
	if err := p.guard(name); err != nil {
		return err
	}
	files, err := p.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	info, err := files.Lstat(name)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return p.removeAll(ctx, name)
	}
	return files.Remove(name)
}
