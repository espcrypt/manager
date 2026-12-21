package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"

	"espcrypt/internal/gocrypt"
)

type VaultFS struct {
	remote
	root  string
	crypt *gocrypt.Crypt

	mu   sync.Mutex
	ivs  map[string][]byte
	long map[string]string
}

func newVaultFS(r remote, root string, c *gocrypt.Crypt) *VaultFS {
	return &VaultFS{remote: r, root: root, crypt: c, ivs: map[string][]byte{}, long: map[string]string{}}
}

func (v *VaultFS) Join(dir, name string) string { return path.Join(cleanRemote(dir), name) }
func (v *VaultFS) Split(name string) (string, string) {
	name = cleanRemote(name)
	return path.Dir(name), path.Base(name)
}
func (v *VaultFS) SafeName(name string) string { return name }

func (v *VaultFS) iv(files *sftp.Client, stored string, fresh bool) ([]byte, error) {
	v.mu.Lock()
	iv := v.ivs[stored]
	v.mu.Unlock()
	if iv != nil && !fresh {
		return iv, nil
	}
	iv, err := readFile(files, path.Join(stored, gocrypt.DirIVName), 64)
	if err != nil {
		v.mu.Lock()
		delete(v.ivs, stored)
		v.mu.Unlock()
		return nil, err
	}
	if len(iv) != gocrypt.IVSize || bytes.Equal(iv, make([]byte, gocrypt.IVSize)) {
		return nil, gocrypt.ErrDamaged
	}
	v.mu.Lock()
	v.ivs[stored] = iv
	v.mu.Unlock()
	return iv, nil
}

func (v *VaultFS) forget(stored string) {
	v.mu.Lock()
	for k := range v.ivs {
		if k == stored || strings.HasPrefix(k, stored+"/") {
			delete(v.ivs, k)
		}
	}
	v.mu.Unlock()
}

func (v *VaultFS) dir(files *sftp.Client, name string) (string, error) {
	walk := func(fresh bool) (string, error) {
		at := v.root
		for _, part := range strings.Split(strings.Trim(cleanRemote(name), "/"), "/") {
			if part == "" {
				continue
			}
			iv, err := v.iv(files, at, fresh)
			if err != nil {
				return "", err
			}
			e, err := v.crypt.EncryptName(part, iv)
			if err != nil {
				return "", err
			}
			s, _ := gocrypt.Stored(e)
			at = path.Join(at, s)
		}
		return at, nil
	}
	at, err := walk(false)
	if err != nil {
		return "", err
	}
	if _, err := v.iv(files, at, true); err == nil {
		return at, nil
	}
	if at, err = walk(true); err != nil {
		return "", err
	}
	_, err = v.iv(files, at, true)
	return at, err
}

type spot struct {
	dir    string
	stored string
	cipher string
	long   bool
}

func (s spot) path() string { return path.Join(s.dir, s.stored) }

func (v *VaultFS) at(files *sftp.Client, name string) (spot, error) {
	parent, base := v.Split(name)
	if base == "/" {
		return spot{}, errors.New("this is the vault itself")
	}
	dir, err := v.dir(files, parent)
	if err != nil {
		return spot{}, err
	}
	iv, err := v.iv(files, dir, false)
	if err != nil {
		return spot{}, err
	}
	e, err := v.crypt.EncryptName(base, iv)
	if err != nil {
		return spot{}, err
	}
	stored, long := gocrypt.Stored(e)
	return spot{dir: dir, stored: stored, cipher: e, long: long}, nil
}

func (v *VaultFS) nameFor(files *sftp.Client, s spot) error {
	if !s.long {
		return nil
	}
	target := path.Join(s.dir, gocrypt.NameFile(s.stored))
	if _, err := files.Lstat(target); err == nil {
		return nil
	}
	return writeFile(files, v.tmp(), target, []byte(s.cipher), 0o400)
}

func (v *VaultFS) dropName(files *sftp.Client, s spot) {
	if s.long {
		if _, err := files.Lstat(s.path()); errors.Is(err, os.ErrNotExist) {
			_ = files.Remove(path.Join(s.dir, gocrypt.NameFile(s.stored)))
		}
	}
}

func (v *VaultFS) List(ctx context.Context, dir string) ([]Entry, error) {
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return nil, err
	}
	at, err := v.dir(files, dir)
	if err != nil {
		return nil, err
	}
	iv, err := v.iv(files, at, false)
	if err != nil {
		return nil, err
	}
	infos, err := files.ReadDirContext(ctx, at)
	if err != nil {
		return nil, err
	}
	list := make([]*Entry, len(infos))
	index := make([]int, len(infos))
	for i := range infos {
		index[i] = i
	}
	each(index, 16, func(i int) {
		info := infos[i]
		stored := info.Name()
		if info.Mode()&os.ModeSymlink != 0 {
			return
		}
		cipher := stored
		switch gocrypt.KindOf(stored) {
		case gocrypt.Internal:
			return
		case gocrypt.Long:
			long, err := v.longName(files, at, stored)
			if err != nil {
				return
			}
			cipher = long
		}
		name, err := v.crypt.DecryptName(cipher, iv)
		if err != nil {
			return
		}
		e := entry(info)
		e.Name = name
		if !e.Dir {
			e.Size = gocrypt.PlainSize(e.Size)
		}
		list[i] = &e
	})
	out := make([]Entry, 0, len(list))
	for _, e := range list {
		if e != nil {
			out = append(out, *e)
		}
	}
	return sortEntries(out), nil
}

func (v *VaultFS) longName(files *sftp.Client, dir, stored string) (string, error) {
	v.mu.Lock()
	name := v.long[stored]
	v.mu.Unlock()
	if name != "" {
		return name, nil
	}
	data, err := readFile(files, path.Join(dir, gocrypt.NameFile(stored)), 4096)
	if err != nil {
		return "", err
	}
	if s, _ := gocrypt.Stored(string(data)); s != stored {
		return "", gocrypt.ErrDamaged
	}
	v.mu.Lock()
	v.long[stored] = string(data)
	v.mu.Unlock()
	return string(data), nil
}

func (v *VaultFS) Stat(ctx context.Context, name string) (Entry, error) {
	if cleanRemote(name) == "/" {
		return Entry{Name: "/", Dir: true}, nil
	}
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return Entry{}, err
	}
	s, err := v.at(files, name)
	if err != nil {
		return Entry{}, err
	}
	info, err := files.Lstat(s.path())
	if err != nil {
		return Entry{}, err
	}
	e := entry(info)
	e.Name = path.Base(cleanRemote(name))
	if !e.Dir {
		e.Size = gocrypt.PlainSize(e.Size)
	}
	return e, nil
}

func (v *VaultFS) Open(ctx context.Context, name string) (io.ReadCloser, Entry, error) {
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return nil, Entry{}, err
	}
	s, err := v.at(files, name)
	if err != nil {
		return nil, Entry{}, err
	}
	r, info, err := v.open(ctx, s.path())
	if err != nil {
		return nil, Entry{}, err
	}
	e := entry(info)
	e.Name, e.Size = path.Base(cleanRemote(name)), gocrypt.PlainSize(e.Size)
	return streamed{Reader: v.crypt.Reader(r), close: func() { _ = r.Close() }}, e, nil
}

func (v *VaultFS) Version(ctx context.Context, name string) (string, error) {
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return "", err
	}
	s, err := v.at(files, name)
	if errors.Is(err, os.ErrNotExist) {
		return ExpectNone, nil
	}
	if err != nil {
		return "", err
	}
	return v.version(ctx, s.path())
}

func (v *VaultFS) Write(ctx context.Context, name string, body io.Reader, modified time.Time, expect string) error {
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	s, err := v.at(files, name)
	if err != nil {
		return err
	}
	if err := v.nameFor(files, s); err != nil {
		return err
	}
	return v.put(ctx, v.tmp(), s.path(), v.crypt.Encrypter(stopReader{ctx, body}), modified, 0o600, expect)
}

func (v *VaultFS) Mkdir(ctx context.Context, name string) error {
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	s, err := v.at(files, name)
	if err != nil {
		return err
	}
	if err := v.nameFor(files, s); err != nil {
		return err
	}
	tmp := v.tmp()
	if err := makeCipherDir(files, tmp); err != nil {
		return err
	}
	if err := v.move(files, tmp, s.path(), false); err != nil {
		_ = files.Remove(path.Join(tmp, gocrypt.DirIVName))
		_ = files.RemoveDirectory(tmp)
		return err
	}
	return nil
}

func makeCipherDir(files *sftp.Client, dir string) error {
	if err := files.Mkdir(dir); err != nil {
		return err
	}
	_ = files.Chmod(dir, 0o700)
	return writeFile(files, path.Join(dir, tempPrefix+"iv"), path.Join(dir, gocrypt.DirIVName), gocrypt.Random(gocrypt.IVSize), 0o400)
}

func (v *VaultFS) Rename(ctx context.Context, from, to string, replace bool) error {
	from, to = cleanRemote(from), cleanRemote(to)
	if from == to {
		return nil
	}
	if strings.HasPrefix(to, from+"/") {
		return errors.New("a folder cannot be moved into itself")
	}
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	a, err := v.at(files, from)
	if err != nil {
		return err
	}
	b, err := v.at(files, to)
	if err != nil {
		return err
	}
	if err := v.nameFor(files, b); err != nil {
		return err
	}
	if err := v.move(files, a.path(), b.path(), replace); err != nil {
		v.dropName(files, b)
		return err
	}
	v.dropName(files, a)
	v.forget(a.path())
	return nil
}

func (v *VaultFS) Copy(ctx context.Context, from, to string) error {
	from, to = cleanRemote(from), cleanRemote(to)
	if from == to || strings.HasPrefix(to, from+"/") {
		return errors.New("a folder cannot be copied into itself")
	}
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	a, err := v.at(files, from)
	if err != nil {
		return err
	}
	b, err := v.at(files, to)
	if err != nil {
		return err
	}
	tmp := v.tmp()
	if _, err := v.conn.Helper(ctx, "copy", a.path(), tmp); err != nil {
		return err
	}
	if err = v.nameFor(files, b); err == nil {
		err = v.move(files, tmp, b.path(), false)
	}
	if err != nil {
		_ = v.removeAll(context.WithoutCancel(ctx), tmp)
	}
	return err
}

func (v *VaultFS) Remove(ctx context.Context, name string, dir bool) error {
	files, err := v.conn.SFTP(ctx)
	if err != nil {
		return err
	}
	s, err := v.at(files, name)
	if err != nil {
		return err
	}
	info, err := files.Lstat(s.path())
	if err != nil {
		return err
	}
	if info.IsDir() {
		gone := v.tmp()
		if err := files.Rename(s.path(), gone); err != nil {
			return err
		}
		v.forget(s.path())
		v.dropName(files, s)
		return v.removeAll(ctx, gone)
	}
	if err := files.Remove(s.path()); err != nil {
		return err
	}
	v.dropName(files, s)
	return nil
}
