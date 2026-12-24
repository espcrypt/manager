package sealfile

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"espcrypt/internal/server"
)

// Progress gets bytes done and in total; the total can be a guess.
type Progress func(done, total int64)

// stamps are the files of something at one moment, to see whether it changed.
type stamps map[string]stamp

type stamp struct {
	size     int64
	modified time.Time
	mode     fs.FileMode
}

func look(src string) (stamps, int64, error) {
	out, size := stamps{}, int64(0)
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[path] = stamp{mode: fs.ModeDir}
			return nil
		}
		if !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("%s is not a normal file and cannot be encrypted", path)
		}
		out[path] = stamp{info.Size(), info.ModTime(), info.Mode().Type()}
		if info.Mode().IsRegular() {
			size += info.Size()
		}
		return nil
	})
	return out, size, err
}

func (s stamps) same(o stamps) bool {
	if len(s) != len(o) {
		return false
	}
	for path, a := range s {
		if b, ok := o[path]; !ok || a.size != b.size || a.mode != b.mode || !a.modified.Equal(b.modified) {
			return false
		}
	}
	return true
}

// Sealed is something that was encrypted and read back.
type Sealed struct {
	Path string // the new file
	src  string
	was  stamps
}

// RemoveSource deletes what was encrypted, but only when it is still exactly
// what is in the encrypted file.
func (s Sealed) RemoveSource() error {
	now, _, err := look(s.src)
	if err != nil {
		return err
	}
	if !now.same(s.was) {
		return fmt.Errorf("%s was changed in the meantime, so it is still there", filepath.Base(s.src))
	}
	return os.RemoveAll(s.src)
}

type counter struct {
	ctx   context.Context
	done  int64
	total int64
	tell  Progress
	last  time.Time
}

func (c *counter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	c.done += int64(len(p))
	if c.tell != nil && time.Since(c.last) > 100*time.Millisecond {
		c.last = time.Now()
		c.tell(min(c.done, c.total), c.total)
	}
	return len(p), nil
}

// Look tells what is there; counting a large folder stops after limit.
func Look(src string, limit time.Duration) (fs.FileInfo, int64, error) {
	info, err := check(src)
	if err != nil || !info.IsDir() {
		size := int64(0)
		if err == nil {
			size = info.Size()
		}
		return info, size, err
	}
	size, end := int64(0), time.Now().Add(limit)
	_ = filepath.WalkDir(src, func(_ string, d fs.DirEntry, err error) error {
		if time.Now().After(end) {
			return fs.SkipAll
		}
		if err == nil && d.Type().IsRegular() {
			if i, err := d.Info(); err == nil {
				size += i.Size()
			}
		}
		return nil
	})
	return info, size, nil
}

// check refuses what should not be encrypted as a whole.
func check(src string) (fs.FileInfo, error) {
	info, err := os.Lstat(src)
	if err != nil {
		return nil, err
	}
	name := filepath.Base(src)
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return nil, fmt.Errorf("%s is a link; choose the file itself", name)
	case strings.EqualFold(filepath.Ext(src), Ext):
		return nil, fmt.Errorf("%s is encrypted already", name)
	case info.IsDir():
		if filepath.Dir(src) == src {
			return nil, errors.New("a whole drive cannot be encrypted like this; use a vault")
		}
		for _, own := range own() {
			if rel, err := filepath.Rel(src, own); err == nil && (rel == "." || !strings.HasPrefix(rel, "..")) {
				return nil, fmt.Errorf("%s has things in it that your computer needs; choose a folder in it", name)
			}
		}
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a normal file", name)
	}
	return info, nil
}

func own() []string {
	var out []string
	if d, err := os.UserHomeDir(); err == nil {
		out = append(out, d)
	}
	if d, err := os.UserConfigDir(); err == nil {
		out = append(out, d)
	}
	if exe, err := os.Executable(); err == nil {
		out = append(out, exe)
	}
	return out
}

// Encrypt makes name.ef32 next to a file or folder. It reads the new file back
// before it gets that name, so what is there is always whole.
func Encrypt(ctx context.Context, k Key, src string, progress Progress) (Sealed, error) {
	src, err := filepath.Abs(src)
	if err != nil {
		return Sealed{}, err
	}
	info, err := check(src)
	if err != nil {
		return Sealed{}, err
	}
	tmp, was, err := k.sealTo(ctx, src, filepath.Dir(src), About{Name: filepath.Base(src), Modified: info.ModTime().Unix(), Folder: info.IsDir()}, progress)
	if err != nil {
		return Sealed{}, err
	}
	path, err := place(tmp, filepath.Join(filepath.Dir(src), filepath.Base(src)+Ext))
	if err != nil {
		_ = os.Remove(tmp)
		return Sealed{}, err
	}
	return Sealed{Path: path, src: src, was: was}, nil
}

func (k Key) sealTo(ctx context.Context, src, dir string, about About, progress Progress) (tmp string, was stamps, err error) {
	was, size, err := look(src)
	if err != nil {
		return "", nil, err
	}
	about.Size = size
	f, err := os.CreateTemp(dir, ".espcrypt-*.part")
	if err != nil {
		return "", nil, err
	}
	defer func() {
		_ = f.Close()
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	body, err := k.seal(f, about)
	if err != nil {
		return "", nil, err
	}
	hash := sha256.New()
	count := &counter{ctx: ctx, total: size * 2, tell: progress}
	to := io.MultiWriter(body, hash, count)
	if about.Folder {
		err = pack(to, src)
	} else {
		var from *os.File
		if from, err = os.Open(src); err == nil {
			_, err = io.CopyBuffer(struct{ io.Writer }{to}, struct{ io.Reader }{from}, make([]byte, 1<<20))
			_ = from.Close()
		}
	}
	if err != nil {
		return "", nil, err
	}
	if err = body.Close(); err != nil {
		return "", nil, err
	}
	if err = f.Sync(); err != nil {
		return "", nil, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return "", nil, err
	}
	_, back, err := k.open(f)
	if err != nil {
		return "", nil, err
	}
	again := sha256.New()
	if _, err = io.CopyBuffer(struct{ io.Writer }{io.MultiWriter(again, count)}, struct{ io.Reader }{back}, make([]byte, 1<<20)); err != nil {
		return "", nil, err
	}
	if !bytes.Equal(hash.Sum(nil), again.Sum(nil)) {
		err = errors.New("the encrypted file could not be read back; nothing was changed")
		return "", nil, err
	}
	return f.Name(), was, nil
}

// place gives a file its name, or that name with a number when it is taken.
func place(tmp, want string) (string, error) {
	path, err := free(want)
	if err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

func free(want string) (string, error) {
	dir, base := filepath.Split(want)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if strings.EqualFold(ext, Ext) { // report.pdf.ef32 becomes report (2).pdf.ef32
		inner := filepath.Ext(stem)
		stem, ext = strings.TrimSuffix(stem, inner), inner+ext
	}
	if stem == "" {
		stem, ext = base, ""
	}
	for n := 1; n < 1000; n++ {
		path := want
		if n > 1 {
			path = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, n, ext))
		}
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return path, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("there are too many files called %s", base)
}

func pack(to io.Writer, src string) error {
	w := tar.NewWriter(to)
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == src {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		link := ""
		if info.Mode()&fs.ModeSymlink != 0 {
			if link, err = os.Readlink(path); err != nil {
				return err
			}
		}
		h := &tar.Header{Name: filepath.ToSlash(rel), Mode: int64(info.Mode().Perm()), ModTime: info.ModTime(), Format: tar.FormatPAX}
		switch {
		case d.IsDir():
			h.Typeflag, h.Name = tar.TypeDir, h.Name+"/"
		case link != "":
			h.Typeflag, h.Linkname = tar.TypeSymlink, filepath.ToSlash(link)
		default:
			h.Typeflag, h.Size = tar.TypeReg, info.Size()
		}
		if err := w.WriteHeader(h); err != nil || h.Typeflag != tar.TypeReg {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if n, err := io.Copy(w, f); err != nil {
			return err
		} else if n != h.Size {
			return fmt.Errorf("%s was changed while it was being encrypted; try again", rel)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return w.Close()
}

// nameNow follows a user who renamed the encrypted file. What kind of file it
// is comes only from what was encrypted.
func nameNow(path string, about About) string {
	now, ok := strings.CutSuffix(filepath.Base(path), filepath.Ext(path))
	if ok && now != "" && strings.EqualFold(filepath.Ext(path), Ext) && (about.Folder || strings.EqualFold(filepath.Ext(now), filepath.Ext(about.Name))) {
		return now
	}
	return about.Name
}

// Decrypt puts what is in a file in dir, under its own name.
func Decrypt(ctx context.Context, k Key, path, dir string, progress Progress) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	about, body, err := k.open(f)
	if err != nil {
		return "", err
	}
	name := server.SafeLocalName(filepath.Base(filepath.FromSlash(nameNow(path, about))), runtime.GOOS)
	count := &counter{ctx: ctx, total: about.Size, tell: progress}
	from := io.TeeReader(body, count)
	if about.Folder {
		tmp, err := os.MkdirTemp(dir, ".espcrypt-*.part")
		if err != nil {
			return "", err
		}
		err = unpack(from, tmp)
		if err == nil {
			_, err = io.Copy(io.Discard, from) // the end counts too
		}
		out := ""
		if err == nil {
			_ = os.Chmod(tmp, 0o755)
			out, err = place(tmp, filepath.Join(dir, name))
		}
		if err != nil {
			_ = os.RemoveAll(tmp)
			return "", err
		}
		_ = os.Chtimes(out, time.Now(), time.Unix(about.Modified, 0))
		return out, nil
	}
	tmp, err := os.CreateTemp(dir, ".espcrypt-*.part")
	if err != nil {
		return "", err
	}
	_, err = io.CopyBuffer(struct{ io.Writer }{tmp}, struct{ io.Reader }{from}, make([]byte, 1<<20))
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	out := ""
	if err == nil {
		_ = os.Chtimes(tmp.Name(), time.Now(), time.Unix(about.Modified, 0))
		out, err = place(tmp.Name(), filepath.Join(dir, name))
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return out, nil
}

func unpack(from io.Reader, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	type when struct {
		name string
		at   time.Time
	}
	var folders []when
	r := tar.NewReader(from)
	for {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		parts := strings.Split(strings.TrimSuffix(h.Name, "/"), "/")
		for i, p := range parts {
			parts[i] = server.SafeLocalName(p, runtime.GOOS)
		}
		name := filepath.Join(parts...)
		if !filepath.IsLocal(name) {
			return ErrDamaged
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return err
			}
			folders = append(folders, when{name, h.ModTime})
		case tar.TypeReg:
			f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fs.FileMode(h.Mode)&0o777|0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, r)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			_ = root.Chtimes(name, time.Now(), h.ModTime)
		case tar.TypeSymlink:
			if err := root.Symlink(filepath.FromSlash(h.Linkname), name); err != nil {
				return fmt.Errorf("the link %s could not be made: %w", h.Name, err)
			}
		default:
			return ErrDamaged
		}
	}
	for i := len(folders) - 1; i >= 0; i-- {
		_ = root.Chtimes(folders[i].name, time.Now(), folders[i].at)
	}
	return nil
}
