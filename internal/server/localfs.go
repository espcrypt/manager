package server

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type LocalFS struct{}

func (LocalFS) Join(dir, name string) string { return filepath.Join(dir, name) }
func (LocalFS) Split(name string) (string, string) {
	name = filepath.Clean(name)
	return filepath.Dir(name), filepath.Base(name)
}

func SafeLocalName(name, system string) string {
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == '/' || r == '\\' && system == "windows" || strings.ContainsRune(`<>:"|?*`, r) && system == "windows" {
			return '_'
		}
		return r
	}, name)
	if system == "windows" {
		name = strings.TrimRight(name, ". ")
		stem, _, _ := strings.Cut(strings.ToUpper(name), ".")
		stem = strings.TrimSpace(stem)
		switch {
		case stem == "CON", stem == "PRN", stem == "AUX", stem == "NUL",
			len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '0' && stem[3] <= '9':
			name = "_" + name
		}
	}
	if name == "" || name == "." || name == ".." {
		return "_"
	}
	return name
}

func (LocalFS) SafeName(name string) string { return SafeLocalName(name, runtime.GOOS) }

func (LocalFS) List(_ context.Context, dir string) ([]Entry, error) {
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(list))
	for _, d := range list {
		info, err := os.Stat(filepath.Join(dir, d.Name()))
		if err != nil {
			continue
		}
		e := entry(info)
		e.Name, e.Link = d.Name(), d.Type()&os.ModeSymlink != 0
		if !e.Dir && !info.Mode().IsRegular() {
			continue
		}
		out = append(out, e)
	}
	return sortEntries(out), nil
}

func (LocalFS) Stat(_ context.Context, name string) (Entry, error) {
	info, err := os.Stat(name)
	if err != nil {
		return Entry{}, err
	}
	e := entry(info)
	e.Name = filepath.Base(name)
	return e, nil
}

func (LocalFS) Open(_ context.Context, name string) (io.ReadCloser, Entry, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, Entry{}, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("this is not a file")
	}
	if err != nil {
		_ = f.Close()
		return nil, Entry{}, err
	}
	return f, entry(info), nil
}

func (LocalFS) Version(context.Context, string) (string, error) {
	return "", errors.New("not available for files on this computer")
}

func (LocalFS) Write(ctx context.Context, name string, body io.Reader, modified time.Time, expect string) error {
	if expect == ExpectNone {
		if _, err := os.Lstat(name); err == nil {
			return ErrExists
		}
	}
	f, err := os.CreateTemp(filepath.Dir(name), tempPrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = io.CopyBuffer(struct{ io.Writer }{f}, stopReader{ctx, body}, make([]byte, 1<<20))
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && !modified.IsZero() {
		_ = os.Chtimes(tmp, modified, modified)
	}
	if err == nil && expect == ExpectNone {
		if _, serr := os.Lstat(name); serr == nil {
			err = ErrExists
		}
	}
	if err == nil {
		err = os.Rename(tmp, name)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func (LocalFS) Mkdir(_ context.Context, name string) error {
	err := os.Mkdir(name, 0o755)
	if errors.Is(err, os.ErrExist) {
		return ErrExists
	}
	return err
}

func (LocalFS) Rename(context.Context, string, string, bool) error {
	return errors.New("files on this computer are not moved here")
}

func (LocalFS) Copy(context.Context, string, string) error {
	return errors.New("files on this computer are not copied here")
}

func (LocalFS) Remove(context.Context, string, bool) error {
	return errors.New("files on this computer are not deleted here")
}
