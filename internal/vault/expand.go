package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"espcrypt/internal/veracrypt"
)

// Expand makes a vault of this computer larger. Not every file system can grow
// in place, so a larger vault with the same keyfile and password is made next to
// it, the files are copied to it and read back. Only then it takes the place of
// the old one; whatever goes wrong before that leaves the old vault as it was.
func (m *Manager) Expand(ctx context.Context, id, password string, sizeMB int) (err error) {
	v, err := m.Get(id)
	if err != nil {
		return err
	}
	info := veracrypt.Detect()
	switch {
	case v.Server != "":
		return errors.New("a vault on a server cannot be made larger")
	case !v.Exists:
		return fmt.Errorf("vault file not found: %s", v.Path)
	case !info.Installed:
		return errors.New("VeraCrypt is not installed yet")
	case v.HasPassword && password == "":
		return errors.New(ErrPasswordReq + ": this vault also has a password")
	case int64(sizeMB)<<20 <= v.Size:
		return errors.New("choose a size larger than the vault is now")
	case v.NextKeyfileID != 0:
		return errors.New("an earlier new keyfile is not finished yet; unlock the vault once to finish it")
	case v.PIM > 0 && !info.CanCreatePIM:
		return errors.New("this vault uses a PIM, and VeraCrypt cannot make a vault with one here")
	}
	if _, err := m.keyDevice(v.Vault); err != nil {
		return err
	}
	path, err := filepath.EvalSymlinks(v.Path)
	if err != nil {
		return err
	}
	if free, ok := FreeSpace(filepath.Dir(path)); ok && free < int64(sizeMB)<<20+64<<20 {
		return fmt.Errorf("not enough free space: the larger vault is made next to the old one, which needs %s there for a moment, and only %s is free",
			SizeText(int64(sizeMB)<<20), SizeText(free))
	}
	if v.Mounted {
		if err := m.Lock(ctx, id); err != nil {
			return err
		}
	}
	after := context.WithoutCancel(ctx)
	defer func() {
		if e := m.lockOwn(after, id); err == nil {
			err = e
		}
		if v.Mounted {
			if _, oerr := m.Unlock(after, id, password); err == nil && oerr != nil {
				err = fmt.Errorf("the vault is larger now, but did not open again: %w", oerr)
			}
		}
	}()
	cipher, err := m.cipherOf(v.Vault, password)
	if err != nil {
		return err
	}
	old, err := m.unlock(ctx, id, password, true)
	if err != nil {
		return err
	}
	kind, err := filesystemOf(old.MountPoint)
	if err != nil {
		return err
	}

	base := strings.TrimSuffix(path, filepath.Ext(path)) + " (larger copy)"
	larger := base + filepath.Ext(path)
	for n := 2; ; n++ {
		if _, err := os.Lstat(larger); err != nil {
			break
		}
		larger = fmt.Sprintf("%s %d%s", base, n, filepath.Ext(path))
	}
	made := false
	defer func() {
		if made {
			return
		}
		if c, ok := m.FindByPath(larger); ok {
			if m.lockOwn(after, c.ID) != nil {
				return // it stays in the list, where it can be deleted
			}
			_ = m.Forget(c.ID)
		}
		_ = os.Remove(larger)
	}()
	next, err := m.Create(ctx, CreateRequest{Name: v.Name + " (larger copy)", Path: larger, SizeMB: sizeMB, Password: password, PIM: v.PIM,
		Encryption: cipher, Hash: v.Hash, Filesystem: kind, KeyfileOf: id})
	if err != nil {
		return err
	}
	total, err := treeSize(old.MountPoint)
	if err != nil {
		return err
	}
	text := "Copying the files of " + v.Name + "…"
	m.progress(text)
	stop := m.watchCopy(next.MountPoint, total, text)
	err = copyTree(ctx, old.MountPoint, next.MountPoint)
	stop()
	if err != nil {
		return fmt.Errorf("the files could not be copied, so the vault stays as it was: %w", err)
	}

	// Closed and opened again, so that what is compared comes from the file.
	if err := m.lockOwn(ctx, next.ID); err != nil {
		return err
	}
	if next, err = m.unlock(ctx, next.ID, password, true); err != nil {
		return err
	}
	if err := m.sameTree(ctx, old.MountPoint, next.MountPoint, total, "Checking the copy of "+v.Name+"…"); err != nil {
		return fmt.Errorf("the copy is not the same, so the vault stays as it was: %w", err)
	}
	if err := m.lockOwn(ctx, next.ID); err != nil {
		return err
	}
	if err := m.lockOwn(ctx, id); err != nil {
		return err
	}
	if err := os.Rename(larger, path); err != nil {
		return err
	}
	made = true
	err = m.update(id, func(x *Vault) { x.Hash, x.Encryption = next.Hash, cipher })
	if ferr := m.Forget(next.ID); err == nil {
		err = ferr
	}
	m.log("info", "[Vault] %q is %d MB now, it was %d MB", v.Name, sizeMB, v.Size>>20)
	return err
}

// lockOwn closes a vault that was opened here for reading or for the copy. A
// virus scanner that still looks at it does not matter then.
func (m *Manager) lockOwn(ctx context.Context, id string) error {
	err := m.Lock(ctx, id)
	if errors.Is(err, ErrInUse) {
		err = m.ForceLock(ctx, id)
	}
	return err
}

// cipherOf tells what a locked vault is encrypted with. Of a vault that was made
// elsewhere only AES can be recognised.
func (m *Manager) cipherOf(v Vault, password string) (string, error) {
	if v.Encryption != "" {
		return v.Encryption, nil
	}
	kfs, err := m.readKeyfiles(v)
	if err != nil {
		return "", err
	}
	defer clearKeyBytes(kfs...)
	home, done, err := m.homeOf(v)
	if err != nil {
		return "", err
	}
	defer done()
	h, err := veracrypt.OpenHeader(home.Disk, home.Size, veracrypt.Secret{Password: password, Keyfiles: kfs, PIM: v.PIM}, v.Hash)
	if errors.Is(err, veracrypt.ErrHeader) {
		if v.HasPassword {
			return "", errors.New("could not unlock: wrong password? Otherwise this vault uses another encryption than AES and cannot be made larger")
		}
		return "", errors.New("this vault uses another encryption than AES and cannot be made larger")
	}
	if err != nil {
		return "", err
	}
	h.Clear()
	return "AES", nil
}

// skipped: what the system itself keeps in the top folder of a drive.
func skipped(name string) bool {
	switch strings.ToLower(name) {
	case "system volume information", "$recycle.bin", "recycler", "lost+found",
		".trashes", ".fseventsd", ".spotlight-v100", ".temporaryitems", ".documentrevisions-v100":
		return true
	}
	return strings.HasPrefix(name, ".Trash-")
}

// walk calls fn for everything in a drive, with its path inside that drive.
func walk(root string, fn func(rel string, d fs.DirEntry) error) error {
	root = driveRoot(root)
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return err
		}
		if !strings.ContainsRune(rel, filepath.Separator) && skipped(rel) {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if err != nil {
			return err
		}
		return fn(rel, d)
	})
}

func treeSize(root string) (int64, error) {
	var n int64
	err := walk(root, func(_ string, d fs.DirEntry) error {
		if !d.Type().IsRegular() {
			return nil
		}
		st, err := d.Info()
		if err == nil {
			n += st.Size()
		}
		return err
	})
	return n, err
}

// watchCopy reports how much has arrived on a new drive until stop is called.
func (m *Manager) watchCopy(root string, total int64, text string) (stop func()) {
	start, ok := FreeSpace(driveRoot(root))
	if m.Step == nil || total <= 0 || !ok {
		return func() {}
	}
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if free, ok := FreeSpace(driveRoot(root)); ok {
					m.Step(int(min(max(start-free, 0), total)>>10), int(total>>10)+1, text)
				}
			}
		}
	}()
	return func() { close(done); <-finished }
}

// sameTree: everything of a is in b with the same contents.
func (m *Manager) sameTree(ctx context.Context, a, b string, total int64, text string) error {
	m.progress(text)
	a, b = driveRoot(a), driveRoot(b)
	one, two := make([]byte, 1<<20), make([]byte, 1<<20)
	var done int64
	told := time.Now()
	return walk(a, func(rel string, d fs.DirEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		pa, pb := filepath.Join(a, rel), filepath.Join(b, rel)
		st, err := os.Lstat(pb)
		if err != nil {
			return err
		}
		if st.Mode().Type() != d.Type() {
			return fmt.Errorf("%s became something else", rel)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			la, err := os.Readlink(pa)
			if err != nil {
				return err
			}
			if lb, err := os.Readlink(pb); err != nil || la != lb {
				return fmt.Errorf("%s points to something else", rel)
			}
			return nil
		}
		fa, err := os.Open(pa)
		if err != nil {
			return err
		}
		defer fa.Close()
		fb, err := os.Open(pb)
		if err != nil {
			return err
		}
		defer fb.Close()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			na, ea := io.ReadFull(fa, one)
			nb, eb := io.ReadFull(fb, two)
			for _, e := range []error{ea, eb} {
				if e != nil && e != io.EOF && e != io.ErrUnexpectedEOF {
					return e
				}
			}
			if !bytes.Equal(one[:na], two[:nb]) {
				return fmt.Errorf("%s differs", rel)
			}
			done += int64(na)
			if m.Step != nil && time.Since(told) > 500*time.Millisecond {
				told = time.Now()
				m.Step(int(min(done, total)>>10), int(total>>10)+1, text)
			}
			if ea != nil {
				return nil
			}
		}
	})
}
