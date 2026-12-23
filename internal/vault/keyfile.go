package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"

	"espcrypt/internal/veracrypt"
)

// KeyfileSizes are the lengths a new keyfile can have, in bytes. VeraCrypt mixes
// a keyfile down to 64 bytes, so longer ones are not harder to guess.
var KeyfileSizes = []int{32, 64, 256}

const defaultKeyfile = 64

func keyfileSize(n int) (int, error) {
	if n == 0 {
		return defaultKeyfile, nil
	}
	if !slices.Contains(KeyfileSizes, n) {
		return 0, errors.New("a keyfile can be 32, 64 or 256 bytes")
	}
	return n, nil
}

var errOtherCipher = errors.New("this does not work for a vault with another encryption than AES, or with this hash; on a Mac or Linux computer it does")

type fileDisk struct{ *os.File }

func (f fileDisk) Flush() error { return f.Sync() }

// Home is where a locked vault is: its file, and where its settings are kept.
type Home struct {
	Disk veracrypt.Disk
	Size int64
	Save func(Vault) error
}

func (m *Manager) homeOf(v Vault) (Home, func(), error) {
	f, err := os.OpenFile(v.Path, os.O_RDWR, 0)
	if err != nil {
		return Home{}, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return Home{}, nil, err
	}
	return Home{Disk: fileDisk{f}, Size: st.Size(), Save: func(n Vault) error {
		return m.update(v.ID, func(x *Vault) {
			x.KeyfileID, x.KeyfileFID, x.KeyLabel, x.DeviceSerial, x.HasPassword = n.KeyfileID, n.KeyfileFID, n.KeyLabel, n.DeviceSerial, n.HasPassword
			x.NextKeyfileID, x.NextKeyfileFID = n.NextKeyfileID, n.NextKeyfileFID
		})
	}}, func() { _ = f.Close() }, nil
}

// ChangeHeader changes the password of a locked vault.
func (m *Manager) ChangeHeader(v Vault, home Home, old, next string) error {
	kfs, err := m.readKeyfiles(v)
	if err != nil {
		return err
	}
	defer clearKeyBytes(kfs...)
	m.progress("Changing the vault password…")
	h, err := veracrypt.OpenHeader(home.Disk, home.Size, veracrypt.Secret{Password: old, Keyfiles: kfs, PIM: v.PIM}, v.Hash)
	if err != nil {
		return err
	}
	defer h.Clear()
	if err := h.Write(home.Disk, home.Size, veracrypt.Secret{Password: next, Keyfiles: kfs, PIM: v.PIM}); err != nil {
		return err
	}
	m.log("info", "[Vault] Password of %q changed", v.Name)
	return nil
}

// rekeyBoard is the board a new keyfile goes to. Not the backup of a mirror: the
// next sync would overwrite it there.
func (m *Manager) rekeyBoard(v Vault) (KeyStore, error) {
	d, err := m.keyDevice(v)
	if err != nil {
		return nil, err
	}
	if v.DeviceSerial != "" && !deviceHasSerial(d, v.DeviceSerial) && m.SameData != nil && m.SameData(v.DeviceSerial, d.Serial()) {
		return nil, fmt.Errorf("connect %s for this: it is the espvault this vault was made on", ChipLabel(v.DeviceSerial))
	}
	return d, nil
}

func readBack(d KeyStore, id int, want []byte) error {
	got, err := d.ReadDataObject(byte(id))
	if err != nil {
		return fmt.Errorf("the new keyfile could not be read back from your espvault: %w", err)
	}
	defer clearKeyBytes(got)
	if !bytes.Equal(got, want) {
		return errors.New("your espvault did not store the new keyfile correctly")
	}
	return nil
}

// Rekey gives a locked vault a new keyfile and deletes the old one. The files in
// the vault are not touched. Before anything changes, the new keyfile is on the
// espvault and noted with the vault, so a crash or a pulled plug at any moment
// leaves a vault that opens: Rekey then goes on where it stopped. It returns
// what was left behind.
func (m *Manager) Rekey(v Vault, home Home, password string, size int) (Vault, string, error) {
	size, err := keyfileSize(size)
	if err != nil {
		return v, "", err
	}
	d, err := m.rekeyBoard(v)
	if err != nil {
		return v, "", err
	}
	oldID, oldErr := m.keyfileIDOn(d, v)
	var secrets []veracrypt.Secret
	with := func(k []byte) veracrypt.Secret {
		return veracrypt.Secret{Password: password, Keyfiles: [][]byte{k}, PIM: v.PIM}
	}
	var old []byte
	if oldErr == nil {
		if old, oldErr = d.ReadDataObject(byte(oldID)); oldErr == nil {
			defer clearKeyBytes(old)
			secrets = append(secrets, with(old))
		}
	}
	var next []byte
	if o := objectAt(d, v.NextKeyfileID); v.NextKeyfileID > 0 && o != nil && o.Label == v.keyLabel() && o.FID == v.NextKeyfileFID {
		if next, err = d.ReadDataObject(byte(o.ID)); err != nil {
			return v, "", err
		}
		secrets = append([]veracrypt.Secret{with(next)}, secrets...)
	}
	if len(secrets) == 0 {
		return v, "", oldErr
	}
	m.progress("Checking the vault…")
	var h *veracrypt.Header
	for _, s := range secrets {
		if h, err = veracrypt.OpenHeader(home.Disk, home.Size, s, v.Hash); err == nil || !errors.Is(err, veracrypt.ErrHeader) {
			break
		}
	}
	if err != nil {
		return v, "", err
	}
	defer h.Clear()

	if next == nil {
		m.progress("Generating a new keyfile on your espvault…")
		if next, err = d.NewKeyfileBytes(size); err != nil {
			return v, "", err
		}
		if len(next) != size {
			return v, "", errors.New("your espvault did not make a keyfile")
		}
		id, err := d.CreateDataObject(v.keyLabel(), "VeraCrypt", true, next)
		if err != nil {
			return v, "", fmt.Errorf("storing the new keyfile on your espvault failed: %w", err)
		}
		noted := v
		noted.KeyLabel, noted.NextKeyfileID = v.keyLabel(), id
		if o := objectAt(d, id); o != nil {
			noted.NextKeyfileFID = o.FID
		}
		if err = readBack(d, id, next); err == nil && noted.NextKeyfileFID == "" {
			err = errors.New("your espvault did not store the new keyfile")
		}
		if err == nil {
			err = home.Save(noted)
		}
		if err != nil {
			_ = d.DeleteDataObject(byte(id))
			return v, "", err
		}
		v = noted
	}
	defer clearKeyBytes(next)
	m.progress("Giving the vault its new keyfile…")
	if err := h.Write(home.Disk, home.Size, with(next)); err != nil {
		return v, "", fmt.Errorf("the new keyfile is not completely in use yet; unlock the vault or try again to finish it: %w", err)
	}
	gone := v
	gone.KeyfileID = oldID
	v = v.withNext(d)
	if err := home.Save(v); err != nil {
		return v, "", fmt.Errorf("the vault has its new keyfile, but that could not be saved; unlock the vault to finish it: %w", err)
	}
	left := ""
	if oldErr == nil {
		left = m.dropOld(d, gone, v.KeyfileID)
	}
	m.log("info", "[Vault] %q has a new keyfile (%s)", v.Name, v.KeyfileFID)
	return v, left, nil
}

// withNext is the vault with its new keyfile in use.
func (v Vault) withNext(d KeyStore) Vault {
	v.KeyfileID, v.KeyfileFID, v.DeviceSerial = v.NextKeyfileID, v.NextKeyfileFID, d.Serial()
	v.NextKeyfileID, v.NextKeyfileFID = 0, ""
	return v
}

func headers(home Home) ([]byte, error) {
	b := make([]byte, 256<<10)
	if home.Size < int64(2*len(b)) {
		return nil, errors.New("this is not a vault file")
	}
	if _, err := home.Disk.ReadAt(b[:len(b)/2], 0); err != nil {
		return nil, err
	}
	_, err := home.Disk.ReadAt(b[len(b)/2:], home.Size-int64(len(b)/2))
	return b, err
}

func (m *Manager) usedBy(v Vault) string {
	for _, o := range m.Registry() {
		if o.ID != v.ID && (v.Server == "" || o.Server != v.Server || o.ServerItem != v.ServerItem) && v.SameKeyfile(o) {
			return fmt.Sprintf("because %q uses it too", o.Name)
		}
	}
	if m.UsedElsewhere != nil {
		return m.UsedElsewhere(v)
	}
	return ""
}

func (m *Manager) dropOld(d KeyStore, v Vault, inUse int) string {
	if why := m.usedBy(v); why != "" {
		return "the old keyfile stays, " + why
	}
	o := objectAt(d, v.KeyfileID)
	if o == nil || o.ID == inUse || o.Label != v.keyLabel() {
		return ""
	}
	if err := d.DeleteDataObject(byte(o.ID)); err != nil {
		return "the old keyfile could not be removed from your espvault"
	}
	return ""
}

// NewKeyfile gives a vault of this computer a new keyfile. An open vault is
// locked first and opened again afterwards.
func (m *Manager) NewKeyfile(ctx context.Context, id, password string, size int) (string, error) {
	v, err := m.Get(id)
	if err != nil {
		return "", err
	}
	if v.HasPassword && password == "" {
		return "", errors.New(ErrPasswordReq + ": this vault also has a password")
	}
	if _, err := m.rekeyBoard(v.Vault); err != nil {
		return "", err
	}
	if v.Mounted {
		if err := m.Lock(ctx, id); err != nil {
			return "", err
		}
	}
	left, err := m.rekeyFile(ctx, v.Vault, password, size)
	if v.Mounted {
		if _, oerr := m.Unlock(ctx, id, password); err == nil && oerr != nil {
			err = fmt.Errorf("the vault has its new keyfile, but did not open again: %w", oerr)
		}
	}
	return left, err
}

func (m *Manager) rekeyFile(ctx context.Context, v Vault, password string, size int) (string, error) {
	home, done, err := m.homeOf(v)
	if err != nil {
		return "", err
	}
	_, left, err := m.Rekey(v, home, password, size)
	done()
	if errors.Is(err, veracrypt.ErrHeader) {
		if runtime.GOOS == "windows" {
			if v.HasPassword {
				return "", fmt.Errorf("could not unlock: wrong password? Otherwise: %w", errOtherCipher)
			}
			return "", errOtherCipher
		}
		return m.rekeyWithVeraCrypt(ctx, v, home, password, size)
	}
	return left, err
}

// rekeyWithVeraCrypt is Rekey for the ciphers and hashes that only VeraCrypt has.
func (m *Manager) rekeyWithVeraCrypt(ctx context.Context, v Vault, home Home, password string, size int) (string, error) {
	size, err := keyfileSize(size)
	if err != nil {
		return "", err
	}
	if v.NextKeyfileID != 0 {
		return "", errors.New("an earlier new keyfile is not finished yet; unlock the vault once to finish it")
	}
	d, err := m.rekeyBoard(v)
	if err != nil {
		return "", err
	}
	oldID, err := m.keyfileIDOn(d, v)
	if err != nil {
		return "", err
	}
	old, err := d.ReadDataObject(byte(oldID))
	if err != nil {
		return "", err
	}
	defer clearKeyBytes(old)
	next, err := d.NewKeyfileBytes(size)
	if err != nil {
		return "", err
	}
	defer clearKeyBytes(next)
	info := veracrypt.Detect()
	if !info.Installed {
		return "", errors.New("could not unlock: wrong password? Otherwise this vault needs VeraCrypt for this, which is not installed")
	}
	before, err := headers(home)
	if err != nil {
		return "", err
	}
	paths, cleanup, err := veracrypt.TempKeyfiles([][]byte{old, next})
	if err != nil {
		return "", err
	}
	defer cleanup()
	id, err := d.CreateDataObject(v.keyLabel(), "VeraCrypt", true, next)
	if err != nil {
		return "", fmt.Errorf("storing the new keyfile on your espvault failed: %w", err)
	}
	was := v
	v.KeyLabel, v.NextKeyfileID = v.keyLabel(), id
	if o := objectAt(d, id); o != nil {
		v.NextKeyfileFID = o.FID
	}
	if err = readBack(d, id, next); err == nil {
		err = home.Save(v)
	}
	if err != nil {
		_ = d.DeleteDataObject(byte(id))
		return "", err
	}
	m.progress("Giving the vault its new keyfile…")
	if _, err := veracrypt.Change(ctx, info, veracrypt.ChangeOptions{Path: v.Path, OldPassword: password, NewPassword: password,
		OldPIM: v.PIM, NewPIM: v.PIM, OldKeyfiles: paths[:1], NewKeyfiles: paths[1:]}); err != nil {
		if after, herr := headers(home); herr == nil && bytes.Equal(before, after) {
			// Nothing was written, so the vault is as it was.
			if home.Save(was) == nil {
				_ = d.DeleteDataObject(byte(id))
			}
		}
		// Otherwise both keyfiles stay: the next unlock finds out which one it is.
		return "", fmt.Errorf("could not give the vault a new keyfile (wrong password?): %w", err)
	}
	v = v.withNext(d)
	if err := home.Save(v); err != nil {
		return "", err
	}
	was.KeyfileID = oldID
	return m.dropOld(d, was, id), nil
}
