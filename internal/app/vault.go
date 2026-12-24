package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"espcrypt/internal/front"
	"espcrypt/internal/server"
	"espcrypt/internal/vault"
)

const VaultExt = vault.Ext

func (a *App) newVaultManager() *vault.Manager {
	m := vault.NewManager(a.keyStore)
	m.Devices = a.allKeyStores
	m.Progress = func(s string) { a.progress("vault", 0, 0, s) }
	m.Step = func(done, total int, s string) { a.progress("vault", done, total, s) }
	m.Log = a.logf
	m.SameData = a.mirrorPartners
	m.AfterLock = a.vaultLocked
	m.AfterOpen = func(v vault.Vault) {
		if v.Server == "" {
			if err := server.Guard(); err != nil {
				a.logf("warn", "[Vault] When espcrypt is stopped by force, %s stays open: %v", v.Name, err)
			}
		}
	}
	m.UsedElsewhere = func(v vault.Vault) string {
		a.servers()
		return a.drives.UsesKeyfile(v)
	}
	m.OnChange = func() {
		if a.ctx != nil {
			front.Emit("vaults:changed", nil)
		}
	}
	return m
}

func (a *App) ctxOrBg() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

func (a *App) reveal(v vault.View) {
	if a.GetSettings().OpenAfterUnlock && v.MountPoint != "" {
		a.OpenPath(v.MountPoint)
	}
}

func (a *App) ListVaults() []vault.View {
	all := a.vm.List()
	for i := range all {
		all[i].Own = all[i].KeyfileOnDevice || a.ownsSerial(all[i].DeviceSerial)
	}
	machines := a.machines().Store.All()
	if len(machines) == 0 {
		return all
	}
	hidden := map[string]bool{}
	for _, m := range machines {
		hidden[m.VaultID] = true
	}
	out := make([]vault.View, 0, len(all))
	for _, v := range all {
		if !hidden[v.ID] {
			out = append(out, v)
		}
	}
	return out
}

func (a *App) CreateVault(r vault.CreateRequest) (vault.View, error) {
	v, err := a.vm.Create(a.ctxOrBg(), r)
	if err == nil {
		a.reveal(v)
	}
	return v, err
}

func (a *App) UnlockVault(id, password string) (vault.View, error) {
	if v, err := a.vm.Find(id); err == nil && v.Server != "" {
		return a.OpenServerContainer(v.Server, v.ServerItem, false, password)
	}
	v, err := a.vm.Unlock(a.ctxOrBg(), id, password)
	if err == nil {
		a.reveal(v)
	}
	return v, err
}

func (a *App) LockVault(id string) error {
	return inUse(a.vm.Lock(a.ctxOrBg(), id))
}

func (a *App) ForceLockVault(id string) error { return a.vm.ForceLock(a.ctxOrBg(), id) }

func (a *App) LockAllVaults() error {
	if _, err := a.vm.LockAll(a.ctxOrBg()); err != nil {
		return err
	}
	a.closeServers("", true)
	return nil
}

func (a *App) RenameVault(id, name string) error {
	if v, err := a.vm.Find(id); err == nil && v.Server != "" {
		return a.RenameServerContainer(v.Server, v.ServerItem, name)
	}
	return a.vm.Rename(id, name)
}

// DeleteVault deletes a vault file of this computer and its keyfile. It returns
// what was left behind.
func (a *App) DeleteVault(id string, force bool) (string, error) {
	if v, err := a.vm.Find(id); err == nil && v.Server != "" {
		return a.DeleteServerContainer(v.Server, v.ServerItem, force)
	}
	if force {
		if err := a.vm.ForceLock(a.ctxOrBg(), id); err != nil {
			return "", err
		}
	}
	left, err := a.vm.Destroy(a.ctxOrBg(), id)
	return left, inUse(err)
}

func (a *App) ForgetVault(id string) error { return a.vm.Forget(id) }

func (a *App) ChangeVaultPassword(id, oldPassword, newPassword string) error {
	if v, err := a.vm.Find(id); err == nil && v.Server != "" {
		return a.ChangeServerContainerPassword(v.Server, v.ServerItem, oldPassword, newPassword)
	}
	return a.vm.ChangePassword(a.ctxOrBg(), id, oldPassword, newPassword)
}

// NewVaultKeyfile gives a vault a new keyfile of size bytes and deletes the old
// one. The files in the vault are not touched. It returns what was left behind.
func (a *App) NewVaultKeyfile(id, password string, size int) (string, error) {
	if v, err := a.vm.Find(id); err == nil && v.Server != "" {
		return a.NewServerContainerKeyfile(v.Server, v.ServerItem, password, size)
	}
	left, err := a.vm.NewKeyfile(a.ctxOrBg(), id, password, size)
	return left, inUse(err)
}

// ExpandVault makes a vault file of this computer larger. An open vault is
// closed meanwhile and opened again afterwards.
func (a *App) ExpandVault(id, password string, sizeMB int) error {
	return inUse(a.vm.Expand(a.ctxOrBg(), id, password, sizeMB))
}

func (a *App) OpenVaultFile(path, password string, keyfileID int, hasPassword bool) (vault.OpenResult, error) {
	r, err := a.vm.OpenFile(a.ctxOrBg(), path, password, keyfileID, hasPassword)
	if err == nil && r.Vault != nil {
		a.reveal(*r.Vault)
	}
	return r, err
}

func (a *App) RevealVault(id string) error {
	v, err := a.vm.Find(id)
	if err != nil {
		return err
	}
	a.RevealPath(v.Path)
	return nil
}

func (a *App) PickVaultFile(create bool, name string) (string, error) {
	var p string
	var err error
	_ = os.MkdirAll(vault.DefaultDir(), 0o700)
	if create {
		p, err = front.SaveFile(front.Files{Title: "Where should the vault be stored?",
			Folder: vault.DefaultDir(), Name: filepath.Base(vault.DefaultPath(name)), InPlace: true})
		if err == nil && p != "" && !strings.EqualFold(filepath.Ext(p), VaultExt) {
			p += VaultExt
		}
	} else {
		p, err = front.OpenFile(front.Files{Title: "Open a vault", Folder: vault.DefaultDir(), InPlace: true})
	}
	if err != nil {
		return "", fmt.Errorf("could not open the file dialog: %w", err)
	}
	if p == "" {
		return "", errors.New("cancelled")
	}
	return p, nil
}

// handleArgs does what the program was started for. It returns false when that
// was only to show its window.
func (a *App) handleArgs(args []string) bool {
	if len(args) > 0 && (args[0] == EncryptArg || args[0] == DecryptArg) {
		a.askForFiles(takeHandedIn())
		return true
	}
	var sealed []string
	for _, arg := range args {
		if isSealed(arg) {
			sealed = append(sealed, arg)
			continue
		}
		if ext := strings.ToLower(filepath.Ext(arg)); ext == VaultExt || ext == vault.MachineExt || ext == ".hc" {
			a.openVaultFromOS(arg)
			return true
		}
	}
	if len(sealed) > 0 {
		a.openSealedFromOS(sealed)
	}
	return len(sealed) > 0
}

func (a *App) openVaultFromOS(path string) {
	if isSealed(path) {
		a.openSealedFromOS([]string{path})
		return
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	a.mu.Lock()
	ready := a.ctx != nil
	a.mu.Unlock()
	if ready && !strings.EqualFold(filepath.Ext(path), vault.MachineExt) {
		if v, ok := a.vm.FindByPath(path); ok {
			if vv, err := a.vm.Get(v.ID); err == nil && vv.Mounted {
				a.OpenPath(vv.MountPoint)
				return
			}
		}
	}
	a.mu.Lock()
	a.pendingOpen = path
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		front.Show()
		front.Emit("vault:open-file", path)
	}
}

func (a *App) TakePendingVaultOpen() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.pendingOpen
	a.pendingOpen = ""
	return p
}

func (a *App) mirrorPartners(x, y string) bool {
	c := a.mirrorConfig()
	if c.Main == "" || c.Backup == "" {
		return false
	}
	norm := func(s string) string { return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), ":", " ")) }
	x, y = norm(x), norm(y)
	m, b := norm(c.Main), norm(c.Backup)
	return (x == m && y == b) || (x == b && y == m)
}
