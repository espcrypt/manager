package vmachine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"espcrypt/internal/vault"
)

const (
	Ext         = vault.MachineExt
	configName  = "machine.json"
	diskName    = "disk.qcow2"
	fileFormat  = "vm32"
	fileVersion = 1
)

type Config struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	OS         string `json:"os"`
	Distro     string `json:"distro"`
	Arch       string `json:"arch"`
	DiskGB     int    `json:"diskGb"`
	MemoryMB   int    `json:"memoryMb"`
	CPUs       int    `json:"cpus"`
	Network    string `json:"network"`
	GPU        string `json:"gpu"`
	SSHPort    int    `json:"sshPort"`
	SSH        string `json:"ssh,omitempty"`
	SSHKey     string `json:"sshKey,omitempty"`
	Disc       string `json:"disc"`
	Auto       bool   `json:"auto"`
	User       string `json:"user"`
	Password   string `json:"password"`
	Desktop    bool   `json:"desktop"`
	DesktopSet bool   `json:"desktopSet,omitempty"`
	Seeded     bool   `json:"seeded"`
	LockAfter  bool   `json:"lockAfter"`
	Win11      bool   `json:"win11"`
	Bypass     bool   `json:"bypass"`
	Storage    string `json:"storage"`
	Cipher     string `json:"cipher"`
	Created    string `json:"created"`
}

type driveFile struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Rev     int    `json:"rev"`
	Changed int64  `json:"changed"`
	Machine Config `json:"machine"`
}

type OpenResult struct {
	Machine *VM                   `json:"machine"`
	Added   bool                  `json:"added"`
	Choices []vault.KeyfileChoice `json:"choices"`
}

var (
	idRe      = regexp.MustCompile(`^[0-9a-f]{6,32}$`)
	distroRe  = regexp.MustCompile(`^[a-z0-9-]{0,24}$`)
	controlRe = regexp.MustCompile(`[\x00-\x1f\x7f]+`)
)

func inDrive(mount, name string) string {
	if strings.HasSuffix(mount, ":") {
		mount += string(filepath.Separator)
	}
	return filepath.Join(mount, name)
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	return p
}

func configOf(vm VM) Config {
	return Config{ID: vm.ID, Name: vm.Name, OS: vm.OS, Distro: vm.Distro, Arch: vm.Arch, DiskGB: vm.DiskGB, MemoryMB: vm.MemoryMB, CPUs: vm.CPUs,
		Network: vm.Network, GPU: vm.GPU, SSHPort: vm.SSHPort, SSH: vm.SSH, SSHKey: vm.SSHKey, Disc: baseName(vm.ISO), Auto: vm.Auto, User: vm.User, Password: vm.Password,
		Desktop: vm.Desktop, DesktopSet: vm.DesktopSet, Seeded: vm.Seeded, LockAfter: vm.LockAfter, Win11: vm.Win11, Bypass: vm.Bypass, Storage: vm.Storage, Cipher: vm.Cipher, Created: vm.Created}
}

func oneOf(v, def string, allowed ...string) string {
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

func cleanMachineName(s string) string { return strings.TrimSpace(nameRe.ReplaceAllString(s, "")) }

func (c Config) apply(vm VM, near string) VM {
	if name := cleanMachineName(c.Name); name != "" {
		vm.Name = name
	} else if vm.Name == "" {
		vm.Name = "Machine"
	}
	vm.OS = oneOf(c.OS, "other", "linux", "windows")
	vm.Arch = oneOf(c.Arch, "x86_64", "aarch64")
	if vm.Distro = ""; distroRe.MatchString(c.Distro) {
		vm.Distro = c.Distro
	}
	vm.DiskGB = min(max(c.DiskGB, 1), 65536)
	vm.MemoryMB = min(max(c.MemoryMB, 512), 1<<20)
	vm.CPUs = min(max(c.CPUs, 1), 256)
	vm.Network = oneOf(c.Network, "nat", "bridged", "hostonly", "none")
	vm.GPU = oneOf(c.GPU, "std", "virtio", "virtio-gl", "vga", "passthrough", "none")
	if vm.SSHPort == 0 && c.SSHPort >= 1024 && c.SSHPort <= 65535 {
		vm.SSHPort = c.SSHPort
	}
	vm.SSH, vm.SSHKey = oneOf(c.SSH, "", SSHOff, SSHPassword, SSHOpen, SSHKeyOnly), ""
	if PublicKey(c.SSHKey) == c.SSHKey {
		vm.SSHKey = c.SSHKey
	}
	vm.ISO = findDisc(baseName(c.Disc), vm.ISO, near)
	vm.Auto = c.Auto && vm.OS == "linux"
	vm.User, vm.Password = controlRe.ReplaceAllString(c.User, ""), controlRe.ReplaceAllString(c.Password, "")
	vm.DesktopSet = c.DesktopSet
	vm.Desktop, vm.Seeded, vm.LockAfter, vm.Win11, vm.Bypass = c.Desktop && (c.Seeded || c.DesktopSet), c.Seeded, c.LockAfter, c.Win11, c.Bypass
	vm.Storage, vm.Cipher = oneOf(c.Storage, "any", "local"), oneOf(c.Cipher, "fast", "max")
	if vm.Created == "" {
		vm.Created = controlRe.ReplaceAllString(c.Created, "")
	}
	return vm
}

func findDisc(name, current, near string) string {
	if name == "" || name == "." || name == ".." {
		return ""
	}
	places := []string{filepath.Join(CacheDir(), name)}
	if near != "" {
		places = append(places, filepath.Join(filepath.Dir(near), name))
	}
	if baseName(current) == name {
		places = append([]string{current}, places...)
	}
	for _, p := range places {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

var errNoConfig = errors.New("no machine settings in this file")

func readConfig(mount string) (driveFile, error) {
	var f driveFile
	in, err := os.Open(inDrive(mount, configName))
	if os.IsNotExist(err) {
		return f, errNoConfig
	}
	if err != nil {
		return f, err
	}
	defer in.Close()
	data, err := io.ReadAll(io.LimitReader(in, 1<<20))
	if err != nil {
		return f, err
	}
	if json.Unmarshal(data, &f) != nil || f.Format != fileFormat {
		return f, errors.New("the machine settings in this file are damaged")
	}
	if f.Version > fileVersion {
		return f, errors.New("this machine was saved by a newer espcrypt; update espcrypt to open it")
	}
	return f, nil
}

func writeConfig(mount string, vm VM) error {
	data, err := json.MarshalIndent(driveFile{Format: fileFormat, Version: fileVersion, Rev: vm.Rev, Changed: vm.Changed, Machine: configOf(vm)}, "", "  ")
	if err != nil {
		return err
	}
	path := inDrive(mount, configName)
	tmp := path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func (m *Manager) store(vm VM) error {
	if err := m.Store.Save(vm); err != nil {
		return err
	}
	if view, err := m.Vaults.Get(vm.VaultID); err == nil && view.Mounted {
		if err := writeConfig(view.MountPoint, vm); err != nil {
			m.logf("warn", "[VM] The settings of %s could not be written into its file: %v", vm.Name, err)
		}
	}
	return nil
}

func (m *Manager) commit(vm *VM) error {
	vm.Rev, vm.Changed = vm.Rev+1, time.Now().UnixMilli()
	return m.store(*vm)
}

func (m *Manager) uniqueName(name, id string) string {
	used := map[string]bool{}
	for _, v := range m.Store.All() {
		if v.ID != id {
			used[strings.ToLower(v.Name)] = true
		}
	}
	out := name
	for n := 2; used[strings.ToLower(out)]; n++ {
		out = fmt.Sprintf("%s %d", name, n)
	}
	return out
}

func (m *Manager) sync(vm VM, view vault.View) (VM, error) {
	f, err := readConfig(view.MountPoint)
	if errors.Is(err, errNoConfig) {
		return vm, m.commit(&vm)
	}
	if err != nil {
		return vm, err
	}
	other := f.Machine.ID != vm.ID
	switch {
	case other || f.Rev > vm.Rev || (f.Rev == vm.Rev && f.Changed > vm.Changed):
		vm = f.Machine.apply(vm, view.Path)
		vm.Name = m.uniqueName(vm.Name, vm.ID)
		vm.Rev, vm.Changed = f.Rev, f.Changed
		_ = m.Vaults.Rename(vm.VaultID, "VM "+vm.Name)
		m.logf("info", "[VM] %s: settings read from its file", vm.Name)
		if other {
			return vm, m.commit(&vm)
		}
		return vm, m.Store.Save(vm)
	case f.Rev < vm.Rev || f.Changed < vm.Changed:
		return vm, m.store(vm)
	}
	return vm, nil
}

func (m *Manager) byPath(path string) (VM, bool) {
	ids := map[string]bool{}
	for _, v := range m.Vaults.List() {
		if filepath.Clean(v.Path) == path {
			ids[v.ID] = true
		}
	}
	for _, vm := range m.Store.All() {
		if ids[vm.VaultID] {
			return vm, true
		}
	}
	return VM{}, false
}

func (m *Manager) OpenFile(ctx context.Context, path string, keyfileID int) (OpenResult, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return OpenResult{}, err
	}
	if vm, ok := m.byPath(path); ok {
		return OpenResult{Machine: &vm}, nil
	}
	known := ""
	for _, v := range m.Vaults.List() {
		if filepath.Clean(v.Path) == path {
			known = v.ID
		}
	}
	m.progress("Opening "+filepath.Base(path), 0, 0)
	r, err := m.Vaults.OpenFile(ctx, path, "", keyfileID, false)
	if err != nil {
		return OpenResult{}, err
	}
	if r.Vault == nil {
		return OpenResult{Choices: r.Choices}, nil
	}
	view := *r.Vault
	vm, err := m.adopt(view)
	if err != nil {
		_ = m.Vaults.Lock(ctx, view.ID)
		if known == "" {
			_ = m.Vaults.Forget(view.ID)
		}
		return OpenResult{}, err
	}
	_ = m.Vaults.Rename(view.ID, "VM "+vm.Name)
	if info := Detect(); !info.has(vm.Arch) {
		if err := m.Vaults.Lock(ctx, view.ID); err != nil {
			m.logf("warn", "[VM] The drive of %s stays unlocked: %v", vm.Name, err)
		}
	}
	m.logf("info", "[VM] %s opened from %s", vm.Name, path)
	m.changed()
	return OpenResult{Machine: &vm, Added: true}, nil
}

func (m *Manager) adopt(view vault.View) (VM, error) {
	if view.MountPoint == "" {
		return VM{}, errors.New("this computer cannot read the drive inside this file. On the computer where it was made, choose “Make portable” first")
	}
	f, err := readConfig(view.MountPoint)
	if errors.Is(err, errNoConfig) {
		if _, serr := os.Stat(inDrive(view.MountPoint, diskName)); serr == nil {
			return VM{}, errors.New("this machine still misses its settings. Start it once with this espcrypt on the computer where it was made, then copy the file again")
		}
		return VM{}, errors.New("there is no virtual machine in this file")
	}
	if err != nil {
		return VM{}, err
	}
	if _, err := os.Stat(inDrive(view.MountPoint, diskName)); err != nil {
		return VM{}, errors.New("the virtual disk is missing in this file")
	}
	id := f.Machine.ID
	if !idRe.MatchString(id) {
		id = newID()
	}
	if old, err := m.Store.Get(id); err == nil && old.ID == id {
		have, gerr := m.Vaults.Get(old.VaultID)
		if gerr != nil || !have.Exists {
			_ = m.Vaults.Forget(old.VaultID)
			old.VaultID = view.ID
			if err := m.Store.Save(old); err != nil {
				return VM{}, err
			}
			return m.sync(old, view)
		}
		id = newID()
	}
	vm := f.Machine.apply(VM{ID: id, VaultID: view.ID}, view.Path)
	vm.Name = m.uniqueName(vm.Name, id)
	vm.Rev, vm.Changed = f.Rev, f.Changed
	if vm.SSHPort == 0 {
		vm.SSHPort, _ = freePort()
	}
	if id != f.Machine.ID {
		return vm, m.commit(&vm)
	}
	return vm, m.Store.Save(vm)
}

func freeFile(dir, name string) string {
	name = vault.SafeName(name)
	p := filepath.Join(dir, name+Ext)
	for n := 2; ; n++ {
		if _, err := os.Lstat(p); err != nil {
			return p
		}
		p = filepath.Join(dir, fmt.Sprintf("%s %d%s", name, n, Ext))
	}
}

func (m *Manager) giveExt(vm VM, view vault.View) vault.View {
	if view.Mounted || !view.Exists || strings.EqualFold(filepath.Ext(view.Path), Ext) {
		return view
	}
	target := freeFile(filepath.Dir(view.Path), vm.Name)
	if err := m.Vaults.MoveFile(view.ID, target); err != nil {
		m.logf("warn", "[VM] %s keeps its old file name: %v", vm.Name, err)
		return view
	}
	m.logf("info", "[VM] %s is now the file %s", vm.Name, target)
	if v, err := m.Vaults.Get(view.ID); err == nil {
		return v
	}
	return view
}

func driveSizeMB(diskGB int) int {
	mb := diskGB*1024 + diskGB*1024/20 + 256
	return (mb + 127) / 128 * 128
}

func (m *Manager) MakePortable(ctx context.Context, id string) (VM, error) {
	vm, err := m.Store.Get(id)
	if err != nil {
		return VM{}, err
	}
	if m.isRunning(vm.ID) {
		return VM{}, errors.New("shut the machine down first")
	}
	old, err := m.Vaults.Get(vm.VaultID)
	if err != nil {
		return VM{}, errors.New("the encrypted drive of this machine is missing")
	}
	if vm.Storage != "local" {
		return VM{}, errors.New("this machine already works on every computer")
	}
	dir := filepath.Dir(old.Path)
	size := driveSizeMB(vm.DiskGB)
	if err := roomFor(dir, size); err != nil {
		return VM{}, err
	}
	if !old.Mounted {
		m.progress("Unlocking the drive with your espvault", 0, 0)
		if old, err = m.Vaults.Unlock(ctx, vm.VaultID, ""); err != nil {
			return VM{}, err
		}
	}
	defer func() { _ = m.Vaults.Lock(context.Background(), old.ID) }()
	m.progress("Creating the new file", 0, 0)
	view, err := m.Vaults.Create(ctx, vault.CreateRequest{Name: "VM " + vm.Name, Path: freeFile(dir, vm.Name), SizeMB: size, Filesystem: DriveFilesystem("any"),
		Encryption: DriveCipher(vm.Cipher), KeyfileOf: old.ID})
	if err != nil {
		return VM{}, err
	}
	fail := func(err error) (VM, error) {
		_ = m.Vaults.Lock(context.Background(), view.ID)
		_ = os.Remove(view.Path)
		_ = m.Vaults.Forget(view.ID)
		return VM{}, err
	}
	if err := m.copyDrive(ctx, old.MountPoint, view.MountPoint); err != nil {
		return fail(err)
	}
	next := vm
	next.VaultID, next.Storage = view.ID, "any"
	if err := m.commit(&next); err != nil {
		return fail(err)
	}
	if _, err := readConfig(view.MountPoint); err != nil {
		_ = m.Store.Save(vm)
		return fail(err)
	}
	_ = m.Vaults.Rename(old.ID, "VM "+vm.Name+" (old drive)")
	if err := m.Vaults.Lock(ctx, view.ID); err != nil {
		m.logf("warn", "[VM] The drive of %s stays unlocked: %v", vm.Name, err)
	}
	m.logf("info", "[VM] %s now works on every computer: %s", vm.Name, view.Path)
	m.changed()
	return next, nil
}

func (m *Manager) copyDrive(ctx context.Context, from, to string) error {
	src, dst := inDrive(from, diskName), inDrive(to, diskName)
	st, err := os.Stat(src)
	if err != nil {
		return errors.New("the virtual disk is missing in the drive")
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if d, err := os.Stat(dst); err == nil {
					m.progress("Copying the machine", min(d.Size(), st.Size()*99/100), st.Size())
				}
			}
		}
	}()
	_, err = runTool(ctx, "qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", src, dst)
	close(stop)
	<-finished
	if err != nil {
		return err
	}
	m.progress("Checking the copy", 0, 0)
	if _, err := runTool(ctx, "qemu-img", "compare", "-f", "qcow2", "-F", "qcow2", src, dst); err != nil {
		return fmt.Errorf("the copy is not the same as the original: %w", err)
	}
	vars, _ := filepath.Glob(inDrive(from, "vars*.fd"))
	for _, v := range vars {
		data, err := os.ReadFile(v)
		if err != nil {
			return err
		}
		if err := os.WriteFile(inDrive(to, filepath.Base(v)), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func roomFor(dir string, sizeMB int) error {
	if free := FreeGB(dir); free >= 0 && int64(sizeMB) > int64(free)*1024-1024 {
		return fmt.Errorf("not enough free space: this drive needs about %d GB and only %d GB is free there. Choose a smaller drive or another location", sizeMB/1024+1, free)
	}
	return nil
}
