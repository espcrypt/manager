package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/vault"
)

// liveVault is a server vault that is open live on this computer.
type liveVault struct {
	disk   *LiveDisk
	detach func() error
	device string
}

var (
	liveMu    sync.Mutex
	liveOpen  = map[string]*liveVault{}
	// Windows reads the vault through iSCSI, Linux through a FUSE file and
	// macOS through a local NFS share; any other system still downloads it.
	liveLocal = runtime.GOOS == "windows" || runtime.GOOS == "linux" || runtime.GOOS == "darwin"
)

var errLiveUnavailable = errors.New("live disk unavailable")

func liveKey(server, id string) string { return server + "/" + id }

type Drives struct {
	Servers  *Manager
	Vaults   *vault.Manager
	Progress func(text string) Progress
	Notice   func(title, body string)
	OnWait   func(server string)
}

type DriveView struct {
	ContainerView
	HasPassword bool   `json:"hasPassword"`
	Mounted     bool   `json:"mounted"`
	MountPoint  string `json:"mountPoint"`
	VaultID     string `json:"vaultId"`
}

func (d *Drives) progress(text string) Progress {
	if d.Progress == nil {
		return nil
	}
	return d.Progress(text)
}

func (d *Drives) notice(title, body string) {
	if d.Notice != nil {
		d.Notice(title, body)
	}
}

func (d *Drives) List(ctx context.Context, server string) ([]DriveView, error) {
	list, err := d.Servers.Containers(ctx, server)
	if err != nil {
		return nil, err
	}
	var local []vault.View
	out := make([]DriveView, 0, len(list))
	for _, c := range list {
		v := DriveView{ContainerView: c}
		var meta vault.Vault
		if json.Unmarshal(c.Meta, &meta) == nil {
			v.HasPassword = meta.HasPassword
		}
		if c.Path != "" {
			if local == nil {
				local = d.Vaults.List()
			}
			for _, l := range local {
				if l.Server == c.Server && l.ServerItem == c.ID {
					v.Mounted, v.MountPoint, v.VaultID = l.Mounted, l.MountPoint, l.ID
				}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (d *Drives) meta(ctx context.Context, server, id string) (vault.Vault, error) {
	var v vault.Vault
	c, err := d.Servers.ContainerConfig(ctx, server, id)
	if errors.Is(err, os.ErrNotExist) {
		return v, errors.New("this vault is no longer on the server")
	}
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(c.Meta, &v); err != nil {
		return v, errors.New("the settings of this vault are damaged")
	}
	v.Name, v.Server, v.ServerItem = c.Name, server, id
	return v, nil
}

func (d *Drives) CheckIn(ctx context.Context, server, id, name, file string) error {
	copied, err := d.Servers.CheckIn(ctx, server, id, d.progress("Sending the changes of "+name+" to the server…"))
	if err != nil {
		d.Servers.logf("warn", "[Server] The changes of %s stay on this computer until the server answers: %v", name, err)
		d.notice(name+" is not on the server yet", "Your changes are kept, still encrypted, on this computer. espcrypt sends them as soon as the server answers.")
		if d.OnWait != nil {
			d.OnWait(server)
		}
		return err
	}
	if v, ok := d.Vaults.FindByPath(file); ok {
		_ = d.Vaults.Forget(v.ID)
	}
	if copied != "" {
		d.notice(name+" was changed on two computers", "Your version is on the server as “"+copied+"”.")
	}
	return nil
}

func (d *Drives) AfterLock(ctx context.Context, v vault.Vault) error {
	if v.Server != "" && d.closeLive(ctx, v.Server, v.ServerItem) {
		_ = d.Vaults.Forget(v.ID)
		return nil
	}
	if v.Server != "" {
		_ = d.CheckIn(ctx, v.Server, v.ServerItem, v.Name, v.Path)
	}
	return nil
}

func (d *Drives) Open(ctx context.Context, server, id string, take bool, password string) (vault.View, error) {
	v, err := d.meta(ctx, server, id)
	if err != nil {
		return vault.View{}, err
	}
	if err := d.Vaults.Ready(v); err != nil {
		return vault.View{}, err
	}
	if v.HasPassword && password == "" {
		return vault.View{}, errors.New(vault.ErrPasswordReq + ": this vault also has a password")
	}
	if liveLocal {
		view, err := d.openLive(ctx, v, server, id, take, password)
		if !errors.Is(err, errLiveUnavailable) {
			return view, err
		}
		// This computer cannot offer the vault as a live disk (for example
		// FUSE is missing): fall back to working on a downloaded copy.
		d.Servers.logf("warn", "[Server] Live opening is not possible here (%v); using a working copy instead", err)
	}
	file, _, err := d.Servers.CheckOut(ctx, server, id, take, d.progress("Getting "+v.Name+" from the server…"))
	if err != nil {
		return vault.View{}, err
	}
	v.Path = file
	if have, ok := d.Vaults.FindByPath(file); ok {
		v = have
	} else if v, err = d.Vaults.Adopt(v); err != nil {
		return vault.View{}, err
	}
	view, err := d.Vaults.Unlock(ctx, v.ID, password)
	if err != nil {
		_ = d.CheckIn(ctx, server, id, v.Name, file)
	}
	return view, err
}

// openLive opens a server vault without copying it: VeraCrypt mounts a disk
// whose blocks are read and written on the server as they are used.
func (d *Drives) openLive(ctx context.Context, v vault.Vault, server, id string, take bool, password string) (vault.View, error) {
	key := liveKey(server, id)
	liveMu.Lock()
	open := liveOpen[key]
	liveMu.Unlock()
	if open == nil {
		say := d.progress("Connecting " + v.Name + " live on the server…")
		if say != nil {
			say(0, 0)
		}
		disk, err := d.Servers.AttachLive(ctx, server, id, take)
		if err != nil {
			return vault.View{}, err
		}
		device, detach, err := attachDisk(ctx, id, v.Name, disk, func(f string, a ...any) { d.Servers.logf("warn", "[Server] "+f, a...) })
		if err != nil {
			_ = disk.Close(context.WithoutCancel(ctx))
			if runtime.GOOS != "windows" {
				return vault.View{}, fmt.Errorf("%w: %v", errLiveUnavailable, err)
			}
			return vault.View{}, err
		}
		open = &liveVault{disk: disk, detach: detach, device: device}
		liveMu.Lock()
		liveOpen[key] = open
		liveMu.Unlock()
	}
	v.Path = open.device
	if have, ok := d.Vaults.FindByPath(open.device); ok && have.Server == server && have.ServerItem == id {
		v = have
	} else {
		var err error
		if v, err = d.Vaults.Adopt(v); err != nil {
			d.closeLive(ctx, server, id)
			return vault.View{}, err
		}
	}
	view, err := d.Vaults.Unlock(ctx, v.ID, password)
	if err != nil && ctx.Err() == nil {
		// A disk that Windows has only just added is not always ready yet.
		time.Sleep(2 * time.Second)
		view, err = d.Vaults.Unlock(ctx, v.ID, password)
	}
	if err != nil {
		d.closeLive(ctx, server, id)
		_ = d.Vaults.Forget(v.ID)
	}
	return view, err
}

// closeLive disconnects a live vault; false when it was not open live.
func (d *Drives) closeLive(ctx context.Context, server, id string) bool {
	key := liveKey(server, id)
	liveMu.Lock()
	open := liveOpen[key]
	delete(liveOpen, key)
	liveMu.Unlock()
	if open == nil {
		return false
	}
	_ = open.detach()
	name := open.disk.Config.Name
	if err := open.disk.Close(context.WithoutCancel(ctx)); err != nil {
		d.Servers.logf("warn", "[Server] Closing %s on the server: %v", name, err)
		d.notice(name+" may not be fully saved", "The server did not confirm the last changes: "+err.Error())
	} else {
		d.Servers.logf("info", "[Server] %s is locked; everything is saved on the server", name)
		d.notice(name+" is locked", "Everything is saved on the server.")
	}
	return true
}

// CloseAllLive disconnects every live vault, for when espcrypt quits.
func (d *Drives) CloseAllLive(ctx context.Context) {
	liveMu.Lock()
	keys := make([][2]string, 0, len(liveOpen))
	for k := range liveOpen {
		server, id, _ := strings.Cut(k, "/")
		keys = append(keys, [2]string{server, id})
	}
	liveMu.Unlock()
	for _, k := range keys {
		d.closeLive(ctx, k[0], k[1])
	}
}

func (d *Drives) put(ctx context.Context, v vault.Vault, server string) (string, error) {
	meta, err := json.Marshal(v.Portable())
	if err != nil {
		return "", err
	}
	return d.Servers.AddContainer(ctx, server, v.Path, ContainerConfig{Name: v.Name, Meta: meta}, d.progress("Copying "+v.Name+" to the server…"))
}

func (d *Drives) MoveToServer(ctx context.Context, id, server string, keepOld bool) (string, error) {
	view, err := d.Vaults.Get(id)
	if err != nil {
		return "", err
	}
	if view.Server != "" {
		return "", errors.New("this vault is on a server already")
	}
	if view.Mounted {
		if err := d.Vaults.Lock(ctx, id); err != nil {
			return "", err
		}
	}
	item, err := d.put(ctx, view.Vault, server)
	if err != nil || keepOld {
		return item, err
	}
	if err := os.Remove(view.Path); err != nil {
		return item, fmt.Errorf("the vault is on the server now, but its old file could not be deleted: %w", err)
	}
	return item, d.Vaults.Forget(id)
}

func (d *Drives) Create(ctx context.Context, server string, r vault.CreateRequest) (string, error) {
	if _, _, err := d.Servers.Open(server); err != nil {
		return "", err
	}
	if err := os.MkdirAll(d.Servers.WorkDir, 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(d.Servers.WorkDir, "new-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	r.Path = filepath.Join(dir, vault.SafeName(r.Name)+vault.Ext)
	view, err := d.Vaults.Create(ctx, r)
	if err != nil {
		return "", err
	}
	err = d.Vaults.Lock(ctx, view.ID)
	item := ""
	if err == nil {
		item, err = d.put(ctx, view.Vault, server)
	}
	if err != nil {
		_ = d.Vaults.ForceLock(ctx, view.ID)
		if left, derr := d.Vaults.Destroy(ctx, view.ID); derr != nil || left != "" {
			d.Servers.logf("warn", "[Server] The unfinished vault could not be removed completely: %v %s", derr, left)
		}
		return "", err
	}
	return item, d.Vaults.Forget(view.ID)
}

func (d *Drives) MoveToComputer(ctx context.Context, server, id, file string, keepOld bool) (vault.View, error) {
	v, err := d.meta(ctx, server, id)
	if err != nil {
		return vault.View{}, err
	}
	if file == "" {
		file = vault.DefaultPath(v.Name)
	}
	if _, err := os.Stat(file); err == nil {
		return vault.View{}, fmt.Errorf("%s already exists", filepath.Base(file))
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return vault.View{}, err
	}
	for _, have := range d.Vaults.List() {
		if have.Server == server && have.ServerItem == id && have.Mounted {
			return vault.View{}, errors.New("lock this vault first")
		}
	}
	work, _, err := d.Servers.CheckOut(ctx, server, id, false, d.progress("Copying "+v.Name+" to this computer…"))
	if err != nil {
		return vault.View{}, err
	}
	err = moveFile(work, file)
	if ferr := d.Servers.FreeContainer(context.WithoutCancel(ctx), server, id); err == nil {
		err = ferr
	}
	if err != nil {
		return vault.View{}, err
	}
	v.Path, v.Server, v.ServerItem = file, "", ""
	if v, err = d.Vaults.Adopt(v); err != nil {
		return vault.View{}, err
	}
	if !keepOld {
		if err := d.Servers.DropContainer(ctx, server, id); err != nil {
			return vault.View{}, fmt.Errorf("the vault is on this computer now, but the server still has the old one: %w", err)
		}
	}
	return d.Vaults.Get(v.ID)
}

func moveFile(from, to string) error {
	if os.Rename(from, to) == nil {
		return nil
	}
	body, _, err := LocalFS{}.Open(context.Background(), from)
	if err != nil {
		return err
	}
	defer body.Close()
	return LocalFS{}.Write(context.Background(), to, body, time.Now(), ExpectNone)
}

func (d *Drives) Delete(ctx context.Context, server, id string) (string, error) {
	v, verr := d.meta(ctx, server, id)
	if err := d.Servers.DropContainer(ctx, server, id); err != nil {
		return "", err
	}
	if verr != nil {
		return "its keyfile stays on your espvault", nil
	}
	list, err := d.Servers.Containers(ctx, server)
	if err != nil {
		return "its keyfile stays on your espvault", nil
	}
	for _, c := range list {
		var other vault.Vault
		if json.Unmarshal(c.Meta, &other) == nil && other.SameKeyfile(v) {
			return fmt.Sprintf("its keyfile stays, because %q uses it too", c.Name), nil
		}
	}
	return d.Vaults.DropKeyfile(v), nil
}

func (d *Drives) Recover(ctx context.Context, server string) error {
	var failed error
	for _, p := range d.Servers.PendingContainers(server) {
		if known, ok := d.Vaults.FindByPath(p.File); ok {
			if view, err := d.Vaults.Get(known.ID); err == nil && view.Mounted {
				if _, _, err := d.Servers.CheckOut(ctx, p.Server, p.ID, false, nil); err != nil {
					d.Servers.logf("warn", "[Server] %s is open here, but its lock on the server is gone: %v", p.Name, err)
				}
				continue
			}
		}
		if err := d.CheckIn(ctx, p.Server, p.ID, p.Name, p.File); err != nil {
			failed = err
		}
	}
	return failed
}
