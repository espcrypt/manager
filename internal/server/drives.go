package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
)

// liveVault is a server vault that is open live on this computer.
type liveVault struct {
	name    string
	session string
	device  string
	moved   func() news
	// mounted hears on which drive the vault is; close gives everything free.
	mounted func(drive string)
	close   func(ctx context.Context) (detach, closing error)
	gave    func(ctx context.Context) error // gives it free when its keeper died
	// ready is set once the vault is mounted; from then on a mount that is gone
	// (ejected in Finder or Explorer) means the vault was closed.
	ready bool
	gone  int
}

var (
	liveMu   sync.Mutex
	liveOpen = map[string]*liveVault{}
	// liveBusy has one lock per server vault, so that two actions on the same
	// vault never cross; liveClosing is closed when a vault is fully given free.
	liveBusy    = map[string]chan struct{}{}
	liveClosing = map[string]chan struct{}{}
	// Windows reads the vault through iSCSI, Linux through a FUSE file and
	// macOS through a local NFS share; any other system still downloads it.
	// 32-bit Linux has no live disk (see live_other.go).
	liveLocal = runtime.GOOS == "windows" || runtime.GOOS == "darwin" || (runtime.GOOS == "linux" && strconv.IntSize == 64)
)

var (
	busyWait  = 20 * time.Second
	closeWait = 45 * time.Second
	readWait  = 45 * time.Second
)

var (
	errBusyVault    = errors.New("something else is still being done with this vault; try again in a moment")
	errClosingVault = errors.New("this vault is still being closed on the server; try again in a moment")
	errSlowServer   = errors.New("the server did not tell about this vault in time; check your connection and try again")
)

func liveKey(server, id string) string { return server + "/" + id }

// one waits until nothing else works on this vault; call the result when done.
func (d *Drives) one(server, id string) func() {
	turn := d.turn(server, id)
	turn <- struct{}{}
	return func() { <-turn }
}

func within[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	type answer struct {
		v   T
		err error
	}
	got := make(chan answer, 1)
	go func() {
		v, err := fn()
		got <- answer{v, err}
	}()
	select {
	case a := <-got:
		return a.v, a.err
	case <-ctx.Done():
		var none T
		return none, ctx.Err()
	}
}

func (d *Drives) turn(server, id string) chan struct{} {
	key := liveKey(server, id)
	liveMu.Lock()
	defer liveMu.Unlock()
	turn := liveBusy[key]
	if turn == nil {
		turn = make(chan struct{}, 1)
		liveBusy[key] = turn
	}
	return turn
}

func (d *Drives) oneSoon(ctx context.Context, server, id string) (func(), error) {
	turn := d.turn(server, id)
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(busyWait):
		return nil, errBusyVault
	}
}

// settled waits until a vault that is being closed is given free.
func settled(ctx context.Context, server, id string) error {
	liveMu.Lock()
	done := liveClosing[liveKey(server, id)]
	liveMu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(closeWait):
		return errClosingVault
	}
}

// here lists the entries of this server vault in the list of this computer.
func (d *Drives) here(server, id string) []vault.View {
	var out []vault.View
	for _, v := range d.Vaults.List() {
		if v.Server == server && v.ServerItem == id {
			out = append(out, v)
		}
	}
	return out
}

func (d *Drives) forget(server, id string) {
	for _, v := range d.Vaults.Registry() {
		if v.Server == server && v.ServerItem == id {
			_ = d.Vaults.Forget(v.ID)
		}
	}
}

// Close locks a server vault that is open on this computer.
func (d *Drives) Close(ctx context.Context, server, id string, force bool) error {
	free, err := d.oneSoon(ctx, server, id)
	if err != nil {
		return err
	}
	defer free()
	if err := d.close(ctx, server, id, force); err != nil {
		return err
	}
	for _, v := range d.Vaults.Registry() {
		if v.Server == server && v.ServerItem == id && isLivePath(v.Path) {
			_ = d.Vaults.Forget(v.ID)
		}
	}
	return nil
}

// close locks this vault when it is open here and gives it free on the server.
func (d *Drives) close(ctx context.Context, server, id string, force bool) error {
	for _, v := range d.here(server, id) {
		if !v.Mounted {
			continue
		}
		lock := d.Vaults.Lock
		if force {
			lock = d.Vaults.ForceLock
		}
		if err := lock(ctx, v.ID); err != nil {
			return err
		}
	}
	if err := settled(ctx, server, id); err != nil {
		return err
	}
	d.closeLive(ctx, server, id, false)
	return nil
}

type Drives struct {
	Servers  *Manager
	Vaults   *vault.Manager
	Progress func(text string) Progress
	Notice   func(title, body string)
	OnWait   func(server string)
	// Apart opens live vaults in a process of their own (see keeper.go), for
	// programs whose main function knows KeeperArg.
	Apart bool
}

type DriveView struct {
	ContainerView
	HasPassword bool   `json:"hasPassword"`
	KeyfileFID  string `json:"keyfileFid"`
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
	// A live vault has no file here (Path is empty), so always look.
	var local []vault.View
	if len(list) > 0 {
		local = d.Vaults.List()
	}
	out := make([]DriveView, 0, len(list))
	for _, c := range list {
		v := DriveView{ContainerView: c}
		var meta vault.Vault
		if json.Unmarshal(c.Meta, &meta) == nil {
			v.HasPassword, v.KeyfileFID = meta.HasPassword, meta.KeyfileFID
		}
		for _, l := range local {
			if l.Server == c.Server && l.ServerItem == c.ID && !v.Mounted {
				v.Mounted, v.MountPoint, v.VaultID = l.Mounted, l.MountPoint, l.ID
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (d *Drives) meta(ctx context.Context, server, id string) (vault.Vault, error) {
	var v vault.Vault
	short, cancel := context.WithTimeout(ctx, readWait)
	defer cancel()
	c, err := within(short, func() (ContainerConfig, error) { return d.Servers.ContainerConfig(short, server, id) })
	if err != nil && short.Err() != nil && ctx.Err() == nil {
		return v, errSlowServer
	}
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
	if v.Server == "" {
		return nil
	}
	if d.closeLive(ctx, v.Server, v.ServerItem, false) || isLivePath(v.Path) {
		d.forget(v.Server, v.ServerItem)
		return nil
	}
	_ = d.CheckIn(ctx, v.Server, v.ServerItem, v.Name, v.Path)
	return nil
}

func (d *Drives) Open(ctx context.Context, server, id string, take bool, password string) (vault.View, error) {
	free, err := d.oneSoon(ctx, server, id)
	if err != nil {
		return vault.View{}, err
	}
	defer free()
	if err := settled(ctx, server, id); err != nil {
		return vault.View{}, err
	}
	for _, have := range d.here(server, id) {
		if have.Mounted {
			return have, nil
		}
	}
	if say := d.progress("Asking the server for the vault…"); say != nil {
		say(0, 0)
	}
	return d.open(ctx, server, id, take, password)
}

func (d *Drives) open(ctx context.Context, server, id string, take bool, password string) (vault.View, error) {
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
	if v.NextKeyfileID != 0 {
		// A new keyfile that was cut off: finish it first.
		if _, err := d.rekey(ctx, v, server, id, password, 0, take); err != nil {
			return vault.View{}, err
		}
		if v, err = d.meta(ctx, server, id); err != nil {
			return vault.View{}, err
		}
	}
	if liveLocal {
		// Never fall back to downloading the vault: say what is wrong instead.
		return d.openLive(ctx, v, server, id, take, password)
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

// attach connects a server vault as a disk without mounting it.
func (d *Drives) attach(ctx context.Context, v vault.Vault, server, id string, take bool) (*liveVault, error) {
	key := liveKey(server, id)
	liveMu.Lock()
	open := liveOpen[key]
	liveMu.Unlock()
	if open != nil {
		return open, nil
	}
	if say := d.progress("Connecting " + v.Name + " live on the server…"); say != nil {
		say(0, 0)
	}
	g, err := d.Servers.grab(ctx, server, id, take, d.Apart)
	if err != nil {
		return nil, err
	}
	free := func() { _ = g.free(context.WithoutCancel(ctx)) }
	if g.seed != nil {
		w, device, early, err := g.keep(ctx, func() {
			if d.Servers.OnTaken != nil {
				d.Servers.OnTaken(g.r.ID, id)
			}
		})
		if err == nil {
			open = &liveVault{name: g.config.Name, session: g.lease.Session, device: device, moved: w.moved,
				mounted: func(drive string) { w.tell(order{Do: "mounted", Drive: drive}) },
				gave:    g.free,
				close: func(ctx context.Context) (error, error) {
					detach, closing := w.close()
					if closing != nil {
						// Perhaps this connection still works; if not, the lease
						// is known as one that this computer left behind.
						_ = g.free(ctx)
					} else {
						d.Servers.unhold(g.lease.Session, true)
						d.Servers.changed()
					}
					return detach, closing
				}}
			liveMu.Lock()
			liveOpen[key] = open
			liveMu.Unlock()
			d.Servers.changed()
			go d.watchKeeper(server, id, open, w)
			return open, nil
		}
		if !early {
			free()
			d.Servers.logf("warn", "[Server] Opening %s live failed: %v", v.Name, err)
			return nil, fmt.Errorf("could not open %s live: %w", v.Name, err)
		}
		d.Servers.logf("warn", "[Server] %s opens without a process of its own, so do not stop espcrypt by force while it is open: %v", v.Name, err)
	}
	disk, err := g.open(ctx)
	if err != nil {
		free()
		return nil, err
	}
	device, detach, err := attachDisk(ctx, id, v.Name, disk, func(f string, a ...any) { d.Servers.logf("warn", "[Server] "+f, a...) })
	if err != nil {
		_ = disk.Close()
		free()
		d.Servers.logf("warn", "[Server] Opening %s live failed: %v", v.Name, err)
		return nil, fmt.Errorf("could not open %s live: %w", v.Name, err)
	}
	open = g.here(disk, device, detach)
	liveMu.Lock()
	liveOpen[key] = open
	liveMu.Unlock()
	return open, nil
}

// here is a vault whose disk is this process.
func (g *grip) here(disk *LiveDisk, device string, detach func() error) *liveVault {
	return &liveVault{name: g.config.Name, session: g.lease.Session, device: device,
		moved:   func() news { return news{Read: disk.moved.read.Load(), Written: disk.moved.written.Load()} },
		mounted: func(string) {},
		close: func(ctx context.Context) (error, error) {
			derr := detach()
			err := disk.Close()
			if rerr := g.free(ctx); err == nil {
				err = rerr
			}
			return derr, err
		}}
}

// watchKeeper takes a vault away whose keeper was ended by something else.
func (d *Drives) watchKeeper(server, id string, open *liveVault, w *watcher) {
	<-w.gone
	if w.ended.Load() {
		return
	}
	defer d.one(server, id)()
	key := liveKey(server, id)
	liveMu.Lock()
	mine := liveOpen[key] == open
	if mine {
		delete(liveOpen, key)
	}
	liveMu.Unlock()
	if !mine {
		return
	}
	w.drop()
	ctx := context.Background()
	d.Servers.logf("error", "[Server] The process that holds %s was stopped, so its drive is taken away", open.name)
	for _, v := range d.Vaults.Registry() {
		if v.Server == server && v.ServerItem == id {
			_ = d.Vaults.ReleaseDrive(ctx, v)
		}
	}
	_ = d.Vaults.Release(ctx, open.device)
	if strings.Contains(open.device, livePrefix) {
		dropLiveDir(filepath.Dir(open.device))
		_ = os.RemoveAll(filepath.Dir(open.device))
	}
	_ = open.gave(ctx)
	d.forget(server, id)
	d.notice(open.name+" was closed", "Something stopped the part of espcrypt that holds it. Open it again to go on.")
	d.Servers.changed()
}

// openLive opens a server vault without copying it: VeraCrypt mounts a disk
// whose blocks are read and written on the server as they are used.
func (d *Drives) openLive(ctx context.Context, v vault.Vault, server, id string, take bool, password string) (vault.View, error) {
	open, err := d.attach(ctx, v, server, id, take)
	if err != nil {
		return vault.View{}, err
	}
	fail := func(err error) (vault.View, error) {
		d.closeLive(context.WithoutCancel(ctx), server, id, false)
		d.forget(server, id)
		return vault.View{}, err
	}
	// Entries of an earlier time that this vault was open are of no use now.
	d.forget(server, id)
	v.Path = open.device
	if v, err = d.Vaults.Adopt(v); err != nil {
		return fail(err)
	}
	view, err := d.Vaults.Unlock(ctx, v.ID, password)
	if err != nil && ctx.Err() == nil && !(v.HasPassword && strings.Contains(err.Error(), "wrong password?")) {
		// A disk that the system has only just added is not always ready yet.
		time.Sleep(2 * time.Second)
		view, err = d.Vaults.Unlock(ctx, v.ID, password)
	}
	if err != nil {
		return fail(err)
	}
	drive := view.Letter
	if runtime.GOOS != "windows" {
		drive = view.MountPoint
	}
	open.mounted(drive)
	liveMu.Lock()
	open.ready = true
	liveMu.Unlock()
	return view, nil
}

// closeLive disconnects a live vault; false when it was not open live. tell
// says it to the user as well.
func (d *Drives) closeLive(ctx context.Context, server, id string, tell bool) bool {
	key := liveKey(server, id)
	liveMu.Lock()
	open := liveOpen[key]
	if open == nil {
		liveMu.Unlock()
		return false
	}
	delete(liveOpen, key)
	done := make(chan struct{})
	liveClosing[key] = done
	liveMu.Unlock()
	defer func() {
		liveMu.Lock()
		if liveClosing[key] == done {
			delete(liveClosing, key)
		}
		liveMu.Unlock()
		close(done)
	}()
	name := open.name
	detached, err := open.close(context.WithoutCancel(ctx))
	if detached != nil {
		d.Servers.logf("warn", "[Server] The disk of %s did not disconnect cleanly: %v", name, detached)
	}
	if err != nil {
		d.Servers.logf("warn", "[Server] Closing %s on the server: %v", name, err)
		d.notice(name+" may not be fully saved", "The server did not confirm the last changes: "+err.Error())
	} else {
		d.Servers.logf("info", "[Server] %s is locked; everything is saved on the server", name)
		if tell {
			d.notice(name+" is locked", "Everything is saved on the server.")
		}
	}
	return true
}

func liveNow() [][2]string {
	liveMu.Lock()
	defer liveMu.Unlock()
	keys := make([][2]string, 0, len(liveOpen))
	for k := range liveOpen {
		server, id, _ := strings.Cut(k, "/")
		keys = append(keys, [2]string{server, id})
	}
	return keys
}

// AnyLive tells whether a server vault is open on this computer.
func (d *Drives) AnyLive() bool { return len(liveNow()) > 0 }

// CloseAllLive closes every live vault, for when espcrypt quits: without
// espcrypt their disks are gone. An empty server means all servers.
func (d *Drives) CloseAllLive(ctx context.Context, server string) {
	for _, k := range liveNow() {
		if server != "" && k[0] != server {
			continue
		}
		if err := d.close(ctx, k[0], k[1], true); err != nil {
			d.Servers.logf("warn", "[Server] A server vault did not lock: %v", err)
			d.closeLive(ctx, k[0], k[1], false)
		}
		d.forget(k[0], k[1])
	}
}

// Watch gives a vault free on the server when its drive was ejected outside
// espcrypt. It returns when ctx ends.
func (d *Drives) Watch(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d.reap(ctx)
	}
}

func (d *Drives) reap(ctx context.Context) {
	if len(liveNow()) == 0 {
		return
	}
	registry := d.Vaults.Registry()
	for _, k := range liveNow() {
		key := liveKey(k[0], k[1])
		mounted := false
		for _, v := range registry {
			if v.Server == k[0] && v.ServerItem == k[1] && vault.StillMounted(v) {
				mounted = true
			}
		}
		liveMu.Lock()
		open := liveOpen[key]
		closed := false
		if open != nil && open.ready {
			if open.gone++; mounted {
				open.gone = 0
			}
			closed = open.gone >= 2
		}
		liveMu.Unlock()
		if !closed {
			continue
		}
		free := d.one(k[0], k[1])
		d.Servers.logf("info", "[Server] The drive of %s was ejected; giving it free on the server", open.name)
		if err := d.Vaults.Release(ctx, open.device); err != nil {
			d.Servers.logf("warn", "[Server] VeraCrypt still held %s: %v", open.name, err)
		}
		d.closeLive(ctx, k[0], k[1], true)
		d.forget(k[0], k[1])
		free()
		d.Servers.changed()
	}
}

const livePrefix = "espcrypt-live-"

// isLivePath tells whether this is the path of a live vault, which is only of
// use while the process that offers it runs.
func isLivePath(p string) bool {
	return strings.HasPrefix(p, `\Device\`) || strings.Contains(p, livePrefix)
}

func liveTempDir() (string, error) {
	return os.MkdirTemp("", fmt.Sprintf("%s%d-", livePrefix, os.Getpid()))
}

// livePID is the process that made this folder, 0 for an older espcrypt.
func livePID(p string) int {
	_, rest, _ := strings.Cut(p, livePrefix)
	text, _, found := strings.Cut(rest, "-")
	pid, err := strconv.Atoi(text)
	if !found || err != nil {
		return 0
	}
	return pid
}

// CleanStale removes what a crashed espcrypt left behind on this computer:
// drives of server vaults whose disk is gone, and their entries in the list.
func (d *Drives) CleanStale(ctx context.Context) {
	// Vaults that were open when espcrypt was stopped by force are being closed
	// by their keepers right now.
	files, _ := filepath.Glob(d.Servers.heldFile("*"))
	for _, f := range files {
		d.Servers.waitClosed(ctx, filepath.Base(f), 3*time.Minute)
	}
	d.lastTime()
	alive := func(p string) bool {
		pid := livePID(p)
		return pid == os.Getpid() || processAlive(pid)
	}
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), livePrefix+"*"))
	for _, dir := range dirs {
		if alive(dir) {
			continue
		}
		dropLiveDir(dir)
		if err := d.Vaults.Release(ctx, filepath.Join(dir, "vault.hc")); err != nil {
			d.Servers.logf("warn", "[Server] A drive of last time could not be removed: %v", err)
		}
		_ = os.RemoveAll(dir)
	}
	// Another espcrypt (the command line) that has something open now.
	others := d.Servers.othersHold()
	for _, v := range d.Vaults.Registry() {
		if others && !strings.Contains(v.Path, livePrefix) {
			continue
		}
		if v.Server == "" || !isLivePath(v.Path) || strings.Contains(v.Path, livePrefix) && alive(v.Path) {
			continue
		}
		if vault.StillMounted(v) && len(liveNow()) == 0 {
			_ = d.Vaults.ReleaseDrive(ctx, v)
		}
		liveMu.Lock()
		open := liveOpen[liveKey(v.Server, v.ServerItem)] != nil
		liveMu.Unlock()
		if !open {
			_ = d.Vaults.Forget(v.ID)
		}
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
	free, err := d.oneSoon(ctx, server, id)
	if err != nil {
		return vault.View{}, err
	}
	defer free()
	if err := d.close(ctx, server, id, false); err != nil {
		return vault.View{}, err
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
		if err := d.Servers.DropContainer(ctx, server, id, false); err != nil {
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

// Delete removes a vault from the server, also when it is open here. force
// goes on when a program still uses it, or when another computer has it open.
func (d *Drives) Delete(ctx context.Context, server, id string, force bool) (string, error) {
	free, err := d.oneSoon(ctx, server, id)
	if err != nil {
		return "", err
	}
	defer free()
	v, verr := d.meta(ctx, server, id)
	if err := d.close(ctx, server, id, force); err != nil {
		return "", err
	}
	if err := d.Servers.DropContainer(ctx, server, id, force); err != nil {
		return "", err
	}
	d.forget(server, id)
	if verr != nil {
		return "its keyfile stays on your espvault", nil
	}
	return d.Vaults.DropKeyfile(v), nil
}

// Rename changes the name of a server vault, also while it is open here.
func (d *Drives) Rename(ctx context.Context, server, id, name string) error {
	free, err := d.oneSoon(ctx, server, id)
	if err != nil {
		return err
	}
	defer free()
	if err := settled(ctx, server, id); err != nil {
		return err
	}
	if err := d.Servers.RenameContainer(ctx, server, id, name); err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	liveMu.Lock()
	if open := liveOpen[liveKey(server, id)]; open != nil {
		open.name = name
	}
	liveMu.Unlock()
	for _, v := range d.Vaults.Registry() {
		if v.Server == server && v.ServerItem == id {
			_ = d.Vaults.Rename(v.ID, name)
		}
	}
	return nil
}

// ChangePassword changes the password of a server vault. An open vault is
// locked first and opened again afterwards.
func (d *Drives) ChangePassword(ctx context.Context, server, id, old, next string) error {
	free, err := d.oneSoon(ctx, server, id)
	if err != nil {
		return err
	}
	defer free()
	v, wasOpen, err := d.lockFor(ctx, server, id)
	if err != nil {
		return err
	}
	home, err := d.home(ctx, server, id, false)
	if err != nil {
		return err
	}
	err = d.Vaults.ChangeHeader(v, home, old, next)
	if errors.Is(err, veracrypt.ErrHeader) && liveLocal && runtime.GOOS != "windows" {
		// Another cipher than AES: VeraCrypt itself has to do it.
		d.closeLive(ctx, server, id, false)
		var open *liveVault
		if open, err = d.attach(ctx, v, server, id, false); err == nil {
			v.Path = open.device
			err = d.Vaults.ChangeOn(ctx, v, old, next)
		}
	} else if errors.Is(err, veracrypt.ErrHeader) {
		err = errors.New("wrong current password? Otherwise this vault uses another encryption than AES, and then it only works on a Mac or Linux computer")
	}
	password := old
	if err == nil {
		password = next
		v.HasPassword = next != ""
		if meta, merr := json.Marshal(v.Portable()); merr == nil {
			err = d.Servers.SaveMeta(ctx, server, id, meta)
		}
	}
	d.closeLive(ctx, server, id, false)
	if wasOpen {
		if _, oerr := d.open(ctx, server, id, false, password); err == nil {
			err = oerr
		}
	}
	return err
}

// lockFor locks a server vault to change its header; wasOpen tells to open it
// again afterwards.
func (d *Drives) lockFor(ctx context.Context, server, id string) (v vault.Vault, wasOpen bool, err error) {
	for _, h := range d.here(server, id) {
		wasOpen = wasOpen || h.Mounted
	}
	if err = d.close(ctx, server, id, false); err == nil {
		v, err = d.meta(ctx, server, id)
	}
	return v, wasOpen, err
}

// home takes a locked server vault, without connecting it as a drive. Give it
// free with closeLive.
func (d *Drives) home(ctx context.Context, server, id string, take bool) (vault.Home, error) {
	g, err := d.Servers.grab(ctx, server, id, take, false)
	if err != nil {
		return vault.Home{}, err
	}
	disk, err := g.open(ctx)
	if err != nil {
		_ = g.free(context.WithoutCancel(ctx))
		return vault.Home{}, err
	}
	liveMu.Lock()
	liveOpen[liveKey(server, id)] = g.here(disk, "", func() error { return nil })
	liveMu.Unlock()
	return vault.Home{Disk: disk, Size: disk.Size(), Save: func(v vault.Vault) error {
		meta, err := json.Marshal(v.Portable())
		if err != nil {
			return err
		}
		return d.Servers.SaveMeta(ctx, server, id, meta)
	}}, nil
}

// NewKeyfile gives a server vault a new keyfile. Only the header on the server
// is written again. It returns what was left behind.
func (d *Drives) NewKeyfile(ctx context.Context, server, id, password string, size int) (string, error) {
	free, err := d.oneSoon(ctx, server, id)
	if err != nil {
		return "", err
	}
	defer free()
	v, err := d.meta(ctx, server, id)
	if err != nil {
		return "", err
	}
	if err := d.Vaults.Ready(v); err != nil {
		return "", err
	}
	if v.HasPassword && password == "" {
		return "", errors.New(vault.ErrPasswordReq + ": this vault also has a password")
	}
	v, wasOpen, err := d.lockFor(ctx, server, id)
	if err != nil {
		return "", err
	}
	left, err := d.rekey(ctx, v, server, id, password, size, false)
	if wasOpen {
		if _, oerr := d.open(ctx, server, id, false, password); err == nil && oerr != nil {
			err = fmt.Errorf("the vault has its new keyfile, but did not open again: %w", oerr)
		}
	}
	return left, err
}

func (d *Drives) rekey(ctx context.Context, v vault.Vault, server, id, password string, size int, take bool) (string, error) {
	home, err := d.home(ctx, server, id, take)
	if err != nil {
		return "", err
	}
	defer d.closeLive(ctx, server, id, false)
	_, left, err := d.Vaults.Rekey(v, home, password, size)
	if errors.Is(err, veracrypt.ErrHeader) {
		if v.HasPassword {
			return "", errors.New("could not unlock: wrong password?")
		}
		return "", errors.New("this vault uses another encryption than AES. Bring it to a Mac or Linux computer to give it a new keyfile")
	}
	return left, err
}

// UsesKeyfile tells why the keyfile of v must stay: another vault on a server
// uses it, or a server does not say.
func (d *Drives) UsesKeyfile(v vault.Vault) string {
	list, err := d.Servers.List()
	if err != nil {
		return "because your servers could not be checked for a copy of this vault"
	}
	for _, s := range list {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		vaults, err := d.Servers.Containers(ctx, s.ID)
		cancel()
		if err != nil {
			return fmt.Sprintf("because %s does not answer and may have a copy of this vault", s.Name)
		}
		for _, c := range vaults {
			var other vault.Vault
			if (c.Server != v.Server || c.ID != v.ServerItem) && json.Unmarshal(c.Meta, &other) == nil && other.SameKeyfile(v) {
				return fmt.Sprintf("because %q on %s uses it too", c.Name, s.Name)
			}
		}
	}
	return ""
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
