package vmachine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/server"
	"espcrypt/internal/vault"
)

const (
	varsImage   = 80 << 20
	diskExtra   = 64 << 20
	blankBelow  = 1 << 30
	fastUnlock  = "iter-time=100"
	oldCopyMark = " old copy"
)

type ServerMachine struct {
	Status
	Server     string        `json:"server"`
	ServerName string        `json:"serverName"`
	Owner      *server.Owner `json:"owner"`
	Here       bool          `json:"here"`
	State      string        `json:"state"`
	StateText  string        `json:"stateText"`
	Error      string        `json:"error"`
	Used       int64         `json:"used"`
}

type Remote struct {
	Servers  *server.Manager
	Local    *Manager
	Progress func(stage string, done, total int64)
	Log      func(level, format string, args ...any)
	OnChange func()

	mu      sync.Mutex
	configs map[string]remoteConfig
	busy    map[string]bool
}

type remoteConfig struct {
	version string
	file    driveFile
	err     error
}

func NewRemote(servers *server.Manager, local *Manager) *Remote {
	return &Remote{Servers: servers, Local: local, configs: map[string]remoteConfig{}, busy: map[string]bool{}}
}

func (r *Remote) progress(stage string, done, total int64) {
	if r.Progress != nil {
		r.Progress(stage, done, total)
	}
}

func (r *Remote) logf(level, format string, args ...any) {
	if r.Log != nil {
		r.Log(level, format, args...)
	}
}

func (r *Remote) changed() {
	if r.OnChange != nil {
		r.OnChange()
	}
}

func (r *Remote) hold(id string) (func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy[id] {
		return nil, errors.New("this machine is busy already")
	}
	r.busy[id] = true
	return func() { r.mu.Lock(); delete(r.busy, id); r.mu.Unlock() }, nil
}

func (r *Remote) config(ctx context.Context, rec server.Record, conn *server.Conn, it server.Item) (driveFile, error) {
	key := rec.ID + "/" + it.ID
	r.mu.Lock()
	c, ok := r.configs[key]
	r.mu.Unlock()
	if ok && c.version == it.Version && it.Version != "" {
		return c.file, c.err
	}
	f, err := r.read(ctx, rec, conn, it.ID)
	if it.Version != "" && (err == nil || !errors.Is(err, server.ErrOffline)) {
		r.mu.Lock()
		r.configs[key] = remoteConfig{version: it.Version, file: f, err: err}
		r.mu.Unlock()
	}
	return f, err
}

func (r *Remote) read(ctx context.Context, rec server.Record, conn *server.Conn, id string) (driveFile, error) {
	var f driveFile
	if err := r.Servers.ReadConfig(ctx, rec, conn, server.Machines, id, &f); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = errors.New("this machine is no longer on the server")
		}
		return f, err
	}
	if f.Format != fileFormat {
		return f, errors.New("the settings of this machine are damaged")
	}
	if f.Version > layoutSafe {
		return f, errors.New("this machine was saved by a newer espcrypt; update espcrypt to open it")
	}
	return f, nil
}

func (r *Remote) List(ctx context.Context, serverID string) ([]ServerMachine, error) {
	rec, conn, err := r.Servers.Open(serverID)
	if err != nil {
		return nil, err
	}
	items, err := r.Servers.Items(ctx, rec, conn, server.Machines)
	if err != nil {
		return nil, err
	}
	host := thisHost(Detect())
	runs := map[string]RunState{}
	for _, s := range Running() {
		runs[s.ID] = s
	}
	out := make([]ServerMachine, len(items))
	var wg sync.WaitGroup
	gate := make(chan struct{}, 8)
	for i, it := range items {
		if it.Version == server.ExpectNone {
			continue
		}
		wg.Add(1)
		gate <- struct{}{}
		go func() {
			defer func() { <-gate; wg.Done() }()
			f, err := r.config(ctx, rec, conn, it)
			m := ServerMachine{Server: rec.ID, ServerName: rec.Name, Owner: it.Owner, Used: it.Used}
			m.VM = f.here(it.ID)
			m.Password = ""
			m.Exists, m.Size, m.KeyReady, m.Unlocked = true, it.Used, true, it.Owner != nil
			if err != nil {
				m.Name, m.Error = "Machine "+it.ID, err.Error()
			} else {
				_, m.Notes = host.fit(m.VM)
			}
			if s, ok := runs[it.ID]; ok && s.Server == rec.ID {
				mine := it.Owner != nil && it.Owner.Session == s.Session
				if st, up := s.Status(); up {
					m.Running, m.Here, m.State, m.StateText = true, true, st.State, st.Text
					m.Setup, m.SetupText = st.State == runSetup, st.Text
					m.Stalled, m.Stopping = st.Stalled, st.Stopping
					m.Screen = s.Screen != ""
				} else if mine {
					m.Owner = nil
				}
				if mine && m.Owner != nil {
					m.Owner.Mine = true
				}
			}
			if m.Owner != nil && !m.Running {
				// Left behind by this computer, for example after a crash.
				if r.Servers.Settle(m.Owner); m.Owner.Here {
					m.Owner = nil
				}
			}
			m.Unlocked = m.Running || m.Owner != nil
			out[i] = m
		}()
	}
	wg.Wait()
	list := []ServerMachine{}
	for _, m := range out {
		if m.ID != "" {
			list = append(list, m)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created < list[j].Created })
	return list, nil
}

func (r *Remote) Find(ctx context.Context, name string) (ServerMachine, error) {
	servers, err := r.Servers.List()
	if err != nil {
		return ServerMachine{}, err
	}
	var last error
	for _, s := range servers {
		list, err := r.List(ctx, s.ID)
		if err != nil {
			last = err
			continue
		}
		for _, m := range list {
			if m.ID == name || strings.EqualFold(m.Name, name) {
				return m, nil
			}
		}
	}
	if last != nil {
		return ServerMachine{}, last
	}
	return ServerMachine{}, errors.New("no such virtual machine")
}

func (r *Remote) TakeNotes() []string {
	files, _ := filepath.Glob(filepath.Join(runDir(), "*.note"))
	var out []string
	for _, f := range files {
		var n runNote
		data, err := os.ReadFile(f)
		if err != nil || os.Remove(f) != nil {
			continue
		}
		if json.Unmarshal(data, &n) == nil && n.Message != "" {
			out = append(out, n.Name+": "+n.Message)
			r.logf("warn", "[VM] %s: %s", n.Name, n.Message)
		}
	}
	return out
}

type images struct {
	r       *Remote
	lease   *server.Lease
	disk    *server.Bridge
	vars    *server.Bridge
	old     map[string]server.Disk
	diskKey string
	varsKey string
	stop    context.CancelFunc
}

// How the disks of a machine on a server are made. In the old layout the data
// was encrypted, but not the tables of the disk (see server.OldImage). Now
// everything is: qcow2 inside LUKS.
const (
	layoutOld  = 1
	layoutSafe = 2

	oldDisk = "disk"
	oldVars = "vars"
	newDisk = "disk2"
	newVars = "vars2"

	luksRoom = 16 << 20
)

// ErrOldLayout starts with a word the pages look for.
var ErrOldLayout = errors.New("MACHINE_UPGRADE: this machine was made by an older espcrypt and needs a safer disk first")

func keys(rec server.Record, id string) (string, string) {
	return hex.EncodeToString(rec.Derive(newDisk, id)), hex.EncodeToString(rec.Derive(newVars, id))
}

func diskSpec(b *server.Bridge, secret, token string, reconnect int) string {
	return fmt.Sprintf("driver=qcow2,file.driver=luks,file.key-secret=%s,%s,file.file.reconnect-delay=%d", secret, b.Options("file.file.", token), reconnect)
}

func (r *Remote) images(ctx context.Context, rec server.Record, conn *server.Conn, id string, take bool) (*images, error) {
	lease, err := r.Servers.AcquireHere(ctx, rec, conn, server.Machines, id, server.NewSession(), "", take)
	if err != nil {
		return nil, err
	}
	x := &images{r: r, lease: lease}
	x.diskKey, x.varsKey = keys(rec, id)
	if err := x.serve(ctx); err != nil {
		x.close()
		return nil, err
	}
	keep, stop := context.WithCancel(context.WithoutCancel(ctx))
	x.stop = stop
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-keep.Done():
				return
			case <-t.C:
				_ = lease.Beat(keep)
			}
		}
	}()
	return x, nil
}

// serve connects the disks that the server has.
func (x *images) serve(ctx context.Context) error {
	disks, err := x.lease.Serve(ctx)
	if err != nil {
		return err
	}
	x.old = map[string]server.Disk{}
	for _, d := range disks {
		switch d.Name {
		case oldDisk, oldVars:
			x.old[d.Name] = d
		case newDisk:
			x.disk, err = x.lease.Bridge(d)
		case newVars:
			x.vars, err = x.lease.Bridge(d)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (x *images) complete() error {
	if x.disk == nil || x.vars == nil {
		return errors.New("the disk of this machine is not complete on the server")
	}
	return nil
}

func (x *images) close() {
	if x.stop != nil {
		x.stop()
	}
	for _, b := range []*server.Bridge{x.disk, x.vars} {
		if b != nil {
			b.Close()
		}
	}
	x.disk, x.vars = nil, nil
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := x.lease.Release(ctx); err != nil {
		x.r.logf("warn", "[VM] The lock on the server could not be released: %v", err)
	}
}

func (x *images) spec(b *server.Bridge) string {
	return diskSpec(b, "ec", x.lease.Session, 20)
}

func (x *images) tool(ctx context.Context, key, stage string, args ...string) error {
	return x.toolWith(ctx, []string{"ec", key}, stage, args...)
}

func (x *images) toolWith(ctx context.Context, secrets []string, stage string, args ...string) error {
	bin := Locate("qemu-img")
	if bin == "" {
		return errors.New("qemu-img is not installed")
	}
	cmd := noConsole(exec.CommandContext(ctx, bin))
	done, err := giveSecrets(cmd, secrets)
	if err != nil {
		return err
	}
	defer done()
	secret := secretArgs(cmd, secrets)
	for i := 0; i < len(secret); i += 2 {
		secret[i] = "--object"
	}
	cmd.Args = append(cmd.Args, args[0])
	cmd.Args = append(cmd.Args, secret...)
	cmd.Args = append(cmd.Args, args[1:]...)
	var said tail
	cmd.Stderr = &said
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	s := bufio.NewScanner(out)
	s.Split(func(data []byte, end bool) (int, []byte, error) {
		if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
			return i + 1, data[:i], nil
		}
		if end && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	for s.Scan() {
		text := strings.TrimSpace(s.Text())
		if n, ok := strings.CutPrefix(text, "("); ok {
			n, _, _ = strings.Cut(n, "/")
			if f, err := strconv.ParseFloat(n, 64); err == nil && stage != "" {
				x.r.progress(stage, int64(f*1000)<<10, 100000<<10)
			}
		} else if text != "" {
			_, _ = said.Write([]byte(text + "\n"))
		}
	}
	_, _ = io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("qemu-img: %s", said.last(err))
	}
	return nil
}

func (x *images) format(ctx context.Context, diskGB int, vars int64) error {
	x.r.progress("Preparing the encrypted disk on the server", 0, 0)
	dir, err := os.MkdirTemp("", "ec")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	make := func(b *server.Bridge, key string, image, size int64) error {
		if err := x.tool(ctx, key, "", "create", "-q", "-f", "luks", "-o", "key-secret=ec,"+fastUnlock, b.URL(x.lease.Session), fmt.Sprint(image-luksRoom)); err != nil {
			return err
		}
		empty := filepath.Join(dir, "empty")
		if err := x.tool(ctx, key, "", "create", "-q", "-f", "qcow2", empty, fmt.Sprint(size)); err != nil {
			return err
		}
		return x.tool(ctx, key, "", "convert", "-n", "-f", "raw", "--target-image-opts", empty,
			"driver=luks,key-secret=ec,"+b.Options("file.", x.lease.Session))
	}
	if err := make(x.disk, x.diskKey, imageSize(diskGB), int64(diskGB)<<30); err != nil {
		return err
	}
	return make(x.vars, x.varsKey, varsImage, vars)
}

func fileSpec(format, name string) string {
	return "driver=" + format + ",file.driver=file,file.filename=" + inOption(name)
}

func (x *images) fill(ctx context.Context, b *server.Bridge, key, stage, format, from string) error {
	return x.tool(ctx, key, stage, "convert", "-p", "-n", "-W", "-m", "16", "-f", format, "--target-image-opts", from, x.spec(b))
}

func (x *images) same(ctx context.Context, b *server.Bridge, key, format, file string) error {
	return x.equal(ctx, []string{"ec", key}, fileSpec(format, file), x.spec(b))
}

func (x *images) equal(ctx context.Context, secrets []string, one, two string) error {
	x.r.progress("Checking the copy", 0, 0)
	if err := x.toolWith(ctx, secrets, "Checking the copy", "compare", "-p", "--image-opts", one, two); err != nil {
		return fmt.Errorf("the copy is not the same as the original: %w", err)
	}
	return nil
}

func varsFor(arch string) (int64, error) {
	fw, err := findUEFI(arch)
	if err != nil {
		return 0, err
	}
	return max(fw.VarsSize, 64<<10), nil
}

func (x *images) newVars(ctx context.Context, arch string) error {
	dir, err := os.MkdirTemp("", "ec")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	name := filepath.Join(dir, "vars")
	size, err := varsFor(arch)
	if err != nil {
		return err
	}
	if err := makeVars(arch, name, size); err != nil {
		if err := os.WriteFile(name, make([]byte, size), 0o600); err != nil {
			return err
		}
	}
	return x.fill(ctx, x.vars, x.varsKey, "", "raw", name)
}

func imageSize(diskGB int) int64 {
	disk := int64(diskGB) << 30
	return disk + disk/512 + diskExtra
}

func (r *Remote) build(ctx context.Context, rec server.Record, conn *server.Conn, vm *VM, fill func(*images) error) error {
	free, err := r.Servers.Check(ctx, rec.ID)
	if err != nil {
		return err
	}
	if free.Error != "" {
		return errors.New(free.Error)
	}
	if free.Free < 2<<30 {
		return fmt.Errorf("the server has only %.1f GB free", float64(free.Free)/(1<<30))
	}
	size, err := varsFor(vm.Arch)
	if err != nil {
		return err
	}
	r.progress("Making room on the server", 0, 0)
	drop := func() {
		if _, err := conn.Helper(context.WithoutCancel(ctx), "drop", server.Machines, vm.ID, "0"); err != nil {
			r.logf("warn", "[VM] An unfinished disk stays on the server: %v", err)
		}
	}
	err = r.Servers.MakeImage(ctx, conn, server.Machines, vm.ID, newDisk, imageSize(vm.DiskGB))
	if err == nil {
		err = r.Servers.MakeImage(ctx, conn, server.Machines, vm.ID, newVars, varsImage)
	}
	if err != nil {
		drop()
		return err
	}
	x, err := r.images(ctx, rec, conn, vm.ID, false)
	if err != nil {
		drop()
		return err
	}
	if err = x.complete(); err == nil {
		err = x.format(ctx, vm.DiskGB, size)
	}
	if err == nil {
		err = fill(x)
	}
	x.close()
	vm.Layout = layoutSafe
	if err == nil {
		err = r.commit(ctx, rec, conn, vm)
	}
	if err != nil {
		drop()
	}
	return err
}

func (r *Remote) commit(ctx context.Context, rec server.Record, conn *server.Conn, vm *VM) error {
	next := *vm
	next.Rev, next.Changed = vm.Rev+1, time.Now().UnixMilli()
	if err := r.Servers.WriteItem(ctx, rec, conn, server.Machines, vm.ID, "0", driveOf(next)); err != nil {
		return err
	}
	*vm = next
	return nil
}

func (r *Remote) taken(ctx context.Context, serverID, name, id string) error {
	list, err := r.List(ctx, serverID)
	if err != nil {
		return err
	}
	for _, m := range list {
		if m.ID != id && strings.EqualFold(m.Name, name) {
			return errors.New("a machine with this name exists already on this server")
		}
	}
	for _, m := range r.Local.Store.All() {
		if m.ID != id && strings.EqualFold(m.Name, name) {
			return errors.New("a machine with this name exists already")
		}
	}
	return nil
}

func cleanRequest(r *Request, info Info) error {
	if !info.Installed {
		return errors.New("QEMU is not installed yet")
	}
	if r.Name = cleanMachineName(r.Name); r.Name == "" {
		return errors.New("give the machine a name")
	}
	if r.Arch == "" {
		r.Arch = info.HostArch
	}
	if !info.has(r.Arch) {
		return fmt.Errorf("qemu-system-%s is not installed", r.Arch)
	}
	r.OS = oneOf(r.OS, "linux", "windows", "other")
	r.DiskGB, r.MemoryMB, r.CPUs = min(max(r.DiskGB, 8), 2048), min(max(r.MemoryMB, 512), 1<<20), min(max(r.CPUs, 1), 256)
	r.Network, r.GPU = oneOf(r.Network, "nat", "bridged", "hostonly", "none"), oneOf(r.GPU, "std", "virtio", "virtio-gl", "vga", "passthrough", "none")
	if r.Auto {
		if r.OS != "linux" || (r.Distro != "ubuntu" && r.Distro != "debian") {
			return errors.New("automatic install works for Ubuntu and Debian")
		}
		if r.User = strings.TrimSpace(r.User); r.User == "" {
			return errors.New("choose a user name for the new system")
		}
		if err := r.cleanSSH(); err != nil {
			return err
		}
	} else if r.ISO == "" && r.Distro == "" {
		return errors.New("choose a system to install: pick a Linux, or select an ISO file")
	}
	if r.ISO != "" {
		if _, err := os.Stat(r.ISO); err != nil {
			return errors.New("the ISO file was not found")
		}
		if a := ISOArch(r.ISO); a != "" && a != r.Arch {
			return fmt.Errorf("this ISO is for %s but the machine would be %s. Choose processor type %s (emulated, slower) or use an ISO for %s", archLabel(a), archLabel(r.Arch), a, archLabel(r.Arch))
		}
	}
	return nil
}

func (r *Remote) Create(ctx context.Context, serverID string, q Request) (VM, error) {
	if err := cleanRequest(&q, Detect()); err != nil {
		return VM{}, err
	}
	rec, conn, err := r.Servers.Open(serverID)
	if err != nil {
		return VM{}, err
	}
	if err := r.taken(ctx, rec.ID, q.Name, ""); err != nil {
		return VM{}, err
	}
	download := ""
	if q.Distro != "" && (q.ISO == "" || q.Auto) {
		r.progress("Finding the latest "+q.Distro, 0, 0)
		source, err := Resolve(ctx, q.Distro, q.Arch, q.Auto)
		if err != nil {
			return VM{}, err
		}
		if source.URL != "" {
			if download, err = r.Local.Download(ctx, source); err != nil {
				return VM{}, err
			}
		}
	}
	iso := q.ISO
	if iso == "" && !q.Auto {
		iso = download
	}
	vm := VM{ID: newID(), Name: q.Name, OS: q.OS, Arch: q.Arch, DiskGB: q.DiskGB, MemoryMB: q.MemoryMB, CPUs: q.CPUs, Network: q.Network, Bridge: q.Bridge,
		GPU: q.GPU, PCI: q.PCI, ISO: iso, Distro: q.Distro, Auto: q.Auto, User: q.User, Password: q.Password, SSH: q.SSH, SSHKey: q.SSHKey, Desktop: q.Auto && q.Desktop, DesktopSet: true, Win11: q.Win11, Bypass: q.Bypass,
		Storage: "any", Cipher: "fast", Created: time.Now().Format("2006-01-02 15:04:05"), LockAfter: true}
	return vm, r.place(ctx, rec, conn, &vm, download)
}

func (r *Remote) place(ctx context.Context, rec server.Record, conn *server.Conn, vm *VM, system string) error {
	vm.SSHPort, _ = freePort()
	r.remember(*vm)
	err := r.build(ctx, rec, conn, vm, func(x *images) error {
		if vm.Auto && system != "" {
			if err := x.fill(ctx, x.disk, x.diskKey, "Copying the system to the server", "qcow2", system); err != nil {
				return err
			}
		}
		return x.newVars(ctx, vm.Arch)
	})
	if err != nil {
		r.forget(vm.ID)
		return err
	}
	r.logf("info", "[VM] %s created on %s", vm.Name, rec.Name)
	r.changed()
	return nil
}

func portFree(port int) bool {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// localPart is what this computer decides about a machine on a server: its own
// hardware, files and vaults.
type localPart struct {
	ISO      string   `json:"iso"`
	PCI      []string `json:"pci"`
	Bridge   string   `json:"bridge"`
	SSHPort  int      `json:"sshPort"`
	USB      []string `json:"usb,omitempty"`
	Forwards []string `json:"forwards,omitempty"`
	CPUModel string   `json:"cpuModel,omitempty"`
	Threads  int      `json:"threads,omitempty"`
	MAC      string   `json:"mac,omitempty"`
	Extra    string   `json:"extra,omitempty"`
	Shares   []string `json:"shares,omitempty"`
}

func localPartFile() string { return filepath.Join(vault.ConfigDir(), "server-machines.json") }

func localParts() map[string]localPart {
	parts := map[string]localPart{}
	if data, err := os.ReadFile(localPartFile()); err == nil {
		_ = json.Unmarshal(data, &parts)
	}
	return parts
}

func (r *Remote) remember(vm VM) {
	r.mu.Lock()
	defer r.mu.Unlock()
	parts := localParts()
	parts[vm.ID] = localPart{ISO: vm.ISO, PCI: vm.PCI, Bridge: vm.Bridge, SSHPort: vm.SSHPort, USB: vm.USB, Forwards: vm.Forwards,
		CPUModel: vm.CPUModel, Threads: vm.Threads, MAC: vm.MAC, Extra: vm.Extra, Shares: vm.Shares}
	_ = os.MkdirAll(vault.ConfigDir(), 0o700)
	_ = writeJSON(localPartFile(), parts)
}

func (f driveFile) here(id string) VM {
	part := localParts()[id]
	vm := f.Machine.apply(VM{ID: id, ISO: part.ISO, SSHPort: part.SSHPort}, "")
	vm.PCI, vm.Bridge, vm.USB, vm.Forwards = part.PCI, part.Bridge, part.USB, part.Forwards
	vm.CPUModel, vm.Threads, vm.MAC, vm.Extra, vm.Shares = part.CPUModel, part.Threads, part.MAC, part.Extra, part.Shares
	vm.Layout = max(f.Version, layoutOld)
	vm.Rev, vm.Changed = f.Rev, f.Changed
	return vm
}

func (r *Remote) Start(ctx context.Context, serverID, id string, take bool) error {
	free, err := r.hold(id)
	if err != nil {
		return err
	}
	defer free()
	info := Detect()
	if !info.Installed {
		return errors.New("QEMU is not installed yet")
	}
	rec, conn, err := r.Servers.Open(serverID)
	if err != nil {
		return err
	}
	token := server.NewSession()
	if old, ok := findRun(id); ok {
		if _, up := old.Status(); up {
			return errors.New("this machine is running already")
		}
		if old.Qemu > 0 && isQemu(old.Qemu) {
			killPID(old.Qemu)
			time.Sleep(300 * time.Millisecond)
		}
		if old.Server == rec.ID && old.Session != "" {
			token = old.Session
		}
		_ = os.Remove(runFile(id))
	}
	f, err := r.read(ctx, rec, conn, id)
	if err != nil {
		return err
	}
	vm := f.here(id)
	if vm.Layout < layoutSafe {
		return ErrOldLayout
	}
	if !info.has(vm.Arch) {
		return fmt.Errorf("this machine needs qemu-system-%s, which is not installed on this computer (%s)", vm.Arch, info.Install)
	}
	if vm.ISO != "" {
		if a := ISOArch(vm.ISO); a != "" && a != vm.Arch {
			return fmt.Errorf("this installer disc is for %s but the machine is %s. Edit the machine: set the processor type to %s (emulated, slower), or choose another disc", archLabel(a), archLabel(vm.Arch), a)
		}
	}
	if vm.SSHPort <= 0 || !portFree(vm.SSHPort) {
		vm.SSHPort, _ = freePort()
	}
	r.remember(vm)
	used := int64(blankBelow)
	if items, err := r.Servers.Items(ctx, rec, conn, server.Machines); err == nil {
		for _, it := range items {
			if it.ID == id {
				used = it.Used
			}
		}
	}
	r.progress("Connecting the disk on "+rec.Name, 0, 0)
	seed, public, err := server.NewSessionKey()
	if err != nil {
		return err
	}
	lease, err := r.Servers.AcquireHere(ctx, rec, conn, server.Machines, id, token, public, take)
	if err != nil {
		return err
	}
	disk, vars := keys(rec, id)
	board := ""
	if b := rec.Board(); b != nil {
		board = b.Serial()
	}
	err = spawn(job{VM: vm, ServerID: rec.ID, ServerName: rec.Name, Session: rec.Session(server.Machines, id, token, seed), ConfigKey: rec.Derive("config", id),
		DiskKey: disk, VarsKey: vars, Blank: used < blankBelow, Shares: r.Local.shares(vm), Board: board, InApp: r.Local.InApp})
	if err != nil {
		if _, up := findRun(id); !up {
			_ = lease.Release(context.WithoutCancel(ctx))
		}
		return err
	}
	pid := 0
	if s, ok := findRun(id); ok {
		pid = s.PID
	}
	lease.HandOver(pid)
	r.logf("info", "[VM] %s started from %s", vm.Name, rec.Name)
	r.changed()
	return nil
}

func (r *Remote) Stop(id string, force bool) error {
	s, ok := findRun(id)
	if !ok {
		return errors.New("this machine is not running on this computer")
	}
	how := "soft"
	if force {
		how = "force"
	}
	if err := s.Stop(how); err != nil {
		// The espcrypt that connects its disk is gone, so nothing can be saved.
		if s.Qemu > 0 && isQemu(s.Qemu) {
			killPID(s.Qemu)
			return nil
		}
		return errors.New("this machine is not running on this computer")
	}
	return nil
}

// RunsHere tells whether a machine on a server runs on this computer.
func RunsHere(id string) bool {
	s, ok := findRun(id)
	if ok {
		_, ok = s.Status()
	}
	return ok
}

func Wait(ctx context.Context, id string) {
	for {
		s, ok := findRun(id)
		if !ok {
			return
		}
		if _, up := s.Status(); !up {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func StopRunning(ctx context.Context, which func(RunState) bool) int {
	var wg sync.WaitGroup
	n := 0
	for _, s := range Running() {
		if which != nil && !which(s) {
			continue
		}
		if s.Stop("lock") != nil {
			continue
		}
		n++
		wg.Add(1)
		go func() { defer wg.Done(); Wait(ctx, s.ID) }()
	}
	wg.Wait()
	return n
}

func AnyRunning() bool {
	for _, s := range Running() {
		if _, up := s.Status(); up {
			return true
		}
	}
	return false
}

// Get reads the settings of a machine.
func (r *Remote) Get(ctx context.Context, serverID, id string) (VM, error) {
	rec, conn, err := r.Servers.Open(serverID)
	if err != nil {
		return VM{}, err
	}
	f, err := r.read(ctx, rec, conn, id)
	if err != nil {
		return VM{}, err
	}
	return f.here(id), nil
}

func (r *Remote) idle(ctx context.Context, serverID, id string) (server.Record, *server.Conn, driveFile, error) {
	rec, conn, err := r.Servers.Open(serverID)
	if err != nil {
		return rec, nil, driveFile{}, err
	}
	if s, ok := findRun(id); ok {
		if _, up := s.Status(); up {
			return rec, nil, driveFile{}, errors.New("shut the machine down first")
		}
	}
	f, err := r.read(ctx, rec, conn, id)
	return rec, conn, f, err
}

func (r *Remote) Update(ctx context.Context, serverID string, vm VM) error {
	rec, conn, f, err := r.idle(ctx, serverID, vm.ID)
	if err != nil {
		return err
	}
	cur := f.here(vm.ID)
	if vm.Arch != "" && vm.Arch != cur.Arch {
		if cur.Seeded && cur.Auto {
			return errors.New("the processor type of an installed machine cannot change")
		}
		cur.Arch = vm.Arch
	}
	if name := cleanMachineName(vm.Name); name != "" && name != cur.Name {
		if err := r.taken(ctx, rec.ID, name, cur.ID); err != nil {
			return err
		}
		cur.Name = name
	}
	if vm.GPU == "passthrough" && len(vm.PCI) == 0 {
		return errors.New("choose the graphics card to pass through")
	}
	if vm.ISO != "" {
		if _, err := os.Stat(vm.ISO); err != nil {
			return errors.New("the ISO file was not found")
		}
		cur.BootDisc = vm.ISO != cur.ISO || cur.BootDisc
	}
	cur.MemoryMB, cur.CPUs, cur.Bypass = min(max(vm.MemoryMB, 512), 1<<20), min(max(vm.CPUs, 1), 256), vm.Bypass
	cur.Desktop, cur.DesktopSet = cur.Auto && vm.Desktop, true
	cur.Network, cur.Bridge, cur.GPU, cur.PCI, cur.ISO = vm.Network, vm.Bridge, vm.GPU, vm.PCI, vm.ISO
	cur.Shares = vm.Shares
	if err := applyExpert(&cur, vm); err != nil {
		return err
	}
	if err := r.commit(ctx, rec, conn, &cur); err != nil {
		return err
	}
	r.remember(cur)
	r.changed()
	return nil
}

func (r *Remote) Resetup(ctx context.Context, serverID, id string) error {
	rec, conn, f, err := r.idle(ctx, serverID, id)
	if err != nil {
		return err
	}
	vm := f.here(id)
	if !vm.Auto && vm.ISO == "" {
		return errors.New("choose an installer disc first")
	}
	if vm.Auto {
		vm.Seeded = false
	} else {
		vm.BootDisc = true
	}
	if err := r.commit(ctx, rec, conn, &vm); err != nil {
		return err
	}
	r.changed()
	return nil
}

// Delete removes a machine from the server; force also when another computer
// has it open.
func (r *Remote) Delete(ctx context.Context, serverID, id string, force bool) error {
	rec, conn, err := r.Servers.Open(serverID)
	if err != nil {
		return err
	}
	if s, ok := findRun(id); ok {
		if _, up := s.Status(); up {
			return errors.New("shut the machine down first")
		}
	}
	if err := r.Servers.DropItem(ctx, rec, conn, server.Machines, id, force); err != nil {
		return err
	}
	r.forget(id)
	r.logf("info", "[VM] A machine was deleted from %s", rec.Name)
	r.changed()
	return nil
}

func (r *Remote) forget(id string) {
	_ = os.Remove(runFile(id))
	_ = os.Remove(noteFile(id))
	_ = os.Remove(filepath.Join(runDir(), id+".log"))
	r.mu.Lock()
	defer r.mu.Unlock()
	parts := localParts()
	delete(parts, id)
	_ = writeJSON(localPartFile(), parts)
}

func (r *Remote) MoveToServer(ctx context.Context, id, serverID string, keepOld bool) (VM, error) {
	vm, err := r.Local.Store.Get(id)
	if err != nil {
		return VM{}, err
	}
	free, err := r.hold(vm.ID)
	if err != nil {
		return VM{}, err
	}
	defer free()
	if r.Local.isRunning(vm.ID) {
		return VM{}, errors.New("shut the machine down first")
	}
	rec, conn, err := r.Servers.Open(serverID)
	if err != nil {
		return VM{}, err
	}
	if err := r.taken(ctx, rec.ID, vm.Name, vm.ID); err != nil {
		return VM{}, err
	}
	view, err := r.Local.Vaults.Get(vm.VaultID)
	if err != nil {
		return VM{}, errors.New("the encrypted drive of this machine is missing")
	}
	if !view.Mounted {
		r.progress("Unlocking the drive with your espvault", 0, 0)
		if view, err = r.Local.Vaults.Unlock(ctx, vm.VaultID, ""); err != nil {
			return VM{}, err
		}
	}
	lock := func() {
		if err := r.Local.Vaults.Lock(context.Background(), vm.VaultID); err != nil {
			r.logf("warn", "[VM] The drive of %s stays unlocked: %v", vm.Name, err)
		}
	}
	if vm, err = r.Local.sync(vm, view); err != nil {
		lock()
		return VM{}, err
	}
	next := vm
	next.VaultID, next.Storage, next.Cipher = "", "any", "fast"
	disk := inDrive(view.MountPoint, diskName)
	err = r.build(ctx, rec, conn, &next, func(x *images) error {
		if err := x.fill(ctx, x.disk, x.diskKey, "Copying the machine to the server", "qcow2", disk); err != nil {
			return err
		}
		if err := x.same(ctx, x.disk, x.diskKey, "qcow2", disk); err != nil {
			return err
		}
		size, err := varsFor(vm.Arch)
		if err != nil {
			return err
		}
		if vars := varsFile(view.MountPoint, size); fileSize(vars) == size {
			if err := x.fill(ctx, x.vars, x.varsKey, "", "raw", vars); err != nil {
				return err
			}
			return x.same(ctx, x.vars, x.varsKey, "raw", vars)
		}
		return x.newVars(ctx, vm.Arch)
	})
	lock()
	if err != nil {
		return VM{}, err
	}
	r.remember(next)
	if keepOld {
		_ = r.Local.Vaults.Rename(vm.VaultID, "VM "+vm.Name+" (old drive)")
		err = r.Local.Store.Remove(vm.ID)
	} else {
		_, err = r.Local.Delete(ctx, vm.ID, true)
	}
	if err != nil {
		return next, fmt.Errorf("the machine is on the server now, but its old drive could not be removed: %w", err)
	}
	r.logf("info", "[VM] %s moved to %s", vm.Name, rec.Name)
	r.Local.changed()
	r.changed()
	return next, nil
}

func (r *Remote) MoveToLocal(ctx context.Context, serverID, id, folder, storage string, keepOld bool) (VM, error) {
	free, err := r.hold(id)
	if err != nil {
		return VM{}, err
	}
	defer free()
	rec, conn, f, err := r.idle(ctx, serverID, id)
	if err != nil {
		return VM{}, err
	}
	vm := f.here(id)
	layout := vm.Layout
	for _, m := range r.Local.Store.All() {
		if m.ID == id || strings.EqualFold(m.Name, vm.Name) {
			return VM{}, errors.New("a machine with this name exists already on this computer")
		}
	}
	x, err := r.images(ctx, rec, conn, id, false)
	if err != nil {
		return VM{}, err
	}
	closed := false
	defer func() {
		if !closed {
			x.close()
		}
	}()
	from, err := x.source(ctx, rec, id, layout)
	if err != nil {
		return VM{}, err
	}
	defer from.close()
	size := driveSizeMB(vm.DiskGB)
	if err := roomFor(folder, size); err != nil {
		return VM{}, err
	}
	r.progress("Creating the encrypted drive with keyfiles on your espvault", 0, 0)
	dir := folder
	if dir == "" {
		dir = vault.DefaultDir()
	}
	vm.Storage = oneOf(storage, "any", "local")
	var view vault.View
	list := DriveFilesystems(vm.Storage)
	for i, fs := range list {
		view, err = r.Local.Vaults.Create(ctx, vault.CreateRequest{Name: "VM " + vm.Name, Path: freeFile(dir, vm.Name), SizeMB: size, Filesystem: fs, Encryption: DriveCipher("fast")})
		if err == nil {
			break
		}
		if low := strings.ToLower(err.Error()); i == len(list)-1 || !(strings.Contains(low, "size") || strings.Contains(low, "format") || strings.Contains(low, "filesystem")) {
			return VM{}, err
		}
	}
	fail := func(err error) (VM, error) {
		_ = r.Local.Vaults.Lock(context.Background(), view.ID)
		if _, derr := r.Local.Vaults.Destroy(context.Background(), view.ID); derr != nil {
			r.logf("warn", "[VM] The unfinished drive stays: %v", derr)
		}
		return VM{}, err
	}
	disk := inDrive(view.MountPoint, diskName)
	if err := x.tool(ctx, from.diskKey, "Copying the machine to this computer", "convert", "-p", "-W", "-m", "16", "--image-opts", "-O", "qcow2", from.disk, disk); err != nil {
		return fail(err)
	}
	if err := x.equal(ctx, []string{"ec", from.diskKey}, fileSpec("qcow2", disk), from.disk); err != nil {
		return fail(err)
	}
	if bytes, err := varsFor(vm.Arch); err == nil {
		if err := x.tool(ctx, from.varsKey, "", "convert", "--image-opts", "-O", "raw", from.vars, varsFile(view.MountPoint, bytes)); err != nil {
			return fail(err)
		}
	}
	from.close()
	x.close()
	closed = true
	if keepOld {
		vm.ID = newID()
	}
	vm.Layout = 0
	vm.VaultID = view.ID
	if err := r.Local.commit(&vm); err != nil {
		return fail(err)
	}
	if _, err := readConfig(view.MountPoint); err != nil {
		_ = r.Local.Store.Remove(vm.ID)
		return fail(err)
	}
	if err := r.Local.Vaults.Lock(ctx, view.ID); err != nil {
		r.logf("warn", "[VM] The drive of %s stays unlocked: %v", vm.Name, err)
	}
	r.logf("info", "[VM] %s moved from %s to this computer", vm.Name, rec.Name)
	if keepOld {
		old := f.here(id)
		old.Name = strings.TrimSuffix(old.Name, oldCopyMark) + oldCopyMark
		err = r.commit(ctx, rec, conn, &old)
	} else {
		err = r.Delete(ctx, rec.ID, id, false)
	}
	r.Local.changed()
	r.changed()
	if err != nil {
		return vm, fmt.Errorf("the machine is on this computer now, but the server still has the old one: %w", err)
	}
	return vm, nil
}
