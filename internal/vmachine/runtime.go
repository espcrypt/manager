package vmachine

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"espcrypt/internal/vault"
)

type Vaults interface {
	Create(ctx context.Context, r vault.CreateRequest) (vault.View, error)
	Unlock(ctx context.Context, id, password string) (vault.View, error)
	Lock(ctx context.Context, id string) error
	Get(id string) (vault.View, error)
	List() []vault.View
	Forget(id string) error
	Rename(id, name string) error
	Destroy(ctx context.Context, id string) (string, error)
	OpenFile(ctx context.Context, path, password string, keyfileID int, hasPassword bool) (vault.OpenResult, error)
	MoveFile(id, path string) error
}

type Manager struct {
	Store    *Store
	Vaults   Vaults
	Progress func(stage string, done, total int64)
	Log      func(level, format string, args ...any)
	OnChange func()
	// InApp: the app shows the screens, so QEMU opens no window itself.
	InApp bool

	mu         sync.Mutex
	running    map[string]*proc
	restarting map[string]bool
	starting   map[string]bool
	halt       map[string]bool // switched off during a restart
}

type proc struct {
	once sync.Once
	// Of a machine that another process started: no cmd and no qmp, but these.
	pid     int
	began   string
	control string
	slow    bool // no hardware acceleration
	// When it was asked to switch off, in Unix time.
	stopping atomic.Int64
	fetched  atomic.Bool
	stalled  atomic.Pointer[string]
	setup    bool
	serial   string
	since    time.Time
	cmd      *exec.Cmd
	qmp      *monitor
	seed     *http.Server
	// sockets is never nil once the machine runs.
	sockets *sockets
	done    chan struct{}
}

type Status struct {
	VM
	Running   bool   `json:"running"`
	Unlocked  bool   `json:"unlocked"`
	DiskPath  string `json:"diskPath"`
	VaultName string `json:"vaultName"`
	Setup     bool   `json:"setup"`
	SetupText string `json:"setupText"`
	Stalled   string `json:"stalled"`
	Stopping  int    `json:"stopping"` // seconds since it was asked to switch off
	Screen    bool   `json:"screen"`
	SSHLine   string `json:"sshCommand"`
	File      string `json:"file"`
	Exists    bool   `json:"exists"`
	Size      int64  `json:"size"`
	Portable  bool   `json:"portable"`
	KeyReady  bool   `json:"keyReady"`
	Own       bool   `json:"own"`
	Board     string `json:"board"`
	// OtherBoard: an espvault is connected, but not the one of this machine.
	OtherBoard bool     `json:"otherBoard"`
	Notes      []string `json:"notes"`
}

func NewManager(v Vaults) *Manager {
	return &Manager{Store: NewStore(), Vaults: v, running: map[string]*proc{}, restarting: map[string]bool{}, starting: map[string]bool{}, halt: map[string]bool{}}
}

func (m *Manager) progress(stage string, done, total int64) {
	if m.Progress != nil {
		m.Progress(stage, done, total)
	}
}

func (m *Manager) logf(level, format string, args ...any) {
	if m.Log != nil {
		m.Log(level, format, args...)
	}
}

func (m *Manager) changed() {
	if m.OnChange != nil {
		m.OnChange()
	}
}

func CacheDir() string {
	d := filepath.Join(vault.ConfigDir(), "vm-cache")
	_ = os.MkdirAll(d, 0o700)
	return d
}

func newID() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *Manager) List() []Status {
	list := m.Store.All()
	out := make([]Status, 0, len(list))
	if len(list) == 0 {
		return out
	}
	views := map[string]vault.View{}
	for _, v := range m.Vaults.List() {
		views[v.ID] = v
	}
	host := thisHost(Detect())
	m.recover()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, vm := range list {
		st := Status{VM: vm, Own: true}
		p, ok := m.running[vm.ID]
		st.Running = ok
		st.Screen = ok && p.sockets.screen != ""
		if ok && p.setup {
			st.Setup, st.SetupText, st.Stalled = true, setupText(p), p.stall()
		}
		if ok {
			st.Stopping = p.stoppingFor()
		}
		_, st.Notes = host.fit(vm)
		if v, ok := views[vm.VaultID]; ok {
			st.Unlocked, st.VaultName = v.Mounted, v.Name
			st.File, st.Exists, st.Size = v.Path, v.Exists, v.Size
			st.KeyReady, st.Own, st.Board, st.OtherBoard = v.KeyReady, v.Own, vault.ChipLabel(v.DeviceSerial), v.OtherBoard
			st.Portable = vm.Rev > 0 && vm.Storage != "local" && strings.EqualFold(filepath.Ext(v.Path), Ext)
			if v.Mounted {
				st.DiskPath = inDrive(v.MountPoint, diskName)
			}
		}
		out = append(out, st)
	}
	return out
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

const downloadQuiet = time.Minute

func (m *Manager) Download(ctx context.Context, src Source) (string, error) {
	dest := filepath.Join(CacheDir(), src.File)
	if st, err := os.Stat(dest); err == nil && st.Size() > 0 && (src.SHA == "" || fileSHA(dest) == src.SHA) {
		return dest, nil
	}
	// A connection that brings nothing for a minute is given up: it could wait
	// forever.
	ctx, giveUp := context.WithCancelCause(ctx)
	defer giveUp(nil)
	quiet := time.AfterFunc(downloadQuiet, func() {
		giveUp(errors.New("the download stopped halfway: nothing came in for a minute. Check the internet connection and try again"))
	})
	defer quiet.Stop()
	why := func(err error) error {
		if c := context.Cause(ctx); c != nil {
			return c
		}
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return "", err
	}
	long := &http.Client{}
	resp, err := long.Do(req)
	if err != nil {
		return "", why(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("download failed: %s", resp.Status)
	}
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	total := resp.ContentLength
	var done int64
	buf := make([]byte, 256<<10)
	last := time.Now()
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			quiet.Reset(downloadQuiet)
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				_ = os.Remove(tmp)
				return "", werr
			}
			done += int64(n)
			if time.Since(last) > 300*time.Millisecond {
				m.progress("Downloading "+src.File, done, total)
				last = time.Now()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			_ = os.Remove(tmp)
			return "", why(rerr)
		}
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if src.SHA != "" {
		m.progress("Checking the download", 0, 0)
		if got := fileSHA(tmp); got != src.SHA {
			_ = os.Remove(tmp)
			return "", errors.New("the download is damaged (checksum differs); try again")
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		return "", err
	}
	return dest, nil
}

func fileSHA(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, bufio.NewReaderSize(f, 1<<20)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func runTool(ctx context.Context, tool string, args ...string) (string, error) {
	bin := Locate(tool)
	if bin == "" {
		return "", fmt.Errorf("%s is not installed", tool)
	}
	out, err := noConsole(exec.CommandContext(ctx, bin, args...)).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %s", tool, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

var nameRe = regexp.MustCompile(`[^A-Za-z0-9 ._-]+`)

func (m *Manager) Create(ctx context.Context, r Request) (VM, error) {
	info := Detect()
	if !info.Installed {
		return VM{}, errors.New("QEMU is not installed yet")
	}
	r.Name = strings.TrimSpace(nameRe.ReplaceAllString(r.Name, ""))
	if r.Name == "" {
		return VM{}, errors.New("give the machine a name")
	}
	for _, v := range m.Store.All() {
		if strings.EqualFold(v.Name, r.Name) {
			return VM{}, errors.New("a machine with this name exists already")
		}
	}
	if r.Arch == "" {
		r.Arch = info.HostArch
	}
	found := false
	for _, a := range info.Arches {
		found = found || a == r.Arch
	}
	if !found {
		return VM{}, fmt.Errorf("qemu-system-%s is not installed", r.Arch)
	}
	if r.OS == "" {
		r.OS = "linux"
	}
	r.DiskGB = min(max(r.DiskGB, 8), 2048)
	r.MemoryMB = min(max(r.MemoryMB, 512), 1<<20)
	r.CPUs = min(max(r.CPUs, 1), 256)
	if r.Network == "" {
		r.Network = "nat"
	}
	if r.GPU == "" {
		r.GPU = "std"
	}
	if r.Auto {
		if r.OS != "linux" || (r.Distro != "ubuntu" && r.Distro != "debian") {
			return VM{}, errors.New("automatic install works for Ubuntu and Debian")
		}
		r.User = strings.TrimSpace(r.User)
		if err := r.cleanSSH(); err != nil {
			return VM{}, err
		}
	} else if r.ISO == "" && r.Distro == "" {
		return VM{}, errors.New("choose a system to install: pick a Linux, or select an ISO file")
	}
	if r.ISO != "" {
		if _, err := os.Stat(r.ISO); err != nil {
			return VM{}, errors.New("the ISO file was not found")
		}
		if a := ISOArch(r.ISO); a != "" && a != r.Arch {
			return VM{}, fmt.Errorf("this ISO is for %s but the machine would be %s. Choose processor type %s (emulated, slower) or use an ISO for %s", archLabel(a), archLabel(r.Arch), a, archLabel(r.Arch))
		}
	}

	var source Source
	var err error
	if r.Distro != "" && (r.ISO == "" || r.Auto) {
		m.progress("Finding the latest "+r.Distro, 0, 0)
		if source, err = Resolve(ctx, r.Distro, r.Arch, r.Auto); err != nil {
			return VM{}, err
		}
	}
	var download string
	if source.URL != "" {
		if download, err = m.Download(ctx, source); err != nil {
			return VM{}, err
		}
	}

	sizeMB := driveSizeMB(r.DiskGB)
	m.progress("Creating the encrypted drive with keyfiles on your espvault", 0, 0)
	if err := roomFor(r.Folder, sizeMB); err != nil {
		return VM{}, err
	}
	var view vault.View
	for i, fs := range DriveFilesystems(r.Storage) {
		view, err = m.Vaults.Create(ctx, vault.CreateRequest{Name: "VM " + r.Name, Path: drivePath(r), SizeMB: sizeMB, Filesystem: fs, Encryption: DriveCipher(r.Cipher)})
		if err == nil {
			break
		}
		low := strings.ToLower(err.Error())
		if i == len(DriveFilesystems(r.Storage))-1 || !(strings.Contains(low, "size") || strings.Contains(low, "format") || strings.Contains(low, "filesystem")) {
			return VM{}, err
		}
		m.logf("warn", "[VM] %s did not work (%v), trying the next drive type", fs, err)
	}
	cleanup := func() {
		_ = m.Vaults.Lock(ctx, view.ID)
		if v, e := m.Vaults.Get(view.ID); e == nil {
			_ = os.Remove(v.Path)
		}
		_ = m.Vaults.Forget(view.ID)
	}
	disk := inDrive(view.MountPoint, diskName)
	m.progress("Preparing the virtual disk", 0, 0)
	if r.Auto && download != "" {
		if _, err := runTool(ctx, "qemu-img", "convert", "-O", "qcow2", download, disk); err != nil {
			cleanup()
			return VM{}, err
		}
		if _, err := runTool(ctx, "qemu-img", "resize", disk, fmt.Sprintf("%dG", r.DiskGB)); err != nil {
			cleanup()
			return VM{}, err
		}
	} else if _, err := runTool(ctx, "qemu-img", "create", "-f", "qcow2", disk, fmt.Sprintf("%dG", r.DiskGB)); err != nil {
		cleanup()
		return VM{}, err
	}
	iso := r.ISO
	if iso == "" && !r.Auto {
		iso = download
	}
	vm := VM{ID: newID(), Name: r.Name, OS: r.OS, Arch: r.Arch, VaultID: view.ID, DiskGB: r.DiskGB, MemoryMB: r.MemoryMB, CPUs: r.CPUs,
		Network: r.Network, Bridge: r.Bridge, GPU: r.GPU, PCI: r.PCI, ISO: iso, Distro: r.Distro, Auto: r.Auto, User: r.User, Password: r.Password,
		SSH: r.SSH, SSHKey: r.SSHKey,
		Desktop: r.Auto && r.Desktop, DesktopSet: true, Win11: r.Win11, Bypass: r.Bypass, Storage: r.Storage, Cipher: r.Cipher, Created: time.Now().Format("2006-01-02 15:04:05"), LockAfter: true}
	if port, err := freePort(); err == nil {
		vm.SSHPort = port
	}
	if err := m.commit(&vm); err != nil {
		cleanup()
		return VM{}, err
	}
	m.logf("info", "[VM] %s created on its own encrypted drive", vm.Name)
	m.changed()
	return vm, nil
}

func (m *Manager) Start(ctx context.Context, id string) error {
	vm, err := m.Store.Get(id)
	if err != nil {
		return err
	}
	if m.isRunning(vm.ID) {
		return errors.New("this machine is running already")
	}
	m.mu.Lock()
	if m.starting[vm.ID] {
		m.mu.Unlock()
		return errors.New("this machine is starting already")
	}
	m.starting[vm.ID] = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.starting, vm.ID)
		m.mu.Unlock()
	}()
	view, err := m.Vaults.Get(vm.VaultID)
	if err != nil {
		return errors.New("the encrypted drive of this machine is missing")
	}
	info := Detect()
	if !info.Installed {
		return errors.New("QEMU is not installed yet")
	}
	if !info.has(vm.Arch) {
		return fmt.Errorf("this machine needs qemu-system-%s, which is not installed on this computer (%s)", vm.Arch, info.Install)
	}
	if !view.Mounted {
		if !view.Exists {
			return fmt.Errorf("the file of this machine was not found: %s. If you moved it, open it from its new place", view.Path)
		}
		view = m.giveExt(vm, view)
		m.progress("Unlocking the drive with your espvault", 0, 0)
		if view, err = m.Vaults.Unlock(ctx, vm.VaultID, ""); err != nil {
			return err
		}
	}
	started := false
	defer func() {
		if !started && vm.LockAfter && !m.isRunning(vm.ID) {
			if err := m.Vaults.Lock(context.Background(), vm.VaultID); err != nil {
				m.logf("warn", "[VM] The drive of %s stays unlocked: %v", vm.Name, err)
			}
		}
	}()
	disk := inDrive(view.MountPoint, diskName)
	if _, err := os.Stat(disk); err != nil {
		return errors.New("the virtual disk is missing in the drive")
	}
	if vm, err = m.sync(vm, view); err != nil {
		return err
	}
	if !info.has(vm.Arch) {
		return fmt.Errorf("this machine needs qemu-system-%s, which is not installed on this computer (%s)", vm.Arch, info.Install)
	}
	readyUSB(ctx, vm, m.progress, m.logf)
	vm = m.freeSSHPort(vm)
	blank := fileSize(disk) < 1<<30
	paths := Paths{Disk: disk, DiscFirst: blank || vm.BootDisc}
	if vm.ISO != "" {
		if _, err := os.Stat(vm.ISO); err == nil {
			paths.ISO = vm.ISO
			if a := ISOArch(vm.ISO); a != "" && a != vm.Arch {
				return fmt.Errorf("this installer disc is for %s but the machine is %s. Edit the machine: set the processor type to %s (emulated, slower), or choose another disc", archLabel(a), archLabel(vm.Arch), a)
			}
		}
	}
	stick, err := windowsStick(vm, paths.DiscFirst)
	if err != nil {
		return err
	}
	if len(stick) > 0 && paths.ISO != "" {
		dir := filepath.Join(CacheDir(), "unattend-"+vm.ID)
		if err := writeStick(dir, stick); err != nil {
			return fmt.Errorf("could not prepare the Windows setup files: %w", err)
		}
		paths.Unattend = dir
	}
	if paths.UEFI, err = findUEFI(vm.Arch); err != nil {
		return err
	}
	paths.Vars = prepareVars(view.MountPoint, vm.Arch, paths.UEFI)
	firstBoot := vm.Auto && !vm.Seeded
	p := &proc{done: make(chan struct{}), since: time.Now(), slow: accelFor(vm.Arch) == "tcg"}
	launchVM, notes := thisHost(info).fit(vm)
	for _, n := range notes {
		m.logf("info", "[VM] %s: %s", vm.Name, n)
	}
	serial := ""
	seedPort := 0
	var ready func()
	if firstBoot {
		if seedPort, err = freePort(); err != nil {
			return err
		}
		ready = func() { p.once.Do(func() { go m.finishSetup(vm.ID, p) }) }
		p.seed = m.seedServer(vm, seedPort, p, ready)
		if p.seed == nil {
			return errors.New("could not prepare the automatic install")
		}
		if launchVM.GPU != "passthrough" {
			p.setup = true
			launchVM.GPU = "none"
			serial = filepath.Join(CacheDir(), "serial-"+vm.ID+".log")
			_ = os.Remove(serial)
			p.serial = serial
		}
	}
	paths.Shares = m.shares(vm)
	launch, err := BuildLaunch(launchVM, paths, seedPort, firstBoot, serial)
	if err != nil {
		if p.seed != nil {
			_ = p.seed.Close()
		}
		return err
	}
	if p.sockets = launch.sockets(vm, m.InApp); p.sockets == nil {
		p.sockets = &sockets{}
	}
	cmd := ownGroup(exec.Command(WindowBinary(launch.Binary, vm), WindowArgs(launch.Binary, launch.Args)...))
	if p.qmp, err = attachMonitor(cmd, nil); err == nil {
		err = cmd.Start()
	}
	if err != nil {
		p.sockets.close()
		if p.seed != nil {
			_ = p.seed.Close()
		}
		return err
	}
	p.cmd, p.pid, p.control = cmd, cmd.Process.Pid, p.sockets.control
	started = true
	run := hereRun{ID: vm.ID, Qemu: p.pid, Began: began(p.pid), Dir: p.sockets.dir, Control: p.sockets.control, Screen: p.sockets.screen, Agent: p.sockets.agent,
		Serial: p.serial, Seed: seedPort, Setup: p.setup, Slow: p.slow, Started: p.since.Unix()}
	run.take()
	run.save()
	m.mu.Lock()
	m.running[vm.ID] = p
	m.mu.Unlock()
	if vm.BootDisc {
		vm.BootDisc = false
		_ = m.Store.Save(vm)
	}
	m.logf("info", "[VM] %s started", vm.Name)
	m.changed()
	if p.setup {
		go watchSetup(p, ready)
	}
	if vm.OS == "windows" && paths.ISO != "" && paths.DiscFirst {
		go pressAnyKey(p.qmp, p.done)
	}
	go func() {
		_ = cmd.Wait()
		close(p.done)
		p.sockets.close()
		_ = os.Remove(hereFile(vm.ID))
		if p.seed != nil {
			_ = p.seed.Close()
		}
		m.mu.Lock()
		delete(m.running, vm.ID)
		restarting := m.restarting[vm.ID]
		m.mu.Unlock()
		if !restarting {
			m.lockAfter(vm)
		}
		m.logf("info", "[VM] %s stopped", vm.Name)
		m.changed()
	}()
	return nil
}

// finishSetup restarts a machine that is set up into its new system, unless it
// was switched off in the meantime.
func (m *Manager) finishSetup(id string, p *proc) {
	vm, err := m.Store.Get(id)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.restarting[id] = true
	if p.stopping.Load() > 0 {
		m.halt[id] = true
	}
	m.mu.Unlock()
	halted := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.halt[id]
	}
	defer func() {
		m.mu.Lock()
		delete(m.restarting, id)
		delete(m.halt, id)
		_, running := m.running[id]
		m.mu.Unlock()
		if !running {
			m.lockAfter(vm)
		}
		m.changed()
	}()
	vm.Seeded = true
	if err := m.commit(&vm); err != nil {
		m.logf("warn", "[VM] The settings of %s could not be saved: %v", vm.Name, err)
	}
	m.logf("info", "[VM] %s is set up; restarting into it", vm.Name)
	_ = p.run("system_powerdown")
	if !p.gone(10 * time.Second) {
		agentShutdown(p.agent())
		if !p.gone(50 * time.Second) {
			if err := p.end(); err != nil {
				m.logf("error", "[VM] %s: %v", vm.Name, err)
				return
			}
		}
	}
	for i := 0; i < 50; i++ {
		m.mu.Lock()
		_, still := m.running[id]
		m.mu.Unlock()
		if !still {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if halted() {
		return
	}
	if err := m.Start(context.Background(), id); err != nil {
		m.logf("error", "[VM] %s is ready but did not open: %v", vm.Name, err)
		return
	}
	if halted() {
		if p := m.find(id); p != nil {
			_ = p.end()
		}
	}
}

func (m *Manager) seedServer(vm VM, port int, p *proc, onDone func()) *http.Server {
	// Only this computer: the page holds the password of the new system. The
	// machine reaches it through its own network, at 10.0.2.2.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil
	}
	// The same during one start: the system asks for it more than once.
	instance := vm.ID + "-" + fmt.Sprint(time.Now().Unix())
	mux := http.NewServeMux()
	mux.HandleFunc("/user-data", func(w http.ResponseWriter, _ *http.Request) {
		p.fetched.Store(true)
		_, _ = io.WriteString(w, UserData(vm, port))
	})
	mux.HandleFunc("/done", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200); onDone() })
	mux.HandleFunc("/meta-data", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "instance-id: "+instance+"\nlocal-hostname: "+hostname(vm.Name)+"\n")
	})
	mux.HandleFunc("/vendor-data", func(w http.ResponseWriter, _ *http.Request) {})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return srv
}

func hostname(name string) string {
	h := strings.ToLower(regexp.MustCompile(`[^A-Za-z0-9]+`).ReplaceAllString(name, "-"))
	h = strings.Trim(h, "-")
	if h == "" {
		return "espvault-vm"
	}
	if len(h) > 40 {
		h = h[:40]
	}
	return h
}

func yamlQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func UserData(vm VM, port int) string {
	var b strings.Builder
	cmd := func(c string) { b.WriteString("  - " + yamlQuote(c) + "\n") }
	b.WriteString("#cloud-config\n")
	b.WriteString("hostname: " + hostname(vm.Name) + "\n")
	b.WriteString(fmt.Sprintf("ssh_pwauth: %v\n", vm.SSH == "" || vm.SSH == SSHPassword || vm.SSH == SSHOpen))
	b.WriteString("users:\n  - name: " + yamlQuote(vm.User) + "\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    lock_passwd: false\n")
	if vm.Password != "" {
		b.WriteString("    plain_text_passwd: " + yamlQuote(vm.Password) + "\n")
	}
	b.WriteString("package_update: true\npackages:\n  - qemu-guest-agent\n")
	b.WriteString("runcmd:\n")
	cmd("systemctl enable --now qemu-guest-agent || true")
	if vm.SSH != "" {
		cmd("echo " + base64.StdEncoding.EncodeToString([]byte(sshScript(SSHSetup{Mode: vm.SSH, User: vm.User, Key: vm.SSHKey}, ""))) + " | base64 -d | sh")
	}
	if vm.Distro == "debian" {
		// Machines of before have the small kernel, see Resolve.
		cmd("case $(uname -r) in *cloud*) export DEBIAN_FRONTEND=noninteractive; apt-get install -y linux-image-$(dpkg --print-architecture) && apt-get purge -y 'linux-image-*cloud*';; esac || true")
	}
	if vm.OS == "linux" {
		for i, line := range strings.Split(shareScript, "\n") {
			op := ">>"
			if i == 0 {
				op = ">"
			}
			cmd("echo " + shellQuote(line) + " " + op + " /usr/local/bin/espvault-shares")
		}
		cmd("chmod +x /usr/local/bin/espvault-shares")
		for i, line := range strings.Split(shareUnit, "\n") {
			op := ">>"
			if i == 0 {
				op = ">"
			}
			cmd("echo " + shellQuote(line) + " " + op + " /etc/systemd/system/espvault-shares.service")
		}
		cmd("systemctl daemon-reload && systemctl enable --now espvault-shares.service || true")
	}
	if vm.Desktop {
		pkg, dm := "ubuntu-desktop-minimal", "gdm3"
		if vm.Distro == "debian" {
			pkg = "task-gnome-desktop"
		}
		// The window shows the first console (tty1), so the progress goes
		// there too: otherwise it looks as if the machine hung.
		cmd("echo 'espvault - installing the desktop, about 10 to 20 minutes. The machine restarts by itself when it is done.' | tee /dev/tty1 > /dev/console || true")
		cmd("(DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Progress-Fancy=0 install -y " + pkg + " || (sleep 20; apt-get update; DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Progress-Fancy=0 install -y " + pkg + ")) 2>&1 | tee -a /var/log/espvault-desktop.log /dev/tty1 > /dev/console || true")
		cmd("systemctl enable " + dm + " || true")
		cmd("systemctl set-default graphical.target")
	} else {
		// Also when it is set up again after a desktop was installed.
		cmd("systemctl set-default multi-user.target")
	}
	b.WriteString(fmt.Sprintf("phone_home:\n  url: http://10.0.2.2:%d/done\n  post: [instance_id]\n  tries: 10\n", port))
	return b.String()
}

func (m *Manager) Stop(id string, force bool) error {
	vm, err := m.Store.Get(id)
	if err != nil {
		return err
	}
	p := m.find(vm.ID)
	m.mu.Lock()
	restarting := m.restarting[vm.ID]
	if restarting {
		m.halt[vm.ID] = true
	}
	m.mu.Unlock()
	if p == nil {
		if restarting {
			return nil
		}
		return errors.New("this machine is not running")
	}
	defer m.changed()
	if force {
		p.stopping.CompareAndSwap(0, time.Now().Unix())
		return p.end()
	}
	return p.shutDown()
}

func (m *Manager) isRunning(id string) bool { return m.find(id) != nil }

func (m *Manager) Delete(ctx context.Context, id string, removeDrive bool) (string, error) {
	vm, err := m.Store.Get(id)
	if err != nil {
		return "", err
	}
	if m.isRunning(vm.ID) {
		return "", errors.New("stop the machine first")
	}
	left := ""
	if v, verr := m.Vaults.Get(vm.VaultID); verr == nil {
		if removeDrive {
			if left, err = m.Vaults.Destroy(ctx, vm.VaultID); err != nil {
				return "", err
			}
		} else {
			if v.Mounted {
				if err := m.Vaults.Lock(ctx, vm.VaultID); err != nil {
					return "", err
				}
			}
			if vm.Rev > 0 && strings.EqualFold(filepath.Ext(v.Path), Ext) {
				if err := m.Vaults.Forget(vm.VaultID); err != nil {
					return "", err
				}
			}
		}
	}
	if err := m.Store.Remove(vm.ID); err != nil {
		return "", err
	}
	if idRe.MatchString(vm.ID) {
		_ = os.Remove(filepath.Join(CacheDir(), "serial-"+vm.ID+".log"))
		_ = os.RemoveAll(filepath.Join(CacheDir(), "unattend-"+vm.ID))
	}
	m.changed()
	return left, nil
}

func (m *Manager) Resetup(id string) error {
	vm, err := m.Store.Get(id)
	if err != nil {
		return err
	}
	if !vm.Auto && vm.ISO == "" {
		return errors.New("choose an installer disc first")
	}
	if m.isRunning(vm.ID) {
		return errors.New("shut the machine down first")
	}
	if vm.Auto {
		vm.Seeded = false
	} else {
		vm.BootDisc = true
	}
	if err := m.commit(&vm); err != nil {
		return err
	}
	m.changed()
	return nil
}

// otherArch reports why a machine cannot get another processor type. One that
// installs itself has a system for its own type on the drive from the start,
// also when its setup is not ready yet.
func otherArch(vm VM) error {
	if vm.Auto {
		return fmt.Errorf("the processor type cannot change: the system on its drive is made for %s. Make a new machine for another type", archLabel(vm.Arch))
	}
	return nil
}

func (m *Manager) Update(vm VM) error {
	cur, err := m.Store.Get(vm.ID)
	if err != nil {
		return err
	}
	if m.isRunning(cur.ID) {
		return errors.New("stop the machine to change it")
	}
	cur.MemoryMB = min(max(vm.MemoryMB, 512), 1<<20)
	cur.CPUs = min(max(vm.CPUs, 1), 256)
	cur.Bypass = vm.Bypass
	cur.Desktop, cur.DesktopSet = cur.Auto && vm.Desktop, true
	if vm.Arch != "" && vm.Arch != cur.Arch {
		if err := otherArch(cur); err != nil {
			return err
		}
		cur.Arch = vm.Arch
	}
	if name := strings.TrimSpace(nameRe.ReplaceAllString(vm.Name, "")); name != "" && name != cur.Name {
		for _, other := range m.Store.All() {
			if other.ID != cur.ID && strings.EqualFold(other.Name, name) {
				return errors.New("a machine with this name exists already")
			}
		}
		cur.Name = name
		_ = m.Vaults.Rename(cur.VaultID, "VM "+name)
	}
	if cur.GPU == "passthrough" && len(vm.PCI) == 0 && vm.GPU == "passthrough" {
		return errors.New("choose the graphics card to pass through")
	}
	if vm.ISO != "" {
		if _, err := os.Stat(vm.ISO); err != nil {
			return errors.New("the ISO file was not found")
		}
	}
	if vm.ISO != "" && vm.ISO != cur.ISO {
		cur.BootDisc = true
	}
	cur.Network, cur.Bridge, cur.GPU, cur.PCI, cur.ISO, cur.LockAfter = vm.Network, vm.Bridge, vm.GPU, vm.PCI, vm.ISO, vm.LockAfter
	cur.Shares = vm.Shares
	if err := applyExpert(&cur, vm); err != nil {
		return err
	}
	if err := m.commit(&cur); err != nil {
		return err
	}
	m.changed()
	return nil
}

func (m *Manager) Wait(id string) {
	vm, err := m.Store.Get(id)
	if err != nil {
		return
	}
	for {
		p := m.find(vm.ID)
		if p != nil {
			<-p.done
			time.Sleep(500 * time.Millisecond)
		}
		m.mu.Lock()
		restarting := m.restarting[vm.ID]
		m.mu.Unlock()
		// After its setup a machine starts again by itself.
		if p == nil && !restarting {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func drivePath(r Request) string {
	dir := r.Folder
	if dir == "" {
		dir = vault.DefaultDir()
	}
	return filepath.Join(dir, vault.SafeName(r.Name)+Ext)
}

const discLoading = 32 << 20

func pressAnyKey(q *monitor, done chan struct{}) {
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return
		case <-time.After(600 * time.Millisecond):
		}
		if discRead(q) > discLoading {
			return
		}
		_ = q.ask("send-key", map[string]any{"keys": []any{map[string]any{"type": "qcode", "data": "spc"}}}, nil)
	}
}

func discRead(q *monitor) int64 {
	var drives []struct {
		Device string `json:"device"`
		Stats  struct {
			Read int64 `json:"rd_bytes"`
		} `json:"stats"`
	}
	if q.ask("query-blockstats", nil, &drives) != nil {
		return 0
	}
	for _, d := range drives {
		if d.Device == "cd0" {
			return d.Stats.Read
		}
	}
	return 0
}

const shareScript = `#!/bin/sh
for f in /sys/bus/virtio/drivers/9pnet_virtio/virtio*/mount_tag; do
  [ -r "$f" ] || continue
  tag=$(cat "$f" | tr -d '[:cntrl:]')
  dir=/mnt/vault/${tag#vault-}
  mkdir -p "$dir"
  mountpoint -q "$dir" || mount -t 9p -o trans=virtio,version=9p2000.L,msize=524288 "$tag" "$dir"
done`

const shareUnit = `[Unit]
Description=Open vaults from espcrypt
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/sbin/modprobe 9pnet_virtio
ExecStart=/usr/local/bin/espvault-shares
[Install]
WantedBy=multi-user.target`

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// ShareKey names a vault in VM.Shares.
func ShareKey(v vault.Vault) string {
	if v.Server != "" {
		return v.Server + "/" + v.ServerItem
	}
	return v.ID
}

// shares are the open vaults that the user lets this machine use.
func (m *Manager) shares(vm VM) []Share {
	hidden := map[string]bool{}
	for _, v := range m.Store.All() {
		hidden[v.VaultID] = true
	}
	var out []Share
	for _, v := range m.Vaults.List() {
		if hidden[v.ID] || !v.Mounted || v.MountPoint == "" || !slices.Contains(vm.Shares, ShareKey(v.Vault)) {
			continue
		}
		tag := "vault-" + strings.Trim(regexp.MustCompile(`[^A-Za-z0-9]+`).ReplaceAllString(v.Name, "-"), "-")
		if len(tag) > 30 {
			tag = tag[:30]
		}
		out = append(out, Share{Tag: tag, Path: v.MountPoint})
	}
	return out
}
