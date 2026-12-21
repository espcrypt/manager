package vmachine

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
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

	mu         sync.Mutex
	running    map[string]*proc
	restarting map[string]bool
}

type proc struct {
	once   sync.Once
	setup  bool
	serial string
	since  time.Time
	cmd    *exec.Cmd
	qmp    int
	seed   *http.Server
	done   chan struct{}
}

type Status struct {
	VM
	Running   bool     `json:"running"`
	Unlocked  bool     `json:"unlocked"`
	DiskPath  string   `json:"diskPath"`
	VaultName string   `json:"vaultName"`
	Setup     bool     `json:"setup"`
	SetupText string   `json:"setupText"`
	File      string   `json:"file"`
	Exists    bool     `json:"exists"`
	Size      int64    `json:"size"`
	Portable  bool     `json:"portable"`
	KeyReady  bool     `json:"keyReady"`
	Board     string   `json:"board"`
	Notes     []string `json:"notes"`
}

func NewManager(v Vaults) *Manager {
	return &Manager{Store: NewStore(), Vaults: v, running: map[string]*proc{}, restarting: map[string]bool{}}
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
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, vm := range list {
		st := Status{VM: vm}
		p, ok := m.running[vm.ID]
		st.Running = ok
		if ok && p.setup {
			st.Setup, st.SetupText = true, setupText(p)
		}
		_, st.Notes = host.fit(vm)
		if v, ok := views[vm.VaultID]; ok {
			st.Unlocked, st.VaultName = v.Mounted, v.Name
			st.File, st.Exists, st.Size = v.Path, v.Exists, v.Size
			st.KeyReady, st.Board = v.KeyReady, vault.ChipLabel(v.DeviceSerial)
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

func (m *Manager) Download(ctx context.Context, src Source) (string, error) {
	dest := filepath.Join(CacheDir(), src.File)
	if st, err := os.Stat(dest); err == nil && st.Size() > 0 && (src.SHA == "" || fileSHA(dest) == src.SHA) {
		return dest, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return "", err
	}
	long := &http.Client{}
	resp, err := long.Do(req)
	if err != nil {
		return "", err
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
			return "", rerr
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
		if r.User == "" || r.Password == "" {
			return VM{}, errors.New("choose a user name and password for the new system")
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
		Desktop: r.Desktop, Win11: r.Win11, Bypass: r.Bypass, Storage: r.Storage, Cipher: r.Cipher, Created: time.Now().Format("2006-01-02 15:04:05"), LockAfter: true}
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
	m.mu.Lock()
	if _, ok := m.running[vm.ID]; ok {
		m.mu.Unlock()
		return errors.New("this machine is running already")
	}
	m.mu.Unlock()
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
	qmp, err := freePort()
	if err != nil {
		return err
	}
	firstBoot := vm.Auto && !vm.Seeded
	p := &proc{done: make(chan struct{}), qmp: qmp, since: time.Now()}
	launchVM, notes := thisHost(info).fit(vm)
	for _, n := range notes {
		m.logf("info", "[VM] %s: %s", vm.Name, n)
	}
	serial := ""
	seedPort := 0
	if firstBoot {
		if seedPort, err = freePort(); err != nil {
			return err
		}
		p.seed = m.seedServer(vm, seedPort, func() { p.once.Do(func() { go m.finishSetup(vm.ID, p) }) })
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
	paths.Shares = m.shares()
	launch, err := BuildLaunch(launchVM, paths, qmp, seedPort, firstBoot, serial)
	if err != nil {
		if p.seed != nil {
			_ = p.seed.Close()
		}
		return err
	}
	cmd := noConsole(exec.Command(WindowBinary(launch.Binary, vm), WindowArgs(launch.Binary, launch.Args)...))
	if err := cmd.Start(); err != nil {
		if p.seed != nil {
			_ = p.seed.Close()
		}
		return err
	}
	p.cmd = cmd
	started = true
	m.mu.Lock()
	m.running[vm.ID] = p
	m.mu.Unlock()
	if vm.BootDisc {
		vm.BootDisc = false
		_ = m.Store.Save(vm)
	}
	m.logf("info", "[VM] %s started", vm.Name)
	m.changed()
	if vm.OS == "windows" && paths.ISO != "" && paths.DiscFirst {
		go pressAnyKey(qmp, p.done)
	}
	go func() {
		_ = cmd.Wait()
		close(p.done)
		if p.seed != nil {
			_ = p.seed.Close()
		}
		m.mu.Lock()
		delete(m.running, vm.ID)
		restarting := m.restarting[vm.ID]
		m.mu.Unlock()
		if vm.LockAfter && !restarting {
			if err := m.Vaults.Lock(context.Background(), vm.VaultID); err != nil {
				m.logf("warn", "[VM] The drive of %s stays unlocked: %v", vm.Name, err)
			}
		}
		m.logf("info", "[VM] %s stopped", vm.Name)
		m.changed()
	}()
	return nil
}

func (m *Manager) finishSetup(id string, p *proc) {
	vm, err := m.Store.Get(id)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.restarting[id] = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.restarting, id)
		m.mu.Unlock()
	}()
	vm.Seeded = true
	_ = m.commit(&vm)
	m.logf("info", "[VM] %s is set up; opening its window", vm.Name)
	_ = qmpCommand(p.qmp, "system_powerdown")
	select {
	case <-p.done:
	case <-time.After(90 * time.Second):
		_ = qmpCommand(p.qmp, "quit")
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	}
	for i := 0; i < 30; i++ {
		m.mu.Lock()
		_, still := m.running[id]
		m.mu.Unlock()
		if !still {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := m.Start(context.Background(), id); err != nil {
		m.logf("warn", "[VM] %s is ready but did not open: %v", vm.Name, err)
	}
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\r`)

func setupText(p *proc) string {
	mins := int(time.Since(p.since).Minutes())
	line := ""
	if p.serial != "" {
		if f, err := os.Open(p.serial); err == nil {
			if st, err := f.Stat(); err == nil {
				off := max(st.Size()-4096, 0)
				buf := make([]byte, st.Size()-off)
				n, _ := f.ReadAt(buf, off)
				lines := strings.Split(ansi.ReplaceAllString(string(buf[:n]), ""), "\n")
				for i := len(lines) - 1; i >= 0 && line == ""; i-- {
					if t := strings.TrimSpace(lines[i]); len(t) > 6 {
						line = t
					}
				}
			}
			f.Close()
		}
	}
	if len(line) > 90 {
		line = line[:90]
	}
	text := fmt.Sprintf("Setting up · %d min", mins)
	if line != "" {
		text += " · " + line
	}
	return text
}

func (m *Manager) seedServer(vm VM, port int, onDone func()) *http.Server {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/user-data", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, UserData(vm, port)) })
	mux.HandleFunc("/done", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200); onDone() })
	mux.HandleFunc("/meta-data", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "instance-id: "+vm.ID+"-"+fmt.Sprint(time.Now().Unix())+"\nlocal-hostname: "+hostname(vm.Name)+"\n")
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
	b.WriteString("ssh_pwauth: true\n")
	b.WriteString("users:\n  - name: " + yamlQuote(vm.User) + "\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    lock_passwd: false\n    plain_text_passwd: " + yamlQuote(vm.Password) + "\n")
	b.WriteString("package_update: true\npackages:\n  - qemu-guest-agent\n")
	b.WriteString("runcmd:\n")
	cmd("systemctl enable --now qemu-guest-agent || true")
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
		cmd("(DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Progress-Fancy=0 install -y " + pkg + " || (sleep 20; apt-get update; DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Progress-Fancy=0 install -y " + pkg + ")) 2>&1 | tee -a /var/log/espvault-desktop.log > /dev/tty1 || true")
		cmd("systemctl enable " + dm + " || true")
		cmd("systemctl set-default graphical.target")
	}
	b.WriteString(fmt.Sprintf("phone_home:\n  url: http://10.0.2.2:%d/done\n  post: [instance_id]\n  tries: 10\n", port))
	return b.String()
}

func qmpCommand(port int, command string) error {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)
	if _, err := r.ReadString('\n'); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(conn, "{\"execute\":\"qmp_capabilities\"}\n"); err != nil {
		return err
	}
	if _, err := r.ReadString('\n'); err != nil {
		return err
	}
	_, err = fmt.Fprintf(conn, "{\"execute\":%q}\n", command)
	if err != nil {
		return err
	}
	_, err = r.ReadString('\n')
	return err
}

func (m *Manager) Stop(id string, force bool) error {
	vm, err := m.Store.Get(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	p := m.running[vm.ID]
	m.mu.Unlock()
	if p == nil {
		return errors.New("this machine is not running")
	}
	if force {
		_ = qmpCommand(p.qmp, "quit")
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
		}
		return nil
	}
	return qmpCommand(p.qmp, "system_powerdown")
}

func (m *Manager) isRunning(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.running[id]
	return ok
}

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
	m.mu.Lock()
	_, running := m.running[vm.ID]
	m.mu.Unlock()
	if running {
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

func (m *Manager) Update(vm VM) error {
	cur, err := m.Store.Get(vm.ID)
	if err != nil {
		return err
	}
	m.mu.Lock()
	_, running := m.running[cur.ID]
	m.mu.Unlock()
	if running {
		return errors.New("stop the machine to change it")
	}
	cur.MemoryMB = min(max(vm.MemoryMB, 512), 1<<20)
	cur.CPUs = min(max(vm.CPUs, 1), 256)
	cur.Bypass = vm.Bypass
	if vm.Arch != "" && vm.Arch != cur.Arch {
		if cur.Seeded && cur.Auto {
			return errors.New("the processor type of an installed machine cannot change")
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
	m.mu.Lock()
	p := m.running[vm.ID]
	m.mu.Unlock()
	if p != nil {
		<-p.done
		time.Sleep(500 * time.Millisecond)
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

func pressAnyKey(port int, done chan struct{}) {
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return
		case <-time.After(600 * time.Millisecond):
		}
		if discRead(port) > discLoading {
			return
		}
		_, _ = qmpRaw(port, `{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"spc"}]}}`)
	}
}

func discRead(port int) int64 {
	answer, err := qmpRaw(port, `{"execute":"query-blockstats"}`)
	if err != nil {
		return 0
	}
	var r struct {
		Return []struct {
			Device string `json:"device"`
			Stats  struct {
				Read int64 `json:"rd_bytes"`
			} `json:"stats"`
		} `json:"return"`
	}
	if json.Unmarshal([]byte(answer), &r) != nil {
		return 0
	}
	for _, b := range r.Return {
		if b.Device == "cd0" {
			return b.Stats.Read
		}
	}
	return 0
}

func qmpRaw(port int, request string) (string, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(conn)
	if _, err := r.ReadString('\n'); err != nil {
		return "", err
	}
	for _, q := range []string{`{"execute":"qmp_capabilities"}`, request} {
		if _, err := fmt.Fprintln(conn, q); err != nil {
			return "", err
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return "", err
			}
			if strings.HasPrefix(line, `{"return"`) || strings.HasPrefix(line, `{"error"`) {
				if q == request {
					return line, nil
				}
				break
			}
		}
	}
	return "", nil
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
ExecStartPre=/sbin/modprobe 9pnet_virtio
ExecStart=/usr/local/bin/espvault-shares
[Install]
WantedBy=multi-user.target`

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func (m *Manager) shares() []Share {
	hidden := map[string]bool{}
	for _, v := range m.Store.All() {
		hidden[v.VaultID] = true
	}
	var out []Share
	for _, v := range m.Vaults.List() {
		if hidden[v.ID] || !v.Mounted || v.MountPoint == "" {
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
