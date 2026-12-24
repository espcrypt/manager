package vmachine

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
)

type Info struct {
	Installed bool     `json:"installed"`
	Dir       string   `json:"dir"`
	HostArch  string   `json:"hostArch"`
	Arches    []string `json:"arches"`
	Accel     string   `json:"accel"`
	Install   string   `json:"install"`
	CanBridge bool     `json:"canBridge"`
	CanPCI    bool     `json:"canPci"`
	CanGL     bool     `json:"canGl"`
}

func hostArch() string {
	if runtime.GOARCH == "arm64" {
		return "aarch64"
	}
	return "x86_64"
}

func binName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

func searchDirs() []string {
	dirs := []string{}
	if p, err := exec.LookPath(binName("qemu-img")); err == nil {
		dirs = append(dirs, filepath.Dir(p))
	}
	switch runtime.GOOS {
	case "darwin":
		dirs = append(dirs, "/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin")
	case "windows":
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			if base := os.Getenv(env); base != "" {
				dirs = append(dirs, filepath.Join(base, "qemu"), filepath.Join(base, "Programs", "qemu"))
			}
		}
	default:
		dirs = append(dirs, "/usr/bin", "/usr/local/bin", "/snap/bin")
	}
	return dirs
}

func Locate(tool string) string {
	name := binName(tool)
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, d := range searchDirs() {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func installHint() string {
	switch runtime.GOOS {
	case "darwin":
		return "brew install qemu"
	case "windows":
		return "winget install --id SoftwareFreedomConservancy.QEMU -e"
	default:
		if _, err := exec.LookPath("apt-get"); err == nil {
			return "sudo apt-get install -y qemu-system qemu-system-gui qemu-utils ovmf qemu-efi-aarch64"
		}
		if _, err := exec.LookPath("dnf"); err == nil {
			return "sudo dnf install -y qemu-system-x86 qemu-system-aarch64 qemu-img edk2-ovmf edk2-aarch64"
		}
		if _, err := exec.LookPath("pacman"); err == nil {
			return "sudo pacman -S --noconfirm qemu-full edk2-ovmf edk2-aarch64"
		}
		return "install the qemu and qemu-img packages of your system"
	}
}

func Detect() Info {
	info := Info{HostArch: hostArch(), Install: installHint()}
	img := Locate("qemu-img")
	if img == "" {
		return info
	}
	info.Dir = filepath.Dir(img)
	for _, a := range []string{"x86_64", "aarch64"} {
		if Locate("qemu-system-"+a) != "" {
			info.Arches = append(info.Arches, a)
		}
	}
	info.Installed = len(info.Arches) > 0
	info.Accel = accelFor(info.HostArch)
	info.CanBridge = runtime.GOOS == "linux" || runtime.GOOS == "darwin"
	info.CanPCI = runtime.GOOS == "linux" && vfioReady()
	if info.Installed {
		info.CanGL = glSupported(info.Arches[0])
	}
	return info
}

func accelFor(arch string) string {
	if arch != hostArch() {
		return "tcg"
	}
	switch runtime.GOOS {
	case "linux":
		if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
			f.Close()
			return "kvm"
		}
	case "darwin":
		return "hvf"
	case "windows":
		return "whpx"
	}
	return "tcg"
}

func vfioReady() bool {
	_, err := os.Stat("/sys/kernel/iommu_groups")
	if err != nil {
		return false
	}
	groups, _ := os.ReadDir("/sys/kernel/iommu_groups")
	return len(groups) > 0
}

type PCIDevice struct {
	Address string `json:"address"`
	Name    string `json:"name"`
	Class   string `json:"class"`
	Driver  string `json:"driver"`
}

func ListPCI() []PCIDevice {
	if runtime.GOOS != "linux" {
		return nil
	}
	entries, err := os.ReadDir("/sys/bus/pci/devices")
	if err != nil {
		return nil
	}
	var out []PCIDevice
	for _, e := range entries {
		base := filepath.Join("/sys/bus/pci/devices", e.Name())
		class := strings.TrimSpace(readFile(filepath.Join(base, "class")))
		kind := ""
		switch {
		case strings.HasPrefix(class, "0x03"):
			kind = "GPU"
		case strings.HasPrefix(class, "0x0403"):
			kind = "Audio"
		case strings.HasPrefix(class, "0x0c03"):
			kind = "USB"
		default:
			continue
		}
		vendor := strings.TrimPrefix(strings.TrimSpace(readFile(filepath.Join(base, "vendor"))), "0x")
		device := strings.TrimPrefix(strings.TrimSpace(readFile(filepath.Join(base, "device"))), "0x")
		driver := ""
		if l, err := os.Readlink(filepath.Join(base, "driver")); err == nil {
			driver = filepath.Base(l)
		}
		out = append(out, PCIDevice{Address: e.Name(), Name: vendor + ":" + device, Class: kind, Driver: driver})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func firmwareDirs() []string {
	dirs := []string{}
	if img := Locate("qemu-img"); img != "" {
		d := filepath.Dir(img)
		dirs = append(dirs, filepath.Join(d, "..", "share", "qemu"), filepath.Join(d, "share"), filepath.Join(d, "..", "share", "edk2"))
	}
	dirs = append(dirs, "/opt/homebrew/share/qemu", "/usr/local/share/qemu", "/usr/share/qemu", "/usr/share/edk2/aarch64", "/usr/share/edk2/ovmf", "/usr/share/edk2/x64", "/usr/share/OVMF", "/usr/share/AAVMF", "/usr/share/qemu-efi-aarch64")
	return dirs
}

func findFirmware(names ...string) string {
	for _, n := range names {
		for _, d := range firmwareDirs() {
			p := filepath.Join(d, n)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	return ""
}

type Paths struct {
	DiscFirst bool
	UEFI      uefi
	Unattend  string
	Disk      string
	Vars      string
	ISO       string
	Shares    []Share
}

type Share struct{ Tag, Path string }

type Launch struct {
	Binary string
	Args   []string
	Seed   bool
}

// The desktop of Ubuntu hands the network to NetworkManager, and then every start
// waits for systemd-networkd without end. So with that desktop a start does not
// wait, except to set the system up: that needs the network before NetworkManager
// is there. A machine gets this from outside while it starts and uses it from its
// next start on, which also frees the ones that hang already.
var networkFiles = map[string]string{
	"systemd-networkd-wait-online.service.d": `ExecStart=
ExecStart=/bin/sh -c '[ -e /usr/lib/netplan/00-network-manager-all.yaml ] && ! grep -q ds=nocloud /sys/class/dmi/id/product_serial || exec /usr/lib/systemd/systemd-networkd-wait-online --any --timeout=60'
`,
	"systemd-networkd.service.d": `ExecStartPre=+/bin/sh -c '[ ! -e /usr/lib/netplan/00-network-manager-all.yaml ] || ! grep -q ds=nocloud /sys/class/dmi/id/product_serial || { mkdir -p /run/systemd/network; printf "[Match]\\nName=en* eth*\\n[Network]\\nDHCP=yes\\n" > /run/systemd/network/05-espcrypt.network; }'
`,
}

// networkSetup is what systemd-tmpfiles reads to make those files.
func networkSetup() string {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(networkFiles)) {
		dir := "/etc/systemd/system/" + name
		text := base64.StdEncoding.EncodeToString([]byte("[Service]\n" + networkFiles[name]))
		b.WriteString("d " + dir + " 0755\nf+~ " + dir + "/espcrypt.conf 0644 - - - " + text + "\n")
	}
	return b.String()
}

func isWindows(vm VM) bool { return vm.OS == "windows" }

func inOption(path string) string { return strings.ReplaceAll(path, ",", ",,") }

func BuildLaunch(vm VM, p Paths, seedPort int, firstBoot bool, serial string) (Launch, error) {
	bin := Locate("qemu-system-" + vm.Arch)
	if bin == "" {
		return Launch{}, fmt.Errorf("qemu-system-%s is not installed", vm.Arch)
	}
	accel := accelFor(vm.Arch)
	args := []string{"-name", "guest=" + inOption(vm.Name)}
	cpu := "max"
	if accel == "kvm" || accel == "hvf" {
		cpu = "host"
	}
	if vm.CPUModel != "" {
		cpu = vm.CPUModel
	}
	if accel == "whpx" {
		accel = "whpx:tcg"
	}
	arm := vm.Arch == "aarch64"
	if arm {
		args = append(args, "-machine", "virt,accel="+accel+",highmem=on", "-cpu", cpu)
	} else if accel == "tcg" {
		args = append(args, "-machine", "q35", "-cpu", cpu)
	} else {
		args = append(args, "-machine", "q35,accel="+accel, "-cpu", cpu)
	}
	cpus := vm.CPUs
	if cpus < 1 {
		cpus = 2
	}
	smp := fmt.Sprint(cpus)
	if vm.Threads == 2 && cpus%2 == 0 {
		smp = fmt.Sprintf("%d,sockets=1,cores=%d,threads=2", cpus, cpus/2)
	}
	args = append(args, "-smp", smp, "-m", fmt.Sprint(max(vm.MemoryMB, 512)))

	if p.UEFI.Code == "" {
		fw, err := findUEFI(vm.Arch)
		if err != nil {
			return Launch{}, err
		}
		p.UEFI = fw
	}
	if p.UEFI.Code != "" {
		args = append(args, "-drive", "if=pflash,format="+p.UEFI.Format+",unit=0,readonly=on,file="+inOption(p.UEFI.Code))
		if p.Vars != "" {
			args = append(args, "-drive", "if=pflash,format=raw,unit=1,file="+inOption(p.Vars))
		}
	}
	diskBoot, discBoot := ",bootindex=0", ",bootindex=1"
	if p.DiscFirst {
		diskBoot, discBoot = discBoot, diskBoot
	}

	args = append(args, "-device", "qemu-xhci,p2=8,p3=8", "-device", "usb-kbd", "-device", "usb-tablet")
	for _, id := range vm.USB {
		if vid, pid, ok := splitUSB(id); ok {
			args = append(args, "-device", "usb-host,vendorid=0x"+vid+",productid=0x"+pid)
		}
	}

	win := isWindows(vm)
	if win {
		args = append(args, "-rtc", "base=localtime")
		args = append(args, "-drive", "if=none,id=disk0,format=qcow2,file="+inOption(p.Disk))
		if arm {
			args = append(args, "-device", "nvme,drive=disk0,serial=espvault0"+diskBoot)
		} else {
			args = append(args, "-device", "ich9-ahci,id=ahci", "-device", "ide-hd,drive=disk0,bus=ahci.0"+diskBoot)
		}
	} else {
		args = append(args, "-drive", "if=none,id=disk0,format=qcow2,file="+inOption(p.Disk), "-device", "virtio-blk-pci,drive=disk0"+diskBoot)
	}
	if p.ISO != "" {
		shareDisc := ""
		if runtime.GOOS != "windows" {
			shareDisc = ",file.locking=off"
		}
		args = append(args, "-drive", "if=none,id=cd0,media=cdrom,readonly=on"+shareDisc+",file="+inOption(p.ISO))
		switch {
		case win && arm:
			args = append(args, "-device", "usb-storage,drive=cd0"+discBoot)
		case win:
			args = append(args, "-device", "ide-cd,drive=cd0,bus=ahci.1"+discBoot)
		default:
			args = append(args, "-device", "virtio-scsi-pci,id=scsi0", "-device", "scsi-cd,drive=cd0,bus=scsi0.0"+discBoot)
		}
	}

	if p.Unattend != "" {
		args = append(args, "-drive", "if=none,id=unattend,format=raw,readonly=on,file=fat:ro:"+inOption(p.Unattend), "-device", "usb-storage,drive=unattend,removable=on")
	}
	nic := "virtio-net-pci"
	if win && !arm {
		nic = "e1000e"
	}
	nicOpt := nic + ",netdev=n0"
	if vm.MAC != "" {
		nicOpt += ",mac=" + vm.MAC
	}
	netMode := vm.Network
	if firstBoot && vm.Auto {
		netMode = "nat"
	}
	switch netMode {
	case "none":
		args = append(args, "-nic", "none")
	case "bridged":
		switch runtime.GOOS {
		case "linux":
			br := vm.Bridge
			if br == "" {
				br = "br0"
			}
			args = append(args, "-netdev", "bridge,id=n0,br="+br, "-device", nicOpt)
		case "darwin":
			iface := vm.Bridge
			if iface == "" {
				iface = "en0"
			}
			args = append(args, "-netdev", "vmnet-bridged,id=n0,ifname="+iface, "-device", nicOpt)
		default:
			return Launch{}, errors.New("bridged networking is not available on this system; use NAT")
		}
	case "hostonly":
		if runtime.GOOS == "darwin" {
			args = append(args, "-netdev", "vmnet-host,id=n0", "-device", nicOpt)
		} else {
			args = append(args, "-netdev", "user,id=n0,restrict=on", "-device", nicOpt)
		}
	default:
		fwd := ""
		if vm.SSHPort > 0 {
			fwd = fmt.Sprintf(",hostfwd=tcp:127.0.0.1:%d-:22", vm.SSHPort)
		}
		for _, f := range vm.Forwards {
			if proto, host, guest, ok := splitForward(f); ok {
				fwd += fmt.Sprintf(",hostfwd=%s:127.0.0.1:%s-:%s", proto, host, guest)
			}
		}
		args = append(args, "-netdev", "user,id=n0"+fwd, "-device", nicOpt)
	}

	display := "gtk,zoom-to-fit=on,show-menubar=off"
	if runtime.GOOS == "darwin" {
		display = "cocoa,zoom-to-fit=on,full-grab=on"
	}
	gpu := vm.GPU
	if arm && win && gpu != "passthrough" && gpu != "none" && gpu != "vga" {
		gpu = "ramfb"
	}
	switch gpu {
	case "ramfb":
		args = append(args, "-device", "ramfb", "-display", display)
	case "passthrough":
		if runtime.GOOS != "linux" {
			return Launch{}, errors.New("GPU passthrough only works on Linux")
		}
		if len(vm.PCI) == 0 {
			return Launch{}, errors.New("choose the graphics card to pass through")
		}
		args = append(args, "-vga", "none", "-display", "none")
		for _, a := range vm.PCI {
			args = append(args, "-device", "vfio-pci,host="+a)
		}
	case "virtio-gl":
		if !glSupported(vm.Arch) {
			return Launch{}, errors.New("this QEMU was built without 3D graphics (OpenGL). Choose Standard or Fast graphics")
		}
		gl := "gl=on"
		if runtime.GOOS == "darwin" {
			gl = "gl=es"
		}
		dev := "virtio-vga-gl"
		if arm {
			dev = "virtio-gpu-gl-pci"
		}
		args = append(args, "-device", dev, "-display", display+","+gl)
	case "virtio":
		dev := "virtio-vga"
		if arm {
			dev = "virtio-gpu-pci"
		}
		args = append(args, "-device", dev, "-display", display)
	case "none":
		args = append(args, "-display", "none", "-vga", "none")
	case "vga":
		args = append(args, "-device", "VGA", "-display", display)
	default:
		if arm {
			args = append(args, "-device", "virtio-gpu-pci", "-display", display)
		} else if vm.OS == "linux" {
			// Every Linux has its driver. It is faster than plain VGA, and
			// follows the size and the speed of the screen.
			args = append(args, "-device", "virtio-vga", "-display", display)
		} else {
			args = append(args, "-device", "VGA", "-display", display)
		}
	}

	if vm.OS == "linux" && runtime.GOOS != "windows" {
		for i, sh := range p.Shares {
			id := fmt.Sprintf("vaultfs%d", i)
			args = append(args, "-fsdev", "local,id="+id+",path="+inOption(sh.Path)+",security_model=none", "-device", "virtio-9p-pci,fsdev="+id+",mount_tag="+sh.Tag)
		}
	}
	if runtime.GOOS != "windows" {
		args = append(args, "-device", "virtio-balloon-pci")
	}
	if serial != "" {
		args = append(args, "-serial", "file:"+serial)
	}
	args = append(args, "-qmp", "stdio")
	args = append(args, SplitArgs(vm.Extra)...)
	if vm.Auto && vm.Distro == "ubuntu" {
		args = append(args, "-smbios", "type=11,value=io.systemd.credential.binary:tmpfiles.extra="+base64.StdEncoding.EncodeToString([]byte(networkSetup())))
	}
	l := Launch{Binary: bin}
	if firstBoot && vm.Auto && seedPort > 0 {
		// Before version 24.1 cloud-init only looks on the network with this
		// name; Debian 12 has 22.4. Newer ones want the short name.
		source := "nocloud"
		if vm.Distro == "debian" {
			source = "nocloud-net"
		}
		args = append(args, "-smbios", fmt.Sprintf("type=1,serial=ds=%s;s=http://10.0.2.2:%d/", source, seedPort))
		l.Seed = true
	}
	l.Args = args
	return l, nil
}

var (
	probeMu sync.Mutex
	glCache = map[string]bool{}
)

func glSupported(arch string) bool {
	probeMu.Lock()
	defer probeMu.Unlock()
	if v, ok := glCache[arch]; ok {
		return v
	}
	ok := false
	if bin := Locate("qemu-system-" + arch); bin != "" && runtime.GOOS != "windows" {
		display := "cocoa,gl=es"
		if runtime.GOOS != "darwin" {
			display = "gtk,gl=on"
		}
		out, _ := exec.Command(bin, "-machine", "none", "-S", "-display", display, "-qmp", "unix:/dev/null,server=on,wait=off").CombinedOutput()
		ok = !strings.Contains(string(out), "OpenGL support") && !strings.Contains(string(out), "Parameter 'gl'")
		if strings.Contains(string(out), "Invalid parameter") || strings.Contains(string(out), "failed") {
			ok = false
		}
	}
	glCache[arch] = ok
	return ok
}
