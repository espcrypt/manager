package vmachine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"crypto/sha256"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"espcrypt/internal/vault"
)

type fakeVaults struct {
	views map[string]*vault.View
	dirs  map[string]string
	left  string
}

func (f *fakeVaults) Create(context.Context, vault.CreateRequest) (vault.View, error) {
	return vault.View{}, errors.New("not used")
}
func (f *fakeVaults) Unlock(_ context.Context, id, _ string) (vault.View, error) {
	v := f.views[id]
	if v == nil || !v.Exists {
		return vault.View{}, errors.New("missing")
	}
	v.Mounted, v.MountPoint = true, f.dirs[v.Path]
	return *v, nil
}
func (f *fakeVaults) Lock(_ context.Context, id string) error {
	if v := f.views[id]; v != nil {
		v.Mounted, v.MountPoint = false, ""
	}
	return nil
}
func (f *fakeVaults) Get(id string) (vault.View, error) {
	if v := f.views[id]; v != nil {
		return *v, nil
	}
	return vault.View{}, errors.New("vault not found")
}
func (f *fakeVaults) List() []vault.View {
	var out []vault.View
	for _, v := range f.views {
		out = append(out, *v)
	}
	return out
}
func (f *fakeVaults) Forget(id string) error { delete(f.views, id); return nil }
func (f *fakeVaults) Rename(id, name string) error {
	if v := f.views[id]; v != nil {
		v.Name = name
	}
	return nil
}
func (f *fakeVaults) Destroy(_ context.Context, id string) (string, error) {
	delete(f.views, id)
	return f.left, nil
}
func (f *fakeVaults) MoveFile(id, path string) error {
	v := f.views[id]
	f.dirs[path] = f.dirs[v.Path]
	v.Path = path
	return nil
}
func (f *fakeVaults) OpenFile(ctx context.Context, path, _ string, _ int, _ bool) (vault.OpenResult, error) {
	id := "v" + newID()
	f.views[id] = &vault.View{Vault: vault.Vault{ID: id, Name: baseName(path), Path: path}, Exists: true}
	v, err := f.Unlock(ctx, id, "")
	return vault.OpenResult{Vault: &v}, err
}

func newComputer(t *testing.T) (*Manager, *fakeVaults) {
	t.Helper()
	f := &fakeVaults{views: map[string]*vault.View{}, dirs: map[string]string{}}
	m := NewManager(f)
	m.Store = &Store{path: filepath.Join(t.TempDir(), "machines.json")}
	return m, f
}

func machineFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, diskName), []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func add(t *testing.T, m *Manager, f *fakeVaults, path, drive string, vm VM) VM {
	t.Helper()
	f.dirs[path] = drive
	f.views[vm.VaultID] = &vault.View{Vault: vault.Vault{ID: vm.VaultID, Path: path, Name: "VM " + vm.Name}, Exists: true, Mounted: true, MountPoint: drive}
	if err := m.commit(&vm); err != nil {
		t.Fatal(err)
	}
	return vm
}

func TestDeleteWithoutBoard(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m, f := newComputer(t)
	f.left = "its keyfile stays on ESP32-S3 · CD5584, which is not connected"
	vm := add(t, m, f, "/a/Gone.vm32", machineFile(t), VM{ID: "aabbcc0033", Name: "Gone", VaultID: "v1"})
	left, err := m.Delete(context.Background(), vm.ID, true)
	if err != nil || left != f.left || len(m.Store.All()) != 0 {
		t.Fatalf("%q %v", left, err)
	}
	vm = add(t, m, f, "/a/Lost.vm32", machineFile(t), VM{ID: "aabbcc0044", Name: "Lost", VaultID: "v2"})
	delete(f.views, "v2")
	if _, err := m.Delete(context.Background(), vm.ID, true); err != nil || len(m.Store.All()) != 0 {
		t.Fatalf("a machine without its drive entry must go too: %v", err)
	}
	vm = add(t, m, f, "/a/Keep.vm32", machineFile(t), VM{ID: "aabbcc0055", Name: "Keep", VaultID: "v3"})
	if _, err := m.Delete(context.Background(), vm.ID, false); err != nil || len(f.views) != 0 {
		t.Fatalf("keeping the file must take it off the list: %v %v", err, f.views)
	}
}

func TestFitOtherHosts(t *testing.T) {
	none := func(string) bool { return false }
	windows := Host{OS: "windows", Info: Info{Installed: true, HostArch: "x86_64", Arches: []string{"x86_64", "aarch64"}}, CPUs: 4, MemoryMB: 8192, Screen: true, Interface: none}
	vm := VM{Arch: "aarch64", CPUs: 10, MemoryMB: 16384, Network: "bridged", Bridge: "en0", GPU: "virtio-gl"}
	got, notes := windows.fit(vm)
	want := VM{Arch: "aarch64", CPUs: 4, MemoryMB: 6144, Network: "nat", GPU: "virtio"}
	if !reflect.DeepEqual(got, want) || len(notes) != 5 {
		t.Fatalf("%+v\n%q", got, notes)
	}
	server := Host{OS: "linux", Info: Info{Installed: true, HostArch: "x86_64", Arches: []string{"x86_64"}}, CPUs: 16, MemoryMB: 65536, Interface: func(n string) bool { return n == "br0" }, PCI: map[string]bool{"0000:01:00.0": true}}
	got, notes = server.fit(VM{Arch: "x86_64", CPUs: 2, MemoryMB: 4096, Network: "bridged", GPU: "std"})
	if got.Network != "bridged" || got.GPU != "none" || len(notes) != 1 {
		t.Fatalf("%+v %q", got, notes)
	}
	got, _ = server.fit(VM{Arch: "x86_64", CPUs: 2, MemoryMB: 4096, GPU: "passthrough", PCI: []string{"0000:01:00.0"}})
	if got.GPU != "passthrough" {
		t.Fatalf("%+v", got)
	}
	_, notes = server.fit(VM{Arch: "aarch64", CPUs: 2, MemoryMB: 4096, GPU: "none"})
	if len(notes) != 1 || !strings.Contains(notes[0], "qemu-system-aarch64") {
		t.Fatalf("%q", notes)
	}
}

func TestVarsPerFirmware(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	big := uefi{Code: "x", VarsSize: 540672}
	if p := prepareVars(dir, "x86_64", big); filepath.Base(p) != "vars.fd" || fileSize(p) != 540672 {
		t.Fatal(p)
	}
	if p := varsFile(dir, 131072); filepath.Base(p) != "vars-128k.fd" {
		t.Fatal(p)
	}
	if p := prepareVars(dir, "aarch64", uefi{Code: "x", VarsSize: armFlash}); filepath.Base(p) != "vars-65536k.fd" || fileSize(p) != armFlash {
		t.Fatal(p)
	}
	if p := prepareVars(dir, "x86_64", big); filepath.Base(p) != "vars.fd" {
		t.Fatal("the first variable store was replaced")
	}
	if x86VarsSize(3653632) != 540672 || x86VarsSize(1966080) != 131072 {
		t.Fatal("wrong variable store sizes")
	}
}

func TestWindowsOnArmScreen(t *testing.T) {
	if !Detect().has("aarch64") {
		t.Skip("qemu-system-aarch64 is not installed")
	}
	for gpu, want := range map[string]string{"std": "ramfb", "virtio": "ramfb", "vga": "VGA"} {
		l, err := BuildLaunch(VM{Name: "w", OS: "windows", Arch: "aarch64", GPU: gpu}, Paths{Disk: "/a,b/d.qcow2", ISO: "/w.iso", Unattend: "/u"}, 0, false, "")
		if err != nil {
			t.Fatal(err)
		}
		line := strings.Join(l.Args, " ")
		if !strings.Contains(line, "-device "+want) || strings.Contains(line, "virtio-gpu") || !strings.Contains(line, "file=/a,,b/d.qcow2") {
			t.Errorf("%s: %s", gpu, line)
		}
		if !strings.Contains(line, "drive=unattend,removable=on") {
			t.Errorf("Windows Setup only reads its answer file from a removable stick: %s", line)
		}
		if !strings.Contains(line, "-device virtio-net-pci,") {
			t.Errorf("only virtio has a network driver for Windows on ARM: %s", line)
		}
		if !strings.Contains(line, "serial=espvault0,bootindex=0") || !strings.Contains(line, "drive=cd0,bootindex=1") {
			t.Errorf("an installed disk must start before the disc: %s", line)
		}
	}
}

func TestQEMUAcceptsEveryLaunch(t *testing.T) {
	info := Detect()
	if !info.Installed {
		t.Skip("QEMU is not installed")
	}
	dir := t.TempDir()
	disc := filepath.Join(dir, "disc, 1.iso")
	stick := filepath.Join(dir, "stick")
	if err := os.WriteFile(disc, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stick, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, arch := range info.Arches {
		for _, system := range []string{"linux", "windows"} {
			for _, first := range []bool{true, false} {
				arch, system, first := arch, system, first
				t.Run(fmt.Sprintf("%s-%s-disc-first-%v", arch, system, first), func(t *testing.T) {
					t.Parallel()
					fw, err := findUEFI(arch)
					if err != nil {
						t.Skip(err)
					}
					own := t.TempDir()
					disk := filepath.Join(own, "disk.qcow2")
					if _, err := runTool(context.Background(), "qemu-img", "create", "-q", "-f", "qcow2", disk, "1G"); err != nil {
						t.Fatal(err)
					}
					paths := Paths{Disk: disk, ISO: disc, Vars: prepareVars(own, arch, fw), UEFI: fw, DiscFirst: first}
					if system == "windows" && first {
						paths.Unattend = stick
					}
					l, err := BuildLaunch(VM{Name: "try, me", OS: system, Arch: arch, CPUs: 2, MemoryMB: 512, Network: "nat", GPU: "std"}, paths, 0, false, "")
					if err != nil {
						t.Fatal(err)
					}
					for i := range l.Args[1:] {
						if l.Args[i] == "-display" {
							l.Args[i+1] = "none"
						}
					}
					ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					defer cancel()
					out, err := exec.CommandContext(ctx, l.Binary, append(l.Args, "-S")...).CombinedOutput()
					if ctx.Err() == nil {
						t.Fatalf("QEMU stopped by itself: %v\n%s\n%q", err, out, l.Args)
					}
				})
			}
		}
	}
}

func TestKeysStopWhenTheDiscLoads(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var read, presses atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprintln(c, `{"QMP": {"version": {}, "capabilities": []}}`)
			for in := bufio.NewScanner(c); in.Scan(); {
				var q struct {
					ID int64 `json:"id"`
				}
				_ = json.Unmarshal(in.Bytes(), &q)
				fmt.Fprintln(c, `{"event": "RTC_CHANGE", "data": {}}`)
				switch {
				case strings.Contains(in.Text(), "query-blockstats"):
					fmt.Fprintf(c, `{"return": [{"device": "disk0", "stats": {"rd_bytes": 99999999}}, {"device": "cd0", "stats": {"rd_bytes": %d}}], "id": %d}`+"\n", read.Load(), q.ID)
				case strings.Contains(in.Text(), "send-key"):
					presses.Add(1)
					fmt.Fprintf(c, `{"return": {}, "id": %d}`+"\n", q.ID)
				default:
					fmt.Fprintf(c, `{"return": {}, "id": %d}`+"\n", q.ID)
				}
			}
			_ = c.Close()
		}
	}()
	stopped := make(chan struct{})
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { pressAnyKey(newMonitor(c, c, nil), make(chan struct{})); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stopped before the disc was read")
	case <-time.After(1500 * time.Millisecond):
	}
	if presses.Load() == 0 {
		t.Fatal("no key was pressed")
	}
	read.Store(discLoading + 1)
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("still pressing keys while the disc loads")
	}
}

func TestWindowsStick(t *testing.T) {
	arm := VM{OS: "windows", Arch: "aarch64", Bypass: true, Network: "nat"}
	intel := VM{OS: "windows", Arch: "x86_64", Bypass: true}
	linux, strict, strictIntel, alone := arm, arm, intel, arm
	linux.OS, strict.Bypass, strictIntel.Bypass, alone.Network = "linux", false, false, "none"
	for name, c := range map[string]struct {
		vm                              VM
		first                           bool
		answer, checks, driver, offline bool
	}{
		"arm, installing":   {arm, true, true, true, true, false},
		"arm, installed":    {arm, false, false, false, true, false},
		"arm, no bypass":    {strict, true, true, false, true, false},
		"arm, no network":   {alone, true, true, true, true, true},
		"intel, installing": {intel, true, true, true, false, false},
		"intel, installed":  {intel, false, false, false, false, false},
		"intel, no bypass":  {strictIntel, true, false, false, false, false},
		"linux":             {linux, true, false, false, false, false},
	} {
		files, err := windowsStick(c.vm, c.first)
		if err != nil {
			t.Fatal(err)
		}
		answer := string(files["autounattend.xml"])
		if (answer != "") != c.answer || strings.Contains(answer, "BypassTPMCheck") != c.checks || strings.Contains(answer, "HideWirelessSetupInOOBE") != c.offline || strings.Contains(answer, "ARCH") {
			t.Errorf("%s: %s", name, answer)
		}
		if (files["netkvm/netkvm.sys"] != nil) != c.driver || (files["Internet.cmd"] != nil) != c.driver || strings.Contains(answer, "pnputil") != (c.driver && c.answer) {
			t.Errorf("%s: driver files are wrong", name)
		}
		if answer != "" && xml.Unmarshal([]byte(answer), new(struct{ XMLName xml.Name })) != nil {
			t.Errorf("%s: broken XML", name)
		}
		for _, line := range regexp.MustCompile(`<Path>(.*)</Path>`).FindAllStringSubmatch(answer, -1) {
			if n := len(html.UnescapeString(line[1])); n > 259 {
				t.Errorf("%s: Windows allows 259 characters, not %d", name, n)
			}
		}
	}
}

func TestNetworkDriverMatchesItsSignature(t *testing.T) {
	read := func(name string) []byte {
		b, err := netkvm.ReadFile(netkvmDir + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	catalog := read("netkvm.cat")
	inf := sha256.Sum256(read("netkvm.inf"))
	if !bytes.Contains(catalog, inf[:]) {
		t.Error("netkvm.inf is not the file Microsoft signed")
	}
	for _, name := range []string{"netkvm.sys", "netkvmp.exe"} {
		b := read(name)
		head := int(binary.LittleEndian.Uint32(b[60:])) + 24
		sum, dir := head+64, head+112+32
		signature := int(binary.LittleEndian.Uint32(b[dir:]))
		h := sha256.New()
		h.Write(b[:sum])
		h.Write(b[sum+4 : dir])
		h.Write(b[dir+8 : signature])
		if !bytes.Contains(catalog, h.Sum(nil)) {
			t.Errorf("%s is not the file Microsoft signed", name)
		}
	}
	if !bytes.Contains(read("LICENSE.txt"), []byte("Redistributions in binary form")) {
		t.Error("the license of the driver is missing")
	}
}

func TestProcessorTypeStays(t *testing.T) {
	m, f := newComputer(t)
	for i, seeded := range []bool{false, true} {
		id := fmt.Sprintf("aabbcc006%d", i)
		vm := add(t, m, f, "/a/"+id+".vm32", machineFile(t), VM{ID: id, Name: id, VaultID: id, OS: "linux", Arch: "aarch64", Auto: true, Seeded: seeded, Network: "nat", GPU: "std"})
		vm.Arch = "x86_64"
		if err := m.Update(vm); err == nil {
			t.Fatalf("seeded %v: its drive has a system for ARM", seeded)
		}
		vm.Arch, vm.CPUs = "aarch64", 3
		if err := m.Update(vm); err != nil {
			t.Fatal(err)
		}
		if got, _ := m.Store.Get(id); got.Arch != "aarch64" || got.CPUs != 3 {
			t.Fatalf("%+v", got)
		}
	}
	// With a disc of your own nothing is on the drive that must fit.
	vm := add(t, m, f, "/a/Disc.vm32", machineFile(t), VM{ID: "aabbcc0070", Name: "Disc", VaultID: "v9", OS: "linux", Arch: "aarch64", Network: "nat", GPU: "std"})
	vm.Arch = "x86_64"
	if err := m.Update(vm); err != nil {
		t.Fatal(err)
	}
}

func TestNothingToStart(t *testing.T) {
	log := filepath.Join(t.TempDir(), "serial.log")
	write := func(text string) {
		if err := os.WriteFile(log, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("BdsDxe: starting Boot0002 \"UEFI Misc Device\" from PciRoot(0x0)/Pci(0x2,0x0)\r\n")
	p := &proc{done: make(chan struct{}), since: time.Now(), setup: true, serial: log}
	defer close(p.done)
	go watchSetup(p, func() { t.Error("it is not ready") })
	time.Sleep(2500 * time.Millisecond)
	if s := p.stall(); s != "" {
		t.Fatalf("still starting, but: %q", s)
	}
	write("BdsDxe: failed to load Boot0002 \"UEFI Misc Device\" from PciRoot(0x0)/Pci(0x2,0x0): Not Found\r\nBdsDxe: No bootable option or device was found.\r\nBdsDxe: Press any key to enter the Boot Manager Menu.\r\n")
	time.Sleep(2500 * time.Millisecond)
	if s := p.stall(); s != noSystem {
		t.Fatalf("%q", s)
	}
}
