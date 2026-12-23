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

func TestSwitchComputers(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	drive := machineFile(t)
	mac, macVaults := newComputer(t)
	pc, pcVaults := newComputer(t)
	vm := add(t, mac, macVaults, "/mac/Work.vm32", drive, VM{ID: "aabbcc0011", Name: "Work", OS: "linux", Distro: "ubuntu", Arch: "aarch64", VaultID: "m1", DiskGB: 20,
		MemoryMB: 4096, CPUs: 4, Network: "bridged", Bridge: "en7", GPU: "virtio", ISO: "/mac/only.iso", SSHPort: 50222, User: "me", Password: "p'w", LockAfter: true, Storage: "any", Cipher: "fast", Created: "2026-01-01"})

	pcVaults.dirs["/pc/Work.vm32"] = drive
	r, err := pc.OpenFile(context.Background(), "/pc/Work.vm32", -1)
	if err != nil || r.Machine == nil || !r.Added {
		t.Fatalf("open on the second computer: %+v %v", r, err)
	}
	got := *r.Machine
	if got.ID != vm.ID || got.Name != "Work" || got.MemoryMB != 4096 || got.User != "me" || got.Password != "p'w" || got.Network != "bridged" {
		t.Fatalf("settings did not come along: %+v", got)
	}
	if got.ISO != "" || got.Bridge != "" {
		t.Fatalf("settings of the other computer leaked in: %+v", got)
	}
	again, err := pc.OpenFile(context.Background(), "/pc/Work.vm32", -1)
	if err != nil || again.Added || again.Machine.ID != vm.ID || len(pc.Store.All()) != 1 {
		t.Fatalf("opening twice: %+v %v", again, err)
	}

	_ = pcVaults.Lock(context.Background(), got.VaultID)
	edit := got
	edit.MemoryMB, edit.Name = 8192, "Work new"
	if err := pc.Update(edit); err != nil {
		t.Fatal(err)
	}
	if f, _ := readConfig(drive); f.Machine.MemoryMB != 4096 {
		t.Fatal("a locked drive was written")
	}
	view, _ := pcVaults.Unlock(context.Background(), got.VaultID, "")
	cur, _ := pc.Store.Get(got.ID)
	if _, err := pc.sync(cur, view); err != nil {
		t.Fatal(err)
	}
	f, err := readConfig(drive)
	if err != nil || f.Machine.MemoryMB != 8192 || f.Machine.Name != "Work new" {
		t.Fatalf("the edit did not reach the file: %+v %v", f, err)
	}

	back, _ := mac.Store.Get(vm.ID)
	macView, _ := macVaults.Get("m1")
	back, err = mac.sync(back, macView)
	if err != nil || back.MemoryMB != 8192 || back.Name != "Work new" || back.Bridge != "en7" || back.SSHPort != 50222 {
		t.Fatalf("the first computer did not take over the edit: %+v %v", back, err)
	}
}

func TestOpenMovedAndCopied(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	drive := machineFile(t)
	m, f := newComputer(t)
	vm := add(t, m, f, "/a/Box.vm32", drive, VM{ID: "aabbcc0022", Name: "Box", OS: "linux", Arch: "aarch64", VaultID: "v1", MemoryMB: 1024, CPUs: 1, Storage: "any", LockAfter: true})
	f.views["v1"].Exists = false
	f.dirs["/b/Box.vm32"] = drive
	r, err := m.OpenFile(context.Background(), "/b/Box.vm32", -1)
	if err != nil || r.Machine.ID != vm.ID || len(m.Store.All()) != 1 || len(f.views) != 1 {
		t.Fatalf("a moved file must stay the same machine: %+v %v", r.Machine, err)
	}

	copyDir := machineFile(t)
	data, _ := os.ReadFile(filepath.Join(drive, configName))
	_ = os.WriteFile(filepath.Join(copyDir, configName), data, 0o600)
	f.dirs["/c/Box.vm32"] = copyDir
	r, err = m.OpenFile(context.Background(), "/c/Box.vm32", -1)
	if err != nil || r.Machine.ID == vm.ID || r.Machine.Name != "Box 2" || len(m.Store.All()) != 2 {
		t.Fatalf("a copy must become a second machine: %+v %v", r.Machine, err)
	}
	if c, _ := readConfig(copyDir); c.Machine.ID != r.Machine.ID {
		t.Fatal("the copy kept the old identity in its file")
	}
}

func TestOpenRefuses(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	m, f := newComputer(t)
	cases := map[string]struct{ config, want string }{
		"plain":   {"", "still misses its settings"},
		"newer":   {`{"format":"vm32","version":99}`, "newer espcrypt"},
		"damaged": {`{"format":`, "damaged"},
	}
	for name, c := range cases {
		dir := machineFile(t)
		if c.config != "" {
			_ = os.WriteFile(filepath.Join(dir, configName), []byte(c.config), 0o600)
		}
		path := "/x/" + name + Ext
		f.dirs[path] = dir
		if _, err := m.OpenFile(context.Background(), path, -1); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(f.views) != 0 || len(m.Store.All()) != 0 {
		t.Fatal("a refused file stayed in the list")
	}
}

func TestHostileConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	drive := machineFile(t)
	_ = os.WriteFile(filepath.Join(drive, configName), []byte(`{"format":"vm32","version":1,"rev":1,"machine":{"id":"../../evil","name":"a,readonly=off\n","os":"linux","arch":"../bin/sh",
		"network":"user,smb=/","gpu":"x","memoryMb":-5,"cpus":999999,"disc":"../../../etc/passwd","distro":"../x","user":"a\nb","sshPort":80,"storage":"zz"}}`), 0o600)
	m, f := newComputer(t)
	f.dirs["/x/e.vm32"] = drive
	r, err := m.OpenFile(context.Background(), "/x/e.vm32", -1)
	if err != nil {
		t.Fatal(err)
	}
	vm := *r.Machine
	if !idRe.MatchString(vm.ID) || strings.ContainsAny(vm.Name, ",=\n/") || vm.Arch != "x86_64" || vm.Network != "nat" || vm.GPU != "std" || vm.MemoryMB != 512 || vm.CPUs != 256 ||
		vm.ISO != "" || vm.Distro != "" || strings.Contains(vm.User, "\n") || vm.SSHPort < 1024 || vm.Storage != "any" {
		t.Fatalf("%+v", vm)
	}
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
