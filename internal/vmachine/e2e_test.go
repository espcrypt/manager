package vmachine

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
)

type fakeBoard struct {
	serial  string
	objects []*espcrypt.DataObject
	data    map[int][]byte
	next    int
}

func newBoard(serial string, first int) *fakeBoard {
	return &fakeBoard{serial: serial, data: map[int][]byte{}, next: first}
}
func (b *fakeBoard) PinVerified() bool { return true }
func (b *fakeBoard) Serial() string    { return b.serial }
func (b *fakeBoard) NewKeyfileBytes(n int) ([]byte, error) {
	k := make([]byte, n)
	_, err := rand.Read(k)
	return k, err
}
func (b *fakeBoard) ListDataObjects() ([]*espcrypt.DataObject, error) { return b.objects, nil }
func (b *fakeBoard) CreateDataObject(label, app string, private bool, data []byte) (int, error) {
	id := b.next
	b.next++
	b.objects = append(b.objects, &espcrypt.DataObject{ID: id, FID: fmt.Sprintf("EV%04X", id), Label: label, App: app, Private: private})
	b.data[id] = bytes.Clone(data)
	return id, nil
}
func (b *fakeBoard) ReadDataObject(id byte) ([]byte, error) {
	if d, ok := b.data[int(id)]; ok {
		return bytes.Clone(d), nil
	}
	return nil, errors.New("no such object")
}
func (b *fakeBoard) DeleteDataObject(id byte) error {
	for i, o := range b.objects {
		if o.ID == int(id) {
			b.objects = append(b.objects[:i], b.objects[i+1:]...)
			delete(b.data, int(id))
			return nil
		}
	}
	return errors.New("no such object")
}
func (b *fakeBoard) RenameDataObject(byte, string) error { return nil }

type computer struct {
	*Manager
	vaults *vault.Manager
	home   string
	board  *fakeBoard
}

func (c *computer) use(t *testing.T) { t.Setenv("HOME", c.home) }

func realComputer(t *testing.T, board *fakeBoard) *computer {
	t.Helper()
	apps, _ := filepath.Abs(filepath.Join(os.Getenv("VM_E2E_HOME"), "Applications"))
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(apps, filepath.Join(home, "Applications")); err != nil {
		t.Fatal(err)
	}
	c := &computer{home: home, board: board}
	c.use(t)
	c.vaults = vault.NewManager(func() (vault.KeyStore, error) {
		if c.board == nil {
			return nil, errors.New("no board")
		}
		return c.board, nil
	})
	c.Manager = NewManager(c.vaults)
	c.vaults.BeforeLock = c.StopForVault
	c.Log = func(level, format string, args ...any) { t.Logf(level+" "+format, args...) }
	t.Cleanup(func() {
		t.Setenv("HOME", c.home)
		for _, v := range c.vaults.List() {
			if v.Mounted {
				_ = c.vaults.ForceLock(context.Background(), v.ID)
			}
		}
	})
	return c
}

func e2e(t *testing.T) {
	t.Helper()
	if os.Getenv("VM_E2E") == "" || !Detect().Installed {
		t.Skip("set VM_E2E=1 to run with the real VeraCrypt and QEMU")
	}
	if os.Getenv("VM_E2E_HOME") == "" {
		t.Setenv("VM_E2E_HOME", os.Getenv("HOME"))
	}
}

func (c *computer) oldMachine(t *testing.T, name, fs, storage string) (VM, []byte) {
	t.Helper()
	ctx := context.Background()
	view, err := c.vaults.Create(ctx, vault.CreateRequest{Name: "VM " + name, Path: filepath.Join(c.home, "VM "+name+".hc32"), SizeMB: 260, Filesystem: fs})
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 24<<20)
	_, _ = rand.Read(raw)
	src := filepath.Join(t.TempDir(), "raw.img")
	_ = os.WriteFile(src, raw, 0o600)
	if out, err := exec.Command(Locate("qemu-img"), "convert", "-f", "raw", "-O", "qcow2", src, filepath.Join(view.MountPoint, diskName)).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	vm := VM{ID: newID(), Name: name, OS: "linux", Arch: hostArch(), VaultID: view.ID, DiskGB: 1, MemoryMB: 512, CPUs: 1, Network: "nat", GPU: "none", SSHPort: 50987,
		Storage: storage, Cipher: "fast", LockAfter: true, Created: "2026-01-01 00:00:00"}
	if err := c.Store.Save(vm); err != nil {
		t.Fatal(err)
	}
	if err := c.vaults.Lock(ctx, view.ID); err != nil {
		t.Fatal(err)
	}
	return vm, raw
}

func (c *computer) runOnce(t *testing.T, id string) {
	t.Helper()
	if err := c.Start(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	vm, _ := c.Store.Get(id)
	c.mu.Lock()
	p := c.running[vm.ID]
	c.mu.Unlock()
	if p == nil {
		t.Fatal("the machine is not running")
	}
	var err error
	for i := 0; i < 40; i++ {
		if err = qmpCommand(p.qmp, "query-status"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("QEMU does not answer: %v", err)
	}
	if err := c.Stop(id, true); err != nil {
		t.Fatal(err)
	}
	c.Wait(id)
	for i := 0; i < 100; i++ {
		if v, _ := c.vaults.Get(vm.VaultID); !v.Mounted {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the drive stayed open")
}

func (c *computer) file(t *testing.T, id string) string {
	t.Helper()
	vm, err := c.Store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.vaults.Get(vm.VaultID)
	if err != nil {
		t.Fatal(err)
	}
	return v.Path
}

func copyTo(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestE2ESwitch(t *testing.T) {
	e2e(t)
	board := newBoard("ESP32-S3 AABBCCDDEEFF", 1)
	_, _ = board.CreateDataObject("Vault: Other", "VeraCrypt", true, []byte("another keyfile of sixty-four bytes, that must not open the file"))
	first := realComputer(t, board)
	if !veracrypt.Detect().Installed {
		t.Skip("VeraCrypt is not installed")
	}
	vm, raw := first.oldMachine(t, "Work", "exFAT", "any")
	first.runOnce(t, vm.ID)
	path := first.file(t, vm.ID)
	if filepath.Base(path) != "Work.vm32" {
		t.Fatalf("the old file was not renamed: %s", path)
	}

	second := realComputer(t, board)
	moved := filepath.Join(second.home, "Work (1).vm32")
	copyTo(t, path, moved)
	r, err := second.OpenFile(context.Background(), moved, -1)
	if err != nil || r.Machine == nil {
		t.Fatalf("%+v %v", r, err)
	}
	if r.Machine.ID != vm.ID || r.Machine.Name != "Work" || r.Machine.SSHPort != 50987 {
		t.Fatalf("%+v", r.Machine)
	}
	second.runOnce(t, vm.ID)
	edit := *r.Machine
	edit.MemoryMB, edit.Name = 768, "Work 24"
	if err := second.Update(edit); err != nil {
		t.Fatal(err)
	}
	second.runOnce(t, vm.ID)

	first.use(t)
	copyTo(t, moved, path)
	first.runOnce(t, vm.ID)
	back, _ := first.Store.Get(vm.ID)
	if back.MemoryMB != 768 || back.Name != "Work 24" {
		t.Fatalf("the change of the other computer is missing: %+v", back)
	}
	view, err := first.vaults.Unlock(context.Background(), back.VaultID, "")
	if err != nil {
		t.Fatalf("after renaming: %v", err)
	}
	out := filepath.Join(t.TempDir(), "back.img")
	if b, err := exec.Command(Locate("qemu-img"), "convert", "-O", "raw", filepath.Join(view.MountPoint, diskName), out).CombinedOutput(); err != nil {
		t.Fatalf("%s", b)
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, raw) {
		t.Fatal("the disk changed on the way")
	}
	if err := first.vaults.Lock(context.Background(), back.VaultID); err != nil {
		t.Fatal(err)
	}

	first.board = newBoard("ESP32-S3 112233445566", 2)
	id, _ := first.board.CreateDataObject("GitHub token", "NOTE", true, []byte("keep me"))
	left, err := first.Delete(context.Background(), vm.ID, true)
	if err != nil || !strings.Contains(left, "not connected") {
		t.Fatalf("delete without its board: %q %v", left, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the file is still there")
	}
	if len(board.objects) != 2 || len(first.board.objects) != 1 || first.board.data[id] == nil {
		t.Fatal("something on a board was deleted")
	}
	second.use(t)
	if left, err = second.Delete(context.Background(), vm.ID, true); err != nil || left != "" || len(board.objects) != 1 {
		t.Fatalf("delete with its board: %q %v", left, err)
	}
}

func TestE2EPortable(t *testing.T) {
	e2e(t)
	board := newBoard("ESP32-S3 AABBCCDDEEFF", 1)
	c := realComputer(t, board)
	if !veracrypt.Detect().Installed {
		t.Skip("VeraCrypt is not installed")
	}
	vm, _ := c.oldMachine(t, "Local", DriveFilesystems("local")[0], "local")
	c.runOnce(t, vm.ID)
	old := c.file(t, vm.ID)
	next, err := c.MakePortable(context.Background(), vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	path := c.file(t, vm.ID)
	if path == old || next.Storage != "any" || len(board.objects) != 1 {
		t.Fatalf("%s %+v %d", path, next, len(board.objects))
	}
	c.runOnce(t, vm.ID)
	other := realComputer(t, board)
	r, err := other.OpenFile(context.Background(), path, -1)
	if err != nil || r.Machine.Name != "Local" {
		t.Fatalf("%+v %v", r, err)
	}
	view, _ := other.vaults.Get(r.Machine.VaultID)
	if out, _ := exec.Command("mount").Output(); !strings.Contains(string(out), view.MountPoint) {
		t.Fatalf("not mounted: %s", view.MountPoint)
	}
	if err := other.vaults.Lock(context.Background(), view.ID); err != nil {
		t.Fatal(err)
	}
	c.use(t)
	left, err := c.Delete(context.Background(), vm.ID, true)
	if err != nil || !strings.Contains(left, "uses it too") || len(board.objects) != 1 {
		t.Fatalf("the old drive lost its keyfile: %q %v", left, err)
	}
}
