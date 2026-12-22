package vmachine

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"espcrypt/internal/server"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
)

func (s *station) withVeraCrypt(t *testing.T) {
	t.Helper()
	apps, _ := filepath.Abs(filepath.Join(os.Getenv("VM_E2E_HOME"), "Applications"))
	if err := os.Symlink(apps, filepath.Join(s.home, "Applications")); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	vaults := s.Local.Vaults.(*vault.Manager)
	t.Cleanup(func() {
		t.Setenv("HOME", s.home)
		for _, v := range vaults.List() {
			if v.Mounted {
				_ = vaults.ForceLock(context.Background(), v.ID)
			}
		}
	})
}

func readDisk(t *testing.T, s *station, vm VM, size int) []byte {
	t.Helper()
	ctx := context.Background()
	vaults := s.Local.Vaults.(*vault.Manager)
	view, err := vaults.Unlock(ctx, vm.VaultID, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vaults.Lock(ctx, view.ID) }()
	out := filepath.Join(t.TempDir(), "back.raw")
	if b, err := exec.Command(Locate("qemu-img"), "convert", "-O", "raw", inDrive(view.MountPoint, diskName), out).CombinedOutput(); err != nil {
		t.Fatalf("%s", b)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data[:size]
}

func TestServerMove(t *testing.T) {
	e2e(t)
	if !veracrypt.Detect().Installed {
		t.Skip("VeraCrypt is not installed")
	}
	f := testField(t)
	ctx := context.Background()
	one, two := f.one, f.two
	one.use(t)
	one.withVeraCrypt(t)
	vaults := one.Local.Vaults.(*vault.Manager)
	view, err := vaults.Create(ctx, vault.CreateRequest{Name: "VM Mover", Path: filepath.Join(one.home, "VM Mover.hc32"), SizeMB: 260, Filesystem: DriveFilesystems("any")[0]})
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 24<<20)
	_, _ = rand.Read(raw)
	src := filepath.Join(t.TempDir(), "raw.img")
	_ = os.WriteFile(src, raw, 0o600)
	if out, err := exec.Command(Locate("qemu-img"), "convert", "-f", "raw", "-O", "qcow2", src, inDrive(view.MountPoint, diskName)).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	vm := VM{ID: newID(), Name: "Mover", OS: "linux", Arch: hostArch(), VaultID: view.ID, DiskGB: 1, MemoryMB: 512, CPUs: 1, Network: "nat", GPU: "none",
		Storage: "any", Cipher: "fast", LockAfter: true, Created: "2026-01-01 00:00:00"}
	if err := one.Local.Store.Save(vm); err != nil {
		t.Fatal(err)
	}
	if err := vaults.Lock(ctx, view.ID); err != nil {
		t.Fatal(err)
	}
	objects := one.board.Objects()

	moved, err := one.MoveToServer(ctx, vm.ID, f.id, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := one.Local.Store.Get(vm.ID); err == nil {
		t.Fatal("the machine is still on this computer")
	}
	if _, err := os.Stat(view.Path); !os.IsNotExist(err) {
		t.Fatalf("the old drive is still there: %v", err)
	}
	if n := one.board.Objects(); n != objects-1 {
		t.Fatalf("the old keyfile stayed on the espvault: %d objects, was %d", n, objects)
	}
	if m := two.machine(t, f.id, moved.ID); m.Name != "Mover" || m.Owner != nil || m.DiskGB != 1 {
		t.Fatalf("the other computer sees %+v", m)
	}

	one.use(t)
	back, err := one.MoveToLocal(ctx, f.id, moved.ID, one.home, "any", false)
	if err != nil {
		t.Fatal(err)
	}
	list, err := one.List(ctx, f.id)
	if err != nil || len(list) != 0 {
		t.Fatalf("still on the server: %d %v", len(list), err)
	}
	if got := readDisk(t, one, back, len(raw)); !bytes.Equal(got, raw) {
		t.Fatal("the disk changed on its way to the server and back")
	}
	if _, err := one.Local.Store.Get(back.ID); err != nil {
		t.Fatal(err)
	}
}

func (s *station) drives(t *testing.T) *server.Drives {
	t.Helper()
	vaults := s.Local.Vaults.(*vault.Manager)
	d := &server.Drives{Servers: s.Servers, Vaults: vaults}
	vaults.AfterLock = d.AfterLock
	return d
}

func TestServerDrives(t *testing.T) {
	e2e(t)
	if !veracrypt.Detect().Installed {
		t.Skip("VeraCrypt is not installed")
	}
	f := testField(t)
	ctx := context.Background()
	one := f.one
	two := newStation(t, "pc-two", one.board)
	one.use(t)
	one.withVeraCrypt(t)
	d1 := one.drives(t)
	id, err := d1.Create(ctx, f.id, vault.CreateRequest{Name: "Team", SizeMB: 40, Filesystem: DriveFilesystems("any")[0]})
	if err != nil {
		t.Fatal(err)
	}
	if len(one.Local.Vaults.(*vault.Manager).List()) != 0 {
		t.Fatal("the new vault stayed on this computer")
	}
	seen, err := func() (string, error) {
		rec, conn, err := one.Servers.Open(f.id)
		if err != nil {
			return "", err
		}
		return conn.Run(ctx, "find "+server.Quote(rec.Path(server.Containers, id))+" -type f -exec cat {} + | grep -a -c -E 'Team|exFAT|EXFAT|NO NAME' ; true", nil)
	}()
	if err != nil || strings.TrimSpace(seen) != "0" {
		t.Fatalf("the server can read something: %q %v", seen, err)
	}

	view, err := d1.Open(ctx, f.id, id, false, "")
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("written on pc-one")
	if err := os.WriteFile(filepath.Join(view.MountPoint, "note.txt"), secret, 0o600); err != nil {
		t.Fatal(err)
	}
	two.use(t)
	two.withVeraCrypt(t)
	d2 := two.drives(t)
	var busy *server.BusyError
	if _, err := d2.Open(ctx, f.id, id, false, ""); !errors.As(err, &busy) || busy.Owner.PC != "pc-one" {
		t.Fatalf("the second computer was not refused: %v", err)
	}
	one.use(t)
	if err := one.Local.Vaults.(*vault.Manager).Lock(ctx, view.ID); err != nil {
		t.Fatal(err)
	}

	two.use(t)
	list, err := d2.List(ctx, f.id)
	if err != nil || len(list) != 1 || list[0].Owner != nil {
		t.Fatalf("%+v %v", list, err)
	}
	other, err := d2.Open(ctx, f.id, id, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(other.MountPoint, "note.txt")); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("the change did not reach the second computer: %q %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(other.MountPoint, "two.txt"), []byte("pc-two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := two.Local.Vaults.(*vault.Manager).Lock(ctx, other.ID); err != nil {
		t.Fatal(err)
	}

	one.use(t)
	file := filepath.Join(one.home, "Team.hc32")
	local, err := d1.MoveToComputer(ctx, f.id, id, file, false)
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := d1.List(ctx, f.id); len(list) != 0 {
		t.Fatalf("the server still has %d", len(list))
	}
	vaults := one.Local.Vaults.(*vault.Manager)
	opened, err := vaults.Unlock(ctx, local.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(opened.MountPoint, "two.txt")); string(got) != "pc-two" {
		t.Fatalf("lost on the way home: %q", got)
	}
	again, err := d1.MoveToServer(ctx, local.ID, f.id, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("the file stayed on this computer")
	}
	keys := one.board.Objects()
	left, err := d1.Delete(ctx, f.id, again, false)
	if err != nil || left != "" || one.board.Objects() != keys-1 {
		t.Fatalf("delete: %q %v, %d objects (was %d)", left, err, one.board.Objects(), keys)
	}
}
