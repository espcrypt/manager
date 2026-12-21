package vmachine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"espcrypt/internal/vault"
)

type stubVaults struct{ dir string }

func (s stubVaults) Create(context.Context, vault.CreateRequest) (vault.View, error) {
	return vault.View{}, nil
}
func (s stubVaults) Unlock(context.Context, string, string) (vault.View, error) { return s.view(), nil }
func (s stubVaults) List() []vault.View                                         { return nil }
func (s stubVaults) Lock(context.Context, string) error                         { return nil }
func (s stubVaults) Get(string) (vault.View, error)                             { return s.view(), nil }
func (s stubVaults) Forget(string) error                                        { return nil }
func (s stubVaults) Rename(string, string) error                                { return nil }
func (s stubVaults) Destroy(context.Context, string) (string, error)            { return "", nil }
func (s stubVaults) MoveFile(string, string) error                              { return nil }
func (s stubVaults) OpenFile(context.Context, string, string, int, bool) (vault.OpenResult, error) {
	return vault.OpenResult{}, nil
}
func (s stubVaults) view() vault.View {
	return vault.View{Mounted: true, MountPoint: s.dir, Exists: true}
}

func TestStopForce(t *testing.T) {
	info := Detect()
	if !info.Installed {
		t.Skip()
	}
	dir := t.TempDir()
	if out, err := exec.Command(Locate("qemu-img"), "create", "-f", "qcow2", filepath.Join(dir, "disk.qcow2"), "1G").CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	t.Setenv("HOME", dir)
	m := NewManager(stubVaults{dir: dir})
	m.Store = &Store{path: filepath.Join(dir, "machines.json")}
	vm := VM{ID: "t1", Name: "t1", ISO: os.Getenv("VM_TEST_ISO"), OS: "windows", Arch: info.HostArch, VaultID: "v", MemoryMB: 1024, CPUs: 2, Network: "nat", GPU: "none"}
	if err := m.Store.Save(vm); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), "t1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	_ = m.Stop("t1", false)
	time.Sleep(2 * time.Second)
	m.mu.Lock()
	_, still := m.running["t1"]
	m.mu.Unlock()
	if !still {
		t.Log("graceful stop worked on an empty disk")
	}
	start := time.Now()
	if err := m.Stop("t1", true); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		m.mu.Lock()
		_, still = m.running["t1"]
		m.mu.Unlock()
		if !still {
			t.Logf("force stop took %v", time.Since(start))
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("force stop did not end the machine")
	_ = os.Remove
}
