package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"espcrypt/internal/espcrypt"
)

type testBoard struct {
	serial  string
	locked  bool
	objects []*espcrypt.DataObject
}

func (b *testBoard) PinVerified() bool                                { return !b.locked }
func (b *testBoard) Serial() string                                   { return b.serial }
func (b *testBoard) NewKeyfileBytes(n int) ([]byte, error)            { return bytes.Repeat([]byte{7}, n), nil }
func (b *testBoard) ListDataObjects() ([]*espcrypt.DataObject, error) { return b.objects, nil }
func (b *testBoard) ReadDataObject(int) ([]byte, error)               { return []byte("key"), nil }
func (b *testBoard) RenameDataObject(int, string) error               { return nil }
func (b *testBoard) CreateDataObject(label, app string, private bool, _ []byte) (int, error) {
	id := len(b.objects) + 1
	b.objects = append(b.objects, &espcrypt.DataObject{ID: id, FID: fmt.Sprintf("EV%04X", id), Label: label, App: app, Private: private})
	return id, nil
}
func (b *testBoard) DeleteDataObject(id int) error {
	for i, o := range b.objects {
		if o.ID == int(id) {
			b.objects = append(b.objects[:i], b.objects[i+1:]...)
			return nil
		}
	}
	return errors.New("no such object")
}
func (b *testBoard) labels() string {
	var out []string
	for _, o := range b.objects {
		out = append(out, o.Label)
	}
	return strings.Join(out, "|")
}

func board(serial string, labels ...string) *testBoard {
	b := &testBoard{serial: serial}
	for _, l := range labels {
		_, _ = b.CreateDataObject(l, "", true, nil)
	}
	return b
}

func newTestManager(t *testing.T, b *testBoard) (*Manager, string) {
	t.Helper()
	home := t.TempDir()
	for _, k := range []string{"HOME", "APPDATA", "XDG_CONFIG_HOME"} {
		t.Setenv(k, home)
	}
	return NewManager(func() (KeyStore, error) {
		if b == nil {
			return nil, errors.New(ErrDeviceMissing)
		}
		return b, nil
	}), home
}

func container(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("encrypted"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKeyfilesForFindsCopies(t *testing.T) {
	first, second := board("A", "Vault: Photos", "Vault: Work"), board("B", "Vault: VM Work", "Vault: Work")
	_, _ = second.CreateDataObject("Photos", "TOTP", true, nil)
	boards := []KeyStore{first, second}
	for file, want := range map[string]int{
		"Photos.hc32": 1, "photos.hc32": 1, "Photos (1).hc32": 1, "Photos copy.hc32": 1, "Photos kopie.hc32": 1,
		"Work.hc32": 2, "Work.vm32": 3, "Work (2).vm32": 3, "Unknown.hc32": 0, "Phot.hc32": 0,
	} {
		found, _ := keyfilesFor(boards, filepath.Join("/x", file))
		if len(found) != want {
			t.Errorf("%s: %d keyfiles, want %d", file, len(found), want)
		}
	}
}

func TestRenameKeepsTheKeyfile(t *testing.T) {
	b := board("A", "Vault: Photos")
	m, dir := newTestManager(t, b)
	v := Vault{ID: "one", Name: "Photos", Path: container(t, dir, "Photos.hc32"), KeyfileID: 1, KeyfileFID: "EV0001", DeviceSerial: "A"}
	if err := m.save([]Vault{v}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Holiday", "Summer"} {
		if err := m.Rename("one", name); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := m.Find("one")
	if got.Name != "Summer" || got.keyLabel() != "Vault: Photos" {
		t.Fatalf("renamed to %q with key %q", got.Name, got.keyLabel())
	}
	if id, err := m.keyfileIDOn(b, got); err != nil || id != 1 {
		t.Fatalf("keyfile %d, %v", id, err)
	}
}

func TestFreshIDNeverTakesAnotherVault(t *testing.T) {
	m, dir := newTestManager(t, board("A"))
	path := filepath.Join(dir, "Photos.hc32")
	moved := Vault{ID: idFor(path), Name: "Photos", Path: filepath.Join(dir, "elsewhere", "Photos.hc32")}
	if err := m.save([]Vault{moved}); err != nil {
		t.Fatal(err)
	}
	id := m.freshID(path)
	if id == moved.ID {
		t.Fatal("a new vault got the ID of a moved one")
	}
	if m.freshID(path) != id || m.freshID(moved.Path) == "" {
		t.Fatal("the ID is not stable")
	}
}

func TestDestroyKeyfile(t *testing.T) {
	mine := Vault{ID: "one", Name: "Photos", KeyfileID: 1, KeyfileFID: "EV0001", DeviceSerial: "A"}
	shared := mine
	shared.ID, shared.Name, shared.KeyLabel = "two", "Copy", "Vault: Photos"
	locked := board("A", "Vault: Photos")
	locked.locked = true
	for name, c := range map[string]struct {
		board    *testBoard
		registry []Vault
		left     string
		says     string
	}{
		"removed with the file":        {board("A", "Vault: Photos", "Vault: Work"), []Vault{mine}, "Vault: Work", ""},
		"board not connected":          {nil, []Vault{mine}, "", "not connected"},
		"another board is connected":   {board("B", "Vault: Photos"), []Vault{mine}, "Vault: Photos", "not connected"},
		"board locked":                 {locked, []Vault{mine}, "Vault: Photos", "locked"},
		"number holds something else":  {board("A", "SSH key"), []Vault{mine}, "SSH key", "not found"},
		"keyfile moved to a new place": {board("A", "SSH key", "Vault: Photos"), []Vault{mine}, "SSH key", ""},
		"another vault uses it":        {board("A", "Vault: Photos"), []Vault{mine, shared}, "Vault: Photos", "uses it too"},
	} {
		t.Run(name, func(t *testing.T) {
			m, dir := newTestManager(t, c.board)
			vs := append([]Vault{}, c.registry...)
			for i := range vs {
				vs[i].Path = container(t, dir, vs[i].Name+".hc32")
			}
			if err := m.save(vs); err != nil {
				t.Fatal(err)
			}
			says, err := m.Destroy(context.Background(), "one")
			if err != nil {
				t.Fatal(err)
			}
			if (c.says == "") != (says == "") || !strings.Contains(says, c.says) {
				t.Errorf("says %q, want %q", says, c.says)
			}
			if _, err := os.Stat(vs[0].Path); !os.IsNotExist(err) {
				t.Error("the file is still there")
			}
			if _, err := m.Find("one"); err == nil {
				t.Error("the vault is still in the list")
			}
			if c.board != nil && c.board.labels() != c.left {
				t.Errorf("board holds %q, want %q", c.board.labels(), c.left)
			}
		})
	}
}

// A vault of another espvault says so, and goes along to an espvault that
// really has its keyfile.
func TestOtherBoard(t *testing.T) {
	mine := Vault{ID: "one", Name: "Photos", KeyfileID: 1, KeyfileFID: "EV0001", DeviceSerial: "A"}
	for name, c := range map[string]struct {
		board   *testBoard
		partner bool
		other   bool
	}{
		"its own":       {board("A", "Vault: Photos"), false, false},
		"another":       {board("B", "SSH key"), false, true},
		"mirror of it":  {board("B", "Vault: Photos"), true, false},
		"none is there": {nil, false, false},
	} {
		m, dir := newTestManager(t, c.board)
		m.SameData = func(x, y string) bool { return c.partner }
		v := mine
		v.Path = container(t, dir, "Photos.hc32")
		if err := m.save([]Vault{v}); err != nil {
			t.Fatal(err)
		}
		if got := m.List()[0].OtherBoard; got != c.other || (m.notItsBoard(v) != nil) != c.other {
			t.Errorf("%s: other board %v", name, got)
		}
	}

	restored := board("B", "SSH key", "Vault: Photos")
	m, dir := newTestManager(t, restored)
	mine.Path = container(t, dir, "Photos.hc32")
	if err := m.save([]Vault{mine}); err != nil {
		t.Fatal(err)
	}
	m.moveTo(m.notItsBoard(mine), mine)
	got, _ := m.Find("one")
	if got.DeviceSerial != "B" || got.KeyfileID != 2 || got.KeyfileFID != "EV0002" || m.List()[0].OtherBoard {
		t.Errorf("after opening: %+v", got)
	}
}
