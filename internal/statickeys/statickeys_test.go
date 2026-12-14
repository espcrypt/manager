package statickeys

import (
	"testing"

	"espcrypt/internal/espcrypt"
)

type fakeStore struct {
	next    int
	objects []*espcrypt.DataObject
	data    map[int][]byte
}

func (f *fakeStore) PinVerified() bool                   { return true }
func (f *fakeStore) Serial() string                      { return "test" }
func (f *fakeStore) NewKeyfileBytes(int) ([]byte, error) { return nil, nil }
func (f *fakeStore) RenameDataObject(byte, string) error { return nil }

func (f *fakeStore) ListDataObjects() ([]*espcrypt.DataObject, error) { return f.objects, nil }

func (f *fakeStore) CreateDataObject(label, app string, _ bool, content []byte) (int, error) {
	f.next++
	f.objects = append(f.objects, &espcrypt.DataObject{ID: f.next, Label: label, App: app, Size: len(content)})
	f.data[f.next] = append([]byte(nil), content...)
	return f.next, nil
}

func (f *fakeStore) ReadDataObject(id byte) ([]byte, error) {
	return append([]byte(nil), f.data[int(id)]...), nil
}

func (f *fakeStore) DeleteDataObject(id byte) error {
	for i, o := range f.objects {
		if o.ID == int(id) {
			f.objects = append(f.objects[:i], f.objects[i+1:]...)
		}
	}
	delete(f.data, int(id))
	return nil
}

func TestStaticKeys(t *testing.T) {
	f := &fakeStore{data: map[int][]byte{}}
	keyfile, _ := f.CreateDataObject("Vault: a", "VeraCrypt", true, []byte("secret keyfile"))
	name, err := Add(f, "", "  sk-123  ")
	if err != nil || name != "Key 1" {
		t.Fatalf("add without name: %q %v", name, err)
	}
	if _, err := Add(f, "GitHub", "ghp_abc"); err != nil {
		t.Fatal(err)
	}
	if _, err := Add(f, "empty", "   "); err == nil {
		t.Fatal("empty value accepted")
	}
	keys, _ := List(f)
	if len(keys) != 2 {
		t.Fatalf("keys: %v", keys)
	}
	all, err := ListValues(f)
	if err != nil || len(all) != 2 || all[0].Value != "sk-123" || all[1].Value != "ghp_abc" {
		t.Fatalf("list values: %v %v", all, err)
	}
	value, err := Value(f, keys[0].ID)
	if err != nil || value != "sk-123" {
		t.Fatalf("value: %q %v", value, err)
	}
	if _, err := Value(f, keyfile); err == nil {
		t.Fatal("a keyfile was readable as a static key")
	}
	if _, err := Delete(f, keyfile); err == nil {
		t.Fatal("a keyfile was deletable as a static key")
	}
	if label, err := Delete(f, keys[1].ID); err != nil || label != "GitHub" {
		t.Fatalf("delete: %q %v", label, err)
	}
	if IsKeyfile(App) || IsKeyfile("TOTP") || !IsKeyfile("VeraCrypt") {
		t.Fatal("IsKeyfile")
	}
}
