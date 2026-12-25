// Package statickeys is the static keys (API keys, tokens) of an espvault:
// data objects in the passphrase-encrypted vault, shared by the app and the
// command line.
package statickeys

import (
	"errors"
	"fmt"
	"strings"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/slots"
	"espcrypt/internal/vault"
)

const (
	App           = "APIKEY"
	MaxValueBytes = 4096
	maxLabel      = 64
)

type Key struct {
	ID    int            `json:"id"`
	Label string         `json:"label"`
	Size  int            `json:"size"`
	Value string         `json:"value"`
	Usage espcrypt.Usage `json:"usage"`
}

// IsKeyfile tells keyfiles apart from the other data objects in the vault.
func IsKeyfile(app string) bool {
	return app != App && app != slots.App && app != vault.ServerApp && app != vault.FilesApp && app != vault.SendApp
}

func List(d vault.KeyStore) ([]Key, error) {
	objects, err := d.ListDataObjects()
	if err != nil {
		return nil, err
	}
	out := []Key{}
	for _, o := range objects {
		if o.App == App {
			out = append(out, Key{ID: o.ID, Label: o.Label, Size: o.Size, Usage: o.Usage})
		}
	}
	return out, nil
}

func find(d vault.KeyStore, id int) (Key, error) {
	keys, err := List(d)
	if err != nil {
		return Key{}, err
	}
	for _, k := range keys {
		if k.ID == id {
			return k, nil
		}
	}
	return Key{}, errors.New("key not found")
}

func freeName(keys []Key) string {
	used := map[string]bool{}
	for _, k := range keys {
		used[k.Label] = true
	}
	for n := len(keys) + 1; ; n++ {
		if name := fmt.Sprintf("Key %d", n); !used[name] {
			return name
		}
	}
}

// Add stores a value; an empty name gets "Key N". It returns the name used.
func Add(d vault.KeyStore, label, value string) (string, error) {
	label, value = strings.TrimSpace(label), strings.TrimSpace(value)
	if value == "" || len(value) > MaxValueBytes {
		return "", fmt.Errorf("the value must contain 1 to %d characters", MaxValueBytes)
	}
	if len(label) > maxLabel {
		return "", fmt.Errorf("the name can contain at most %d characters", maxLabel)
	}
	if label == "" {
		keys, err := List(d)
		if err != nil {
			return "", err
		}
		label = freeName(keys)
	}
	data := []byte(value)
	defer slots.Wipe(data)
	_, err := d.CreateDataObject(label, App, true, data)
	return label, err
}

// ListValues is List with the value of every key.
func ListValues(d vault.KeyStore) ([]Key, error) {
	keys, err := List(d)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		data, err := vault.Peek(d, keys[i].ID)
		if err != nil {
			return nil, err
		}
		keys[i].Value = string(data)
		slots.Wipe(data)
	}
	return keys, nil
}

// Value reads one key. Other data objects, such as keyfiles, are not read.
func Value(d vault.KeyStore, id int) (string, error) {
	if _, err := find(d, id); err != nil {
		return "", err
	}
	data, err := d.ReadDataObject(id)
	if err != nil {
		return "", err
	}
	defer slots.Wipe(data)
	return string(data), nil
}

// Delete removes one key and returns its name.
func Delete(d vault.KeyStore, id int) (string, error) {
	k, err := find(d, id)
	if err != nil {
		return "", err
	}
	return k.Label, d.DeleteDataObject(id)
}
