package app

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// What the right click in the file manager starts espcrypt with.
const (
	EncryptArg = "--encrypt"
	DecryptArg = "--decrypt"
)

// FromMenu takes the arguments of a right click. The program goes on with args
// when more is true; otherwise another start of the same click does the work.
func FromMenu(args []string) (left []string, more bool) {
	if len(args) < 2 || args[0] != EncryptArg && args[0] != DecryptArg {
		return args, true
	}
	return args[:1], handIn(args[0], args[1:])
}

type handed struct {
	Kind  string   `json:"kind"`
	Paths []string `json:"paths"`
}

func handDir() string { return filepath.Join(configDir(), "to-encrypt") }

// handIn collects the files of one right click: the file manager starts
// espcrypt once for each. The first one waits for the others and goes on with
// all of them; for the rest it returns false.
func handIn(kind string, paths []string) bool {
	dir := handDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return true
	}
	for i, p := range paths {
		if abs, err := filepath.Abs(p); err == nil {
			paths[i] = abs
		}
	}
	data, err := json.Marshal(handed{kind, paths})
	if err != nil {
		return true
	}
	// In the order in which they came.
	name := filepath.Join(dir, fmt.Sprintf("%d-%d", time.Now().UnixNano(), rand.Uint32()))
	if os.WriteFile(name+".tmp", data, 0o600) != nil || os.Rename(name+".tmp", name+".json") != nil {
		return true
	}
	first := filepath.Join(dir, "first")
	if info, err := os.Stat(first); err == nil && time.Since(info.ModTime()) > 10*time.Second {
		_ = os.Remove(first)
	}
	f, err := os.OpenFile(first, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	_ = f.Close()
	for last, same := -1, 0; same < 3; time.Sleep(120 * time.Millisecond) {
		list, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		if len(list) == last {
			same++
		} else {
			last, same = len(list), 0
		}
	}
	_ = os.Remove(first)
	return true
}

func takeHandedIn() PendingFiles {
	list, _ := filepath.Glob(filepath.Join(handDir(), "*.json"))
	var out PendingFiles
	for _, name := range list {
		data, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		_ = os.Remove(name)
		var h handed
		if json.Unmarshal(data, &h) != nil {
			continue
		}
		if h.Kind == DecryptArg {
			out.Decrypt = append(out.Decrypt, h.Paths...)
		} else {
			out.Encrypt = append(out.Encrypt, h.Paths...)
		}
	}
	return out
}

func isSealed(path string) bool { return strings.EqualFold(filepath.Ext(path), ".ef32") }

// applyFileMenu puts espcrypt in the menu of the right mouse button, or takes
// it away.
func (a *App) applyFileMenu() {
	if files.Web || appVersion == "dev" {
		return
	}
	if err := setFileMenu(!a.GetSettings().NoFileMenu); err != nil {
		a.logf("warn", "[Files] The menu of the right mouse button could not be changed: %v", err)
	}
}
