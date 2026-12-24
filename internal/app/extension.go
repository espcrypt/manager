package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"espcrypt/internal/vault"
)

type ExtensionInfo struct {
	Folder  string `json:"folder"`
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

const extensionManifest = "manifest.json"

// extensionFiles is every file of the extension by its name. The manifest
// carries a mark of all of them: with it the extension that runs in the
// browser sees that the app wrote a newer one.
func extensionFiles() (map[string][]byte, error) {
	out := map[string][]byte{}
	sum := sha256.New()
	err := fs.WalkDir(files.Extension, "extension", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := files.Extension.ReadFile(path)
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path, "extension/")
		out[name] = data
		fmt.Fprintf(sum, "%s %d\n", name, len(data))
		sum.Write(data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	var version struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(out[extensionManifest], &version); err != nil {
		return nil, err
	}
	line := fmt.Sprintf(`"version": %q,`, version.Version)
	named := fmt.Sprintf(`"version": %q, "version_name": "%s (%x)",`, version.Version, version.Version, sum.Sum(nil)[:4])
	out[extensionManifest] = bytes.Replace(out[extensionManifest], []byte(line), []byte(named), 1)
	return out, nil
}

// writeExtension writes the folder the browser loads the extension from. A
// browser can have it open, so it is never without files, and the manifest
// goes last: with that one the rest is there.
func (a *App) writeExtension() (string, error) {
	dir := filepath.Join(vault.ConfigDir(), "extension")
	want, err := extensionFiles()
	if err != nil {
		return dir, err
	}
	write := func(name string) error {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if have, err := os.ReadFile(target); err == nil && bytes.Equal(have, want[name]) {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, want[name], 0o644)
	}
	for name := range want {
		if name != extensionManifest {
			if err := write(name); err != nil {
				return dir, err
			}
		}
	}
	if err := write(extensionManifest); err != nil {
		return dir, err
	}
	// What an earlier version had and this one does not.
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if rel, err := filepath.Rel(dir, path); err == nil && want[filepath.ToSlash(rel)] == nil {
			_ = os.Remove(path)
		}
		return nil
	})
	return dir, nil
}

// refreshExtension brings the folder the browser loads the extension from to
// this version of the app. The extension sees that by itself and starts again.
func (a *App) refreshExtension() {
	dir := filepath.Join(vault.ConfigDir(), "extension")
	have, err := os.ReadFile(filepath.Join(dir, extensionManifest))
	if err != nil {
		return
	}
	if want, err := extensionFiles(); err != nil || bytes.Equal(have, want[extensionManifest]) {
		return
	}
	if _, err := a.writeExtension(); err != nil {
		a.logf("warn", "Could not update the browser extension: %v", err)
		return
	}
	a.logf("info", "Browser extension updated; the browser takes it over within 15 minutes, or at its next start")
}

func (a *App) GetExtensionInfo() ExtensionInfo {
	return ExtensionInfo{Folder: filepath.Join(vault.ConfigDir(), "extension"), ID: extensionID, Enabled: !a.GetSettings().NoBrowserExtension}
}

func (a *App) ShowExtensionFolder() error {
	dir, err := a.writeExtension()
	if err != nil {
		return err
	}
	a.OpenPath(dir)
	return nil
}

func (a *App) InstallExtensionInBrowser() (string, error) {
	dir, err := a.writeExtension()
	if err != nil {
		return "", err
	}
	const page = "chrome://extensions"
	var browser *exec.Cmd
	switch goruntime.GOOS {
	case "darwin":
		for _, name := range []string{"Google Chrome", "Brave Browser", "Microsoft Edge", "Chromium"} {
			if _, statErr := os.Stat("/Applications/" + name + ".app"); statErr == nil {
				browser = exec.Command("open", "-a", name, page)
				break
			}
		}
	case "windows":
		if path := installedBrowser(); path != "" {
			browser = exec.Command(path, page)
		}
	default:
		for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"} {
			if path, lookErr := exec.LookPath(name); lookErr == nil {
				browser = exec.Command(path, page)
				break
			}
		}
	}
	a.RevealPath(dir)
	if browser == nil {
		return dir, errors.New("no Chrome, Brave or Edge found; open the extensions page in your browser and add the folder")
	}
	if err := browser.Start(); err != nil {
		return dir, err
	}
	return dir, nil
}
