package main

import (
	"bytes"
	"embed"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"

	"espcrypt/internal/vault"
)

//go:embed all:extension
var extensionFiles embed.FS

type ExtensionInfo struct {
	Folder  string `json:"folder"`
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

func (a *App) writeExtension() (string, error) {
	dir := filepath.Join(vault.ConfigDir(), "extension")
	_ = os.RemoveAll(dir)
	err := fs.WalkDir(extensionFiles, "extension", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dir, path[len("extension"):])
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := extensionFiles.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	return dir, err
}

// refreshExtension brings the folder the browser loads the extension from to
// this version of the app. The browser uses it from its next start on.
func (a *App) refreshExtension() {
	dir := filepath.Join(vault.ConfigDir(), "extension")
	have, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return
	}
	if want, err := extensionFiles.ReadFile("extension/manifest.json"); err != nil || bytes.Equal(have, want) {
		return
	}
	if _, err := a.writeExtension(); err != nil {
		a.logf("warn", "Could not update the browser extension: %v", err)
		return
	}
	a.logf("info", "Browser extension updated; it is used after a restart of the browser")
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
