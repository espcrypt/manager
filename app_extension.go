package main

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"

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
