//go:build !windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
)

func nativeHostDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	if goruntime.GOOS == "darwin" {
		base := filepath.Join(home, "Library", "Application Support")
		return []string{
			filepath.Join(base, "Google", "Chrome", "NativeMessagingHosts"),
			filepath.Join(base, "Chromium", "NativeMessagingHosts"),
			filepath.Join(base, "Microsoft Edge", "NativeMessagingHosts"),
			filepath.Join(base, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"),
		}
	}
	base := filepath.Join(home, ".config")
	return []string{
		filepath.Join(base, "google-chrome", "NativeMessagingHosts"),
		filepath.Join(base, "chromium", "NativeMessagingHosts"),
		filepath.Join(base, "microsoft-edge", "NativeMessagingHosts"),
		filepath.Join(base, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"),
	}
}

func (a *App) registerNativeHost() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	manifest, _ := json.MarshalIndent(map[string]any{
		"name": nativeHostName, "description": "ESP Crypt", "path": exe, "type": "stdio",
		"allowed_origins": []string{"chrome-extension://" + extensionID + "/"},
	}, "", "  ")
	for _, dir := range nativeHostDirs() {
		parent := filepath.Dir(dir)
		if _, err := os.Stat(parent); err != nil {
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			continue
		}
		_ = os.WriteFile(filepath.Join(dir, nativeHostName+".json"), manifest, 0o644)
	}
}
