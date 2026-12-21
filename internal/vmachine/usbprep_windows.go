//go:build windows

package vmachine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"espcrypt/internal/vault"
)

const (
	zadigName = "zadig-2.9.exe"
	zadigURL  = "https://github.com/pbatard/libwdi/releases/download/v1.5.1/" + zadigName
)

const zadigINI = `[general]
  advanced_mode = false
  exit_on_success = true
  log_level = 3
[device]
  list_all = false
  trim_whitespaces = true
[driver]
  default_driver = 0
`

// zadigSigned checks that the file is signed by its authors (Akeo Consulting).
func zadigSigned(ctx context.Context, path string) error {
	script := fmt.Sprintf(`$s = Get-AuthenticodeSignature -LiteralPath '%s'; if ($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'Akeo') { 'ok' } else { 'bad ' + $s.Status }`, strings.ReplaceAll(path, "'", "''"))
	out, err := noConsole(exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)).Output()
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(out)), "ok") {
		return errors.New("the downloaded Zadig is not signed by its authors, so it was not started")
	}
	return nil
}

// PrepareUSB gets the Zadig driver installer (once, from its GitHub release,
// checked against its signature) and starts it with the right settings, so
// that one click installs the WinUSB driver for the device.
func PrepareUSB(ctx context.Context, id string) (string, error) {
	if _, _, ok := splitUSB(strings.ToLower(id)); !ok {
		return "", fmt.Errorf("%q is not a USB device", id)
	}
	dir := filepath.Join(vault.ConfigDir(), "tools")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	exe := filepath.Join(dir, zadigName)
	if _, err := os.Stat(exe); err != nil {
		dctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		req, _ := http.NewRequestWithContext(dctx, http.MethodGet, zadigURL, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("could not download the driver installer: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("could not download the driver installer (%s)", resp.Status)
		}
		tmp := exe + ".part"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
		if err != nil {
			return "", err
		}
		_, err = io.Copy(f, io.LimitReader(resp.Body, 32<<20))
		f.Close()
		if err != nil {
			_ = os.Remove(tmp)
			return "", err
		}
		if err := zadigSigned(ctx, tmp); err != nil {
			_ = os.Remove(tmp)
			return "", err
		}
		if err := os.Rename(tmp, exe); err != nil {
			return "", err
		}
	} else if err := zadigSigned(ctx, exe); err != nil {
		_ = os.Remove(exe)
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "zadig.ini"), []byte(zadigINI), 0o600); err != nil {
		return "", err
	}
	script := fmt.Sprintf(`Start-Process -FilePath '%s' -Verb RunAs`, strings.ReplaceAll(exe, "'", "''"))
	if err := noConsole(exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)).Run(); err != nil {
		return "", errors.New("the driver installer was not allowed to start")
	}
	return "Zadig is open: choose the device in the list, make sure WinUSB is selected and click Install Driver. Afterwards press Refresh here. Windows itself cannot use the device any more until you put its old driver back (Device Manager, Roll Back Driver).", nil
}
