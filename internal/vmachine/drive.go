package vmachine

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"espcrypt/internal/vault"
)

func DriveFilesystem(storage string) string {
	if storage != "local" {
		return "exFAT"
	}
	switch runtime.GOOS {
	case "darwin":
		return "APFS"
	case "windows":
		return "NTFS"
	}
	return "Ext4"
}

func DriveFilesystems(storage string) []string {
	if storage != "local" {
		return []string{"exFAT"}
	}
	switch runtime.GOOS {
	case "darwin":
		return []string{"MacOsExt", "APFS", "exFAT"}
	case "windows":
		return []string{"NTFS", "exFAT"}
	}
	return []string{"Ext4", "exFAT"}
}

func FreeGB(folder string) int {
	dir := folder
	if dir == "" {
		dir = filepath.Dir(vault.DefaultPath("x"))
	}
	_ = os.MkdirAll(dir, 0o700)
	if b := freeBytes(dir); b >= 0 {
		return int(b >> 30)
	}
	return -1
}

func DriveCipher(cipher string) string {
	if cipher == "max" {
		return "AES(Twofish(Serpent))"
	}
	return "AES"
}

func Win11Unattend(arch string) string {
	cpu := "amd64"
	if arch == "aarch64" {
		cpu = "arm64"
	}
	return strings.Replace(win11Unattend, "ARCH", cpu, 1)
}

const win11Unattend = `<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-Setup" processorArchitecture="ARCH" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>3</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>4</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
</unattend>
`

func (m *Manager) StopForVault(ctx context.Context, vaultID string) error {
	m.mu.Lock()
	var target *proc
	var id string
	for _, vm := range m.Store.All() {
		if vm.VaultID == vaultID {
			target, id = m.running[vm.ID], vm.ID
		}
	}
	m.mu.Unlock()
	if target == nil {
		return nil
	}
	m.logf("info", "[VM] Shutting down the machine before its drive locks")
	_ = m.Stop(id, false)
	select {
	case <-target.done:
	case <-time.After(25 * time.Second):
		_ = m.Stop(id, true)
		select {
		case <-target.done:
		case <-ctx.Done():
		case <-time.After(6 * time.Second):
		}
	}
	time.Sleep(700 * time.Millisecond)
	return nil
}

//go:embed edk2-i386-vars.fd.gz
var x86Vars []byte

func makeVars(arch, path string) error {
	if arch == "aarch64" {
		if tmpl := findFirmware("edk2-aarch64-vars.fd", "edk2-arm-vars.fd"); tmpl != "" {
			if data, err := os.ReadFile(tmpl); err == nil && len(data) == 64<<20 {
				return os.WriteFile(path, data, 0o600)
			}
		}
		return os.WriteFile(path, make([]byte, 64<<20), 0o600)
	}
	if tmpl := findFirmware("edk2-i386-vars.fd", "OVMF_VARS.fd", "OVMF_VARS_4M.fd"); tmpl != "" {
		if data, err := os.ReadFile(tmpl); err == nil && len(data) > 0 {
			return os.WriteFile(path, data, 0o600)
		}
	}
	zr, err := gzip.NewReader(bytes.NewReader(x86Vars))
	if err != nil {
		return err
	}
	defer zr.Close()
	data, err := io.ReadAll(zr)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
