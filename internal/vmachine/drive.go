package vmachine

import (
	"context"
	"embed"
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

func windowsStick(vm VM, discFirst bool) (map[string][]byte, error) {
	arm := vm.Arch == "aarch64"
	if !isWindows(vm) || !(arm || discFirst) {
		return nil, nil
	}
	files := map[string][]byte{}
	cpu, passes := "amd64", ""
	if vm.Bypass {
		passes += skipChecks
	}
	if arm {
		cpu = "arm64"
		passes += addNetwork
		if vm.Network == "none" {
			passes += withoutInternet
		}
		names, err := netkvm.ReadDir(netkvmDir)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			if files["netkvm/"+n.Name()], err = netkvm.ReadFile(netkvmDir + "/" + n.Name()); err != nil {
				return nil, err
			}
		}
		files["Internet.cmd"] = dosText(networkByHand)
	}
	if discFirst && passes != "" {
		files["autounattend.xml"] = dosText(strings.ReplaceAll(unattendHead+passes+"</unattend>\n", "ARCH", cpu))
	}
	return files, nil
}

func dosText(s string) []byte { return []byte(strings.ReplaceAll(s, "\n", "\r\n")) }

func writeStick(dir string, files map[string][]byte) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	for name, data := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

const netkvmDir = "netkvm-arm64"

//go:embed netkvm-arm64
var netkvm embed.FS

const networkByHand = `@echo off
powershell -NoProfile -Command "Start-Process pnputil -Verb RunAs -ArgumentList '/add-driver','%~dp0netkvm\netkvm.inf','/install'"
`

const unattendHead = `<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
`

const skipChecks = `  <settings pass="windowsPE">
    <component name="Microsoft-Windows-Setup" processorArchitecture="ARCH" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>3</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>4</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
`

const addNetwork = `  <settings pass="specialize">
    <component name="Microsoft-Windows-Deployment" processorArchitecture="ARCH" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Path>cmd /c (for %i in (C D E F G H I J K) do if exist %i:\netkvm\netkvm.inf pnputil /add-driver %i:\netkvm\netkvm.inf /install &gt; %windir%\Temp\espcrypt-net.log) &amp; exit 0</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
`

const withoutInternet = `  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="ARCH" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <OOBE>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
      </OOBE>
    </component>
  </settings>
`

func (m *Manager) StopForVault(ctx context.Context, vaultID string) error {
	var target *proc
	var id string
	for _, vm := range m.Store.All() {
		if vm.VaultID == vaultID {
			target, id = m.find(vm.ID), vm.ID
		}
	}
	m.mu.Lock()
	if m.restarting[id] {
		m.halt[id] = true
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
