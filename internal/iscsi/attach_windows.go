package iscsi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// attachScript runs elevated, once per attach: the iSCSI initiator of Windows
// needs administrator rights. It logs in to our target, reports the disk, and
// stays until the vault is closed or espcrypt exits, then logs out again.
const attachScript = `param([string]$Dir, [int]$Port, [string]$Iqn, [string]$Serial, [int]$Owner)
$ErrorActionPreference = 'Stop'
function Put($name, $text) { Set-Content -Path (Join-Path $Dir $name) -Value $text -Encoding ASCII }
$connected = $false
try {
  Start-Service MSiSCSI
  New-IscsiTargetPortal -TargetPortalAddress 127.0.0.1 -TargetPortalPortNumber $Port | Out-Null
  Connect-IscsiTarget -NodeAddress $Iqn -TargetPortalAddress 127.0.0.1 -TargetPortalPortNumber $Port | Out-Null
  $connected = $true
  $disk = $null
  for ($i = 0; $i -lt 80 -and -not $disk; $i++) { Start-Sleep -Milliseconds 250; $disk = Get-Disk | Where-Object { "$($_.SerialNumber)".Trim() -eq $Serial } }
  if (-not $disk) { throw 'Windows did not show the vault as a disk' }
  if ($disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $false }
  if ($disk.IsReadOnly) { Set-Disk -Number $disk.Number -IsReadOnly $false }
  Put 'device' ("\Device\Harddisk$($disk.Number)\Partition0")
  while (-not (Test-Path (Join-Path $Dir 'stop')) -and (Get-Process -Id $Owner -ErrorAction SilentlyContinue)) { Start-Sleep -Milliseconds 400 }
} catch {
  Put 'error' ("$_")
} finally {
  $ErrorActionPreference = 'Continue'
  if ($connected -and -not (Test-Path (Join-Path $Dir 'stop'))) {
    # espcrypt was ended by force: no drive may stay behind without its disk.
    $letter = "$(Get-Content (Join-Path $Dir 'letter') -ErrorAction SilentlyContinue)".Trim()
    $vc = Join-Path $env:ProgramFiles 'VeraCrypt\VeraCrypt.exe'
    if ($letter -match '^[A-Za-z]$' -and (Test-Path $vc)) { Start-Process $vc -ArgumentList '/q', '/s', '/f', '/d', $letter -WindowStyle Hidden -Wait }
  }
  if ($connected) { Get-IscsiSession | Where-Object { $_.TargetNodeAddress -eq $Iqn } | Disconnect-IscsiTarget -Confirm:$false -ErrorAction SilentlyContinue }
  Remove-IscsiTargetPortal -TargetPortalAddress 127.0.0.1 -TargetPortalPortNumber $Port -Confirm:$false -ErrorAction SilentlyContinue
  & iscsicli.exe RemoveTarget $Iqn 2>&1 | Out-Null
  Put 'done' 'ok'
}
`

// attached has the folder of every disk that is connected now.
var attached sync.Map

// Mounted says on which drive letter the disk was mounted, so that it can be
// taken away when this process is ended by force.
func Mounted(device, letter string) {
	if dir, ok := attached.Load(device); ok {
		_ = os.WriteFile(filepath.Join(dir.(string), "letter"), []byte(strings.TrimSuffix(letter, ":")), 0o600)
	}
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// Attach serves the target and connects Windows to it. It returns the device
// path VeraCrypt mounts, and a function that disconnects again.
func Attach(ctx context.Context, t *Target) (string, func() error, error) {
	port, err := t.Listen()
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", fmt.Sprintf("espcrypt-live-%d-", os.Getpid()))
	if err != nil {
		_ = t.Close()
		return "", nil, err
	}
	fail := func(err error) (string, func() error, error) {
		_ = t.Close()
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	script := filepath.Join(dir, "attach.ps1")
	if err := os.WriteFile(script, []byte(attachScript), 0o600); err != nil {
		return fail(err)
	}
	args := []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", script, "-Dir", dir, "-Port", strconv.Itoa(port), "-Iqn", t.IQN, "-Serial", t.Serial, "-Owner", strconv.Itoa(os.Getpid())}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = psQuote(a)
	}
	launch := "Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList " + strings.Join(quoted, ",")
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", launch)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "canceled") || strings.Contains(string(out), "geannuleerd") {
			return fail(errors.New("opening a vault live needs administrator rights once per opening (the Windows iSCSI connection); the request was declined"))
		}
		return fail(fmt.Errorf("Windows could not connect the vault: %s", strings.TrimSpace(string(out))))
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "device")); err == nil && len(strings.TrimSpace(string(b))) > 0 {
			device := strings.TrimSpace(string(b))
			attached.Store(device, dir)
			detach := func() error {
				attached.Delete(device)
				_ = os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600)
				for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
					if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
						break
					}
				}
				err := t.Close()
				_ = os.RemoveAll(dir)
				return err
			}
			return device, detach, nil
		}
		if b, err := os.ReadFile(filepath.Join(dir, "error")); err == nil {
			return fail(fmt.Errorf("Windows could not connect the vault: %s", strings.TrimSpace(string(b))))
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			_ = os.WriteFile(filepath.Join(dir, "stop"), nil, 0o600)
			return fail(errors.New("Windows did not connect the vault in time"))
		}
		time.Sleep(200 * time.Millisecond)
	}
}
