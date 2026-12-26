param([string]$Dir, [int]$Port, [string]$Iqn, [string]$Serial, [int]$Owner)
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
