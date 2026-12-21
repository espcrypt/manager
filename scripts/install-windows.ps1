# espcrypt for Windows: the app and the espcrypt command.
#
#   irm https://raw.githubusercontent.com/espcrypt/manager/main/scripts/install-windows.ps1 | iex
#
# ESPCRYPT_VERSION=0.0.40 installs that version; ESPCRYPT_CLI_ONLY=1 skips the app.
# Works in Windows PowerShell 5.1 and PowerShell 7.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$repo = 'espcrypt/manager'
if ($env:ESPCRYPT_VERSION) {
    $base = "https://github.com/$repo/releases/download/v$($env:ESPCRYPT_VERSION.TrimStart('v'))"
} else {
    $base = "https://github.com/$repo/releases/latest/download"
}

# PROCESSOR_ARCHITEW6432 is set when a 32-bit or emulated shell runs on ARM64.
$arch = 'x64'
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { $arch = 'arm64' }

function Say($text) { Write-Host "==> $text" -ForegroundColor Cyan }
function Ok($text) { Write-Host "OK  $text" -ForegroundColor Green }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("espcrypt-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    # The command line tool, for this computer's processor.
    $bin = Join-Path $env:LOCALAPPDATA 'Programs\espcrypt-cli'
    Say "Downloading the espcrypt command ($arch)"
    Invoke-WebRequest "$base/espcrypt-windows-$arch.zip" -OutFile "$tmp\cli.zip" -UseBasicParsing
    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    Get-Process espcrypt -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$bin*" } | Stop-Process -Force
    Expand-Archive "$tmp\cli.zip" -DestinationPath $bin -Force
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not (($userPath -split ';') -contains $bin)) {
        $newPath = (@($userPath, $bin) | Where-Object { $_ }) -join ';'
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    }
    if (-not (($env:Path -split ';') -contains $bin)) { $env:Path = "$env:Path;$bin" }
    Ok "espcrypt installed in $bin"

    # The app (x64; Windows on ARM runs it too).
    if ($env:ESPCRYPT_CLI_ONLY -ne '1') {
        Say 'Downloading the ESP Crypt app'
        Invoke-WebRequest "$base/ESP-Crypt-Setup.exe" -OutFile "$tmp\ESP-Crypt-Setup.exe" -UseBasicParsing
        Get-Process 'ESP Crypt' -ErrorAction SilentlyContinue | Stop-Process -Force
        Say 'Installing the ESP Crypt app'
        $setup = Start-Process "$tmp\ESP-Crypt-Setup.exe" -ArgumentList '/S' -Wait -PassThru
        if ($setup.ExitCode -ne 0) { throw "the installer stopped with code $($setup.ExitCode)" }
        Ok 'ESP Crypt installed (Start menu: ESP Crypt)'
        $exe = Join-Path $env:LOCALAPPDATA 'Programs\ESP Crypt\ESP Crypt.exe'
        if (Test-Path $exe) { Start-Process $exe }
    }

    Write-Host ''
    Write-Host 'Done. Open ESP Crypt, or run "espcrypt" in a new terminal.' -ForegroundColor Green
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
