# build-windows.ps1 <version>: makes everything for Windows in out\: the app, its
# installer, and the command for x64 and ARM.
#
# Needs Rust with the targets x86_64-pc-windows-msvc and aarch64-pc-windows-msvc,
# clang (for ARM) and NSIS.
param([Parameter(Mandatory)][string]$Version)

$ErrorActionPreference = 'Stop'
$env:ESPCRYPT_VERSION = $Version
Set-Location (Split-Path $PSScriptRoot)
$out = (New-Item -ItemType Directory -Force out).FullName

# An error names the file it was in. Without the folder of the packages in front
# of every name the programs are smaller, and say nothing about this computer.
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
$packages = "$cargoHome\registry\src\index.crates.io-1949cf8c6b5b557f\"

function Build($target, $crate) {
    cargo build --release --locked --target $target -p $crate --config "target.$target.rustflags=['--remap-path-prefix', '$packages=']"
    if ($LASTEXITCODE) { throw "building $crate for $target failed" }
}

# The app and the command have the drive service packed in them.
function BuildService($target) {
    $env:ESPCRYPT_DISKS = $null
    Build $target espcrypt-disks
    $env:ESPCRYPT_DISKS = (Resolve-Path "target\$target\release\espcrypt-disks.exe").Path
}

BuildService x86_64-pc-windows-msvc
Build x86_64-pc-windows-msvc espcrypt-app
$app = Join-Path $out "espcrypt-$Version-windows-x64.exe"
Copy-Item target\x86_64-pc-windows-msvc\release\espcrypt-app.exe $app
$env:Path += ";${env:ProgramFiles(x86)}\NSIS"
makensis -V3 "-DVERSION=$Version" "-DEXE=$app" "-DOUT=$out\espcrypt-$Version-windows-x64-setup.exe" build\windows\installer.nsi
if ($LASTEXITCODE) { throw 'making the installer failed' }

foreach ($t in @(@('x86_64', 'x64'), @('aarch64', 'arm64'))) {
    $target = "$($t[0])-pc-windows-msvc"
    if ($t[0] -eq 'aarch64') { BuildService $target }
    Build $target espcrypt
    Compress-Archive "target\$target\release\espcrypt.exe" "$out\espcrypt-cli-$Version-windows-$($t[1]).zip" -Force
}
