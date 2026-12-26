# What build-windows.ps1 needs, on a runner of GitHub.
rustup toolchain install stable --profile minimal --no-self-update --target x86_64-pc-windows-msvc,aarch64-pc-windows-msvc
if ($LASTEXITCODE) { throw 'installing Rust failed' }
rustup default stable
if (-not (Test-Path "${env:ProgramFiles(x86)}\NSIS\makensis.exe")) { choco install nsis -y --no-progress }
