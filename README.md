<p align="center">
  <img src="docs/banner.png" alt="espcrypt" width="100%">
</p>

# espcrypt

espcrypt turns a cheap ESP32 board into a hardware key for your computer:
encrypted VeraCrypt vaults, SSH keys and passkeys, protected by your passphrase.
The app installs the firmware on the board for you and keeps itself up to date.

<p align="center">
  <img src="docs/devices.jpg" alt="ESP32 boards in 3D-printed cases with the espcrypt logo" width="640">
</p>

## Download

Copy one line into a terminal. It installs the app and the `espcrypt`
command, and picks the right build for your computer by itself.

**Windows** (PowerShell, x64 or ARM):

```powershell
irm https://raw.githubusercontent.com/espcrypt/manager/main/scripts/install-windows.ps1 | iex
```

**macOS** (Terminal, Apple Silicon or Intel):

```bash
curl -fsSL https://raw.githubusercontent.com/espcrypt/manager/main/scripts/install-macos.sh | bash
```

**Linux** (command line only; x64, arm64 or armv7):

```bash
curl -fsSL https://raw.githubusercontent.com/espcrypt/manager/main/scripts/install-linux.sh | bash
```

Run the same line again to update. For the command line only on Windows or
macOS, set `ESPCRYPT_CLI_ONLY=1` first.

Or download a file yourself:

| | App | Command line |
| --- | --- | --- |
| Windows | [ESP-Crypt-Setup.exe](https://github.com/espcrypt/manager/releases/latest/download/ESP-Crypt-Setup.exe) | [x64](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-windows-x64.zip) · [ARM](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-windows-arm64.zip) |
| macOS | [Apple Silicon](https://github.com/espcrypt/manager/releases/latest/download/ESP-Crypt-mac-apple-silicon.zip) · [Intel](https://github.com/espcrypt/manager/releases/latest/download/ESP-Crypt-mac-intel.zip) | [Apple Silicon and Intel](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-macos.tar.gz) |
| Linux | – | [x64](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-linux-x64.tar.gz) · [arm64](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-linux-arm64.tar.gz) · [armv7](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-linux-armv7.tar.gz) |

All versions are on [Releases](https://github.com/espcrypt/manager/releases).
For encrypted vaults, also install [VeraCrypt](https://veracrypt.io).

## What it does

- **Vaults:** VeraCrypt containers that only open while your board is plugged
  in and unlocked. Unplug the board and they lock.
- **SSH keys:** made on the board and used for ssh, git and VS Code Remote. The
  private key never leaves the board. Works with both firmwares.
- **Passkeys:** an ESP32-S3 with the `espcrypt` firmware also works as a
  security key for passkeys and two-factor login.
- **Slots:** up to eight TOTP codes and static passwords; on an ESP32-S3 a BOOT
  press pattern types them. Imports otpauth links from authenticator exports.
- **Backup board:** keep a second board as a mirror, over USB or Wi-Fi, so
  losing one board loses nothing.
- **Command line:** `espcrypt status`, `unlock`, `open`, `close`, `sync` and
  more, over USB or Wi-Fi. Run `espcrypt pair` once with the board on USB
  (press BOOT); after that the commands find it on the network by themselves.
  Each board answers as `espcrypt-<id>.local`; `espcrypt scan` lists them all,
  and `--host 6A34` (the end of the ID), `--host espcrypt-<id>.local` or
  `--host 192.168.1.50` picks one.

## Firmware and boards

| Board | Firmware | Vaults and SSH | Passkeys |
| --- | --- | --- | --- |
| espvault, ESP32-S3 (preassembled) | `espcrypt` | ✓ | ✓ |
| espvault, ESP32-C3 (preassembled) | `espcrypt lite` | ✓ | – |
| Waveshare ESP32-S3-Zero | `espcrypt` | ✓ | ✓ |
| Seeed XIAO ESP32-S3 | `espcrypt` | ✓ | ✓ |
| ESP32-C3 SuperMini | `espcrypt lite` | ✓ | – |
| ESP32-C6 SuperMini | `espcrypt lite` | ✓ | – |

Both firmwares ask for a press of the BOOT button to confirm sensitive changes
(Wi-Fi settings, pairing); the LED blinks white while it waits. The app restarts a board into its firmware
after every ROM action (Identify, install, update), and it refuses firmware
images that the bootloader could not start.

## Getting started

1. Install and open espcrypt.
2. Plug in a board and open the **Firmware** page.
3. Pick a firmware (`espcrypt` on an ESP32-S3, `espcrypt lite` on a C3 or C6)
   and click **Install**. A preassembled espvault already has it.
4. Follow the steps on the **Home** page and choose a long passphrase.

There is no way to recover a forgotten passphrase. Set up a backup board or a
backup file early.

## License

GNU Lesser General Public License v3.0 or later. See [LICENSE](LICENSE).
