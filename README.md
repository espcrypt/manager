<p align="center">
  <img src="docs/banner.png" alt="espcrypt" width="100%">
</p>



# espcrypt

espcrypt turns a cheap ESP32 board into a hardware key for your computer:
encrypted VeraCrypt vaults, codes and passwords, SSH keys and passkeys,
protected by your passphrase. The app installs the firmware on the board for
you and keeps itself up to date.
It speaks English, Dutch, German and French.

| | |
| --- | --- |
| ![Home: the board, what is on it and your vaults](docs/app-home.webp) | ![Vaults: open and lock encrypted vaults](docs/app-vaults.webp) |
| ![Passwords and two-factor codes, sorted by tag](docs/app-codes.webp) | ![Passkeys on the board](docs/app-passkeys.webp) |

The data in these pictures is made up. The manual is on
[espcrypt.org](https://espcrypt.org).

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
| Windows | [espcrypt-setup.exe](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-setup.exe) | [x64](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-windows-x64.zip) · [ARM](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-windows-arm64.zip) |
| macOS | [Apple Silicon](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-mac-apple-silicon.zip) · [Intel](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-mac-intel.zip) | [Apple Silicon and Intel](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-macos.tar.gz) |
| Linux | – | [x64](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-linux-x64.tar.gz) · [arm64](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-linux-arm64.tar.gz) · [armv7](https://github.com/espcrypt/manager/releases/latest/download/espcrypt-linux-armv7.tar.gz) |

All versions are on [Releases](https://github.com/espcrypt/manager/releases).
You do not need VeraCrypt: espcrypt opens the vaults itself.

## What it does

- **Vaults:** VeraCrypt containers that only open while your board is plugged
  in and unlocked. Unplug the board and they lock. A vault on this computer can
  be made larger later; the files in it stay.
- **Loose files:** right-click a file or folder and choose "Encrypt with
  espcrypt" (`espcrypt encrypt` on the command line). The `.ef32` file opens
  with a double click while your board is there, and what you change in it is
  encrypted again when you save.
- **Send:** encrypt files or folders for somebody else with an espvault. The
  receiver makes a receive code (a new public key for that one request) and
  gives it away; only the board that made it can open what is sent with it.
  The keys are X25519 and ML-KEM-1024 together, so a quantum computer does
  not break them either; the content is AES-256-GCM.
  The app tells by itself whether an `.ef32` file is your own or shared.
- **ESP32 firmware:** sign `.bin` files for secure boot v2 with an RSA key of
  3072 bits on the board, under Code signing or with `espcrypt codesign`.
- **Virtual machines:** run in QEMU, which espcrypt can install for you, from an
  encrypted drive. One `.vm32` file holds the disk and the settings; copy it to
  another Windows, Mac or Linux computer, open it with your board and it runs
  there too.
- **Servers:** keep vaults and virtual machine disks on your own Linux server
  and reach them from every computer with espcrypt and your board. A wizard
  signs in once, puts a key from the board on the server, installs `qemu-nbd`
  and the SFTP server (apt, dnf, pacman, apk or zypper) and tests the speed;
  the password is never stored. Shared vaults use the gocryptfs format and
  work on several computers at once; a VeraCrypt vault or a machine runs on
  one computer at a time, and the others see where. A machine always computes
  on your computer; only its disk is on the server, encrypted before it
  leaves. The server only ever sees encrypted data. With more than one server
  you can copy or move a vault or a machine from one to the other, or mirror
  it: then a change in one goes to the other, by itself or when you ask, and
  only what changed is sent. A server can have two addresses, one in your own
  network and one from outside: espcrypt uses the one where this server
  answers, which its host key proves, and changes over by itself. From outside
  your home, reach it through WireGuard; use a network cable for machines.
- **SSH keys:** made on the board and used for ssh, git and VS Code Remote. The
  private key never leaves the board. Works with both firmwares.
- **Passkeys:** an ESP32-S3 with the `espcrypt` firmware also works as a
  security key for passkeys and two-factor login. With the browser extension
  you make and use the same passkeys in one click, without a cable too.
- **Codes and passwords:** up to eight TOTP codes and passwords; on an ESP32-S3
  a BOOT press pattern types them. Imports otpauth links from authenticator
  exports.
- **Browser extension:** fills in passwords and codes in Chrome, Edge, Brave,
  Firefox and Safari, and makes new passwords with the random generator of the
  chip. It changes the password of an account on the site itself in one go, and
  keeps the passkeys of websites on an ESP32-S3. You allow a browser once.
- **Static keys:** API keys and tokens, encrypted on the board.
- **Backup and sync:** keep a second board with the same vault keys, static keys
  and SSH keys, over USB, Wi-Fi or Bluetooth, or make an encrypted backup file.
- **Wireless:** Off, Wi-Fi or Bluetooth, one at a time. Bluetooth keeps the board
  cooler, uses less power and needs no network, but it is slower and only works
  near the computer. Everything that works over Wi-Fi also works over Bluetooth.
- **Command line:** everything the app does with a board, also without a
  window. `espcrypt` opens a full-screen version in the terminal; commands such
  as `espcrypt unlock`, `open`, `codes`, `keys`, `passkeys`, `mirror`, `backup`
  and `update` do one thing (`espcrypt help` lists them all). Most also work
  over Wi-Fi or Bluetooth: run `espcrypt pair` once with the board on USB
  (press BOOT); after that the commands find it by themselves.
  Each board answers as `espcrypt-<id>.local`; `espcrypt scan` lists them all,
  and `--host 6A34` (the end of the ID), `--host espcrypt-<id>.local` or
  `--host 192.168.1.50` picks one.

## espvault

An espvault is a board with the firmware already on it, in a 3D-printed case
with a key-ring hole. The Lite has a black case with a lid in colour, the Pro is
one colour all over. Both come in blue, purple, red, black and white.

<p align="center">
  <img src="docs/espvault.png" alt="The espvault Lite and Pro in blue, purple, red, black and white" width="100%">
</p>

You can also use your own board; the firmware is the same.

## Firmware and boards

| Board | Firmware | Vaults and SSH | Passkeys |
| --- | --- | --- | --- |
| espvault Pro, ESP32-S3 (preassembled) | `espcrypt` | ✓ | ✓ |
| espvault Lite, ESP32-C3 (preassembled) | `espcrypt lite` | ✓ | – |
| Waveshare ESP32-S3-Zero | `espcrypt` | ✓ | ✓ |
| Seeed XIAO ESP32-S3 | `espcrypt` | ✓ | ✓ |
| ESP32-C3 SuperMini | `espcrypt lite` | ✓ | – |
| ESP32-C6 SuperMini | `espcrypt lite` | ✓ | – |
| Freenove 2.8" ESP32 display with touch (FNK0114) | `espcrypt CYD` | ✓ | – |

Both firmwares ask for a press of the BOOT button to confirm sensitive changes
(wireless settings, pairing); the LED blinks white while it waits. The app restarts a board into its firmware
after every ROM action (Identify, install, update), and it refuses firmware
images that the bootloader could not start.

Installing and updating goes over USB; a board with a touch screen also updates
over Wi-Fi or Bluetooth. An update keeps everything on the board,
and one that breaks off is finished the next time you plug the board in. A board
holds 2.4 MB of your data.

## Command line

`espcrypt` without a command opens a terminal UI with the same pages as the
app; press `:` there to run any command. `espcrypt help` lists the commands,
for example:

```bash
espcrypt passwords                 # logins and their 2FA codes
espcrypt passwords check --leaked  # weak, reused, old and stolen passwords
espcrypt health                    # storage, wear, connection, last backup
espcrypt vm list                   # virtual machines
```

`--web` runs the app itself in a browser, also on a computer without a screen:

```bash
espcrypt --web                     # only this computer
espcrypt --web 3000                # only this computer, port 3000
espcrypt --web 0.0.0.0:3000        # every network of this computer
```

It prints a link with a key that is new at every start; without it nobody gets
in. Open to the network it uses HTTPS with its own certificate: the browser
warns once, compare the fingerprint with the one in the terminal. Close the app
first, as only one of them can use the boards.

## Getting started

1. Install and open espcrypt.
2. Plug in a board and open **Device → Firmware**.
3. Pick a firmware (**Full** on an ESP32-S3, **Lite** on a C3 or C6, **CYD** on the board with a touch screen) and click
   **Install**. A preassembled espvault already has it.
   A touch screen board that already has it only needs **Connect**, once on every computer.
4. Follow the steps on the **Home** page and choose a long passphrase.

There is no way to recover a forgotten passphrase. Make a backup
early, under **Device → Backup and sync**.

## Build it yourself

espcrypt is written in Rust. With [Rust](https://rustup.rs) (also with its
target `wasm32-unknown-unknown`, for the browser extension) and a C compiler:

```bash
bash scripts/build-extension.sh    # the browser extension, which the others take along
cargo build --release              # espcrypt-app, espcrypt and espcrypt-disks, in target/release
```

| Folder | What is in it |
| --- | --- |
| `core` | everything except how it looks: boards, vaults, machines, servers, keys |
| `ciphers` | the encryption that gigabytes go through, built to be fast |
| `disks` | the small service that shows vaults as drives on Windows |
| `ui` | the pages of the app, drawn with egui |
| `app` | the window and the icon next to the clock |
| `web` | the same pages in a browser, for `espcrypt --web` |
| `cli` | the `espcrypt` command and its terminal UI |
| `shared` | what the app and a browser both need, such as how a board is spoken to |
| `browser` | using an espvault from a browser, over USB or Wi-Fi |
| `webext` | the browser extension; what goes along with it is in `extension` |

The releases are made with `scripts/build-windows.ps1`, `scripts/build-linux.sh`
and `scripts/build-macos.sh`.

## License

GNU Lesser General Public License v3.0 or later. See [LICENSE](LICENSE).

Windows on ARM machines get the NetKVM network driver from the
[virtio-win](https://github.com/virtio-win) project, signed by Microsoft and
under its own [BSD license](core/src/machine/netkvm-arm64/LICENSE.txt).
