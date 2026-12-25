package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/term"

	"espcrypt/internal/esp"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/firmware"
	"espcrypt/internal/quickunlock"
	"espcrypt/internal/sealfile"
	"espcrypt/internal/server"
	"espcrypt/internal/vault"
	"espcrypt/internal/vmachine"
)

var version = "dev"

const usage = `espcrypt - espcrypt from the command line

  espcrypt                        open the interactive terminal UI
  espcrypt --web [port|ip:port]   the pages of the app in a browser: --web (this computer only,
                                  port 7773), --web 3000, or --web 0.0.0.0:3000 for the whole
                                  network, then with HTTPS

Board
  status                          boards on USB and paired boards on Wi-Fi
  info [board]                    chip, firmware, storage and security of a board
  unlock [board]                  unlock a board (asks for the passphrase)
         --remember, --forget     keep the passphrase behind Windows Hello or Touch ID
         --forget --all          erase every passphrase kept on this computer
  lock [board]                    close its vaults and lock the board
  setup [board]                   set the passphrase of a new board
  passphrase [on|off] [board]     change the passphrase, or work without one (USB, BOOT press)
  confirm [on|off] [board]        ask for BOOT before dangerous steps, or not
  health [board]                  storage, flash wear, connection and last backup
  reset [board]                   erase everything on a board for its next owner; over USB,
                                  also with secure boot on or a lost passphrase
  led [state=percent ...|reset]   show or change how bright the LED is

Virtual machines
  vm list|new|open|start|stop|set|ssh|usb|redo|delete|move
                                  machines on encrypted drives (QEMU), here or on a server;
                                  espcrypt vm for details
  open <file.vm32>                open and start a machine from its file

Servers
  server list|add|test|remove     your own Linux servers: files, vaults and disks of machines
                                  over SSH; espcrypt server for details

On the board
  passwords                       your logins: list, show, copy, add, edit, delete, import,
                                  check for weak or leaked ones, generate;
                                  espcrypt passwords help for details
  codes                           2FA codes and passwords that the board can type; show|copy|delete <name>
  codes add <name>                a 2FA account (asks for the secret key)
         --password               a password instead; --enter on presses Enter after it
         --presses 1-8 --hold ms  the BOOT pattern that types it
         --digits --period --algorithm
  codes edit <name>               --name --presses --hold --enter --new-password
  codes import <file> [name|--all]  accounts from an export of another 2FA app
  keys                            static keys; show|copy|add|delete <name>, rename <old> <new>
  keyfiles                        VeraCrypt keyfiles; new <name> [--size 64], import <file>,
                                  export <name> [file], rename <old> <new>, delete <name>
  ssh                             public SSH keys; rename <old> <new>, delete <name>
  ssh new <name> [--type t]       make one: ed25519 (default), p256, p384, rsa2048/3072/4096 (RSA accelerator)
  ssh import <file> [--name n]    store an existing private key (id_ed25519, id_rsa, .pem) as SSH key
  ssh add <key> <server|user@host>  put it on a server, where you sign in once with a password
         --key <file> --fingerprint SHA256:...   or a key file; the host key you expect
  ssh use|unuse <key>             let the agent offer a key from 'espcrypt rsa', or stop
  ssh cert <ca> <key.pub> --principals a,b [--host] [--days 30]   sign an SSH certificate
  ssh git-sign <key> [--email e]  sign Git commits and tags with this key; git-unsign stops,
                                  git-status tells how it is set up
  secure-boot [status|chip-key|enable]  ESP32-S3 or C3 over USB: burn the chip key, then turn
                                  on secure boot (each permanent, needs a BOOT press)
  rsa                             keys in the encrypted storage (RSA, Ed25519, ECDSA P-256/384);
                                  generate <name> [--type rsa|ed25519|p256|p384] [--bits 2048|
                                  3072|4096], import <file|-> [--name] [--passphrase],
                                  public <name> [--openssh] [--out f], sign <name> <file>
                                  [--out f.sig], verify <name> <file> [--sig], pgp-public <name>,
                                  pgp-sign <name> [file|-], pgp-verify [file|-],
                                  export-private <name> --out f [--openssh] (confirm on board),
                                  rename, delete <name>
  cert                            certificates of those keys; list, show <key>,
                                  csr <key> --cn <name> [--dns a,b] [--ip] [--email] [--org]
                                  [--country NL] [--out f.csr], self-sign <key> [--days N]
                                  [--usage server|client|code|email], ca <key> (a CA of your
                                  own), issue <key> --by <CA key>, sign-csr <CA key> <f.csr>,
                                  import <key> <file|->, export <key> [--der|--chain] [--out f],
                                  p12 <key> [--password p] [--out f.p12], remove <key>,
                                  verify <file>
  codesign <key> <program>...     sign Windows programs (.exe, .dll, .sys) with Authenticode;
                                  [--no-timestamp] [--tsa <url>] [--desc <text>];
                                  check <program>; also ESP32 firmware (.bin) for secure boot,
                                  with an RSA key of 3072 bits
  agent [status|env]              run the SSH agent in this terminal until Ctrl+C;
                                  env points SSH_AUTH_SOCK of new programs at it (Windows)
  ssh-config [on|off]             let ssh use the espcrypt agent (~/.ssh/config)
  passkeys                        passkeys; delete <site> [account], rename <site> <name>
                                  [account], pin, touch on|off, blink, erase
  pam [register]                  sign in to sudo (Linux, macOS) with the board over USB
  usage                           what was used when: keys, keyfiles, SSH keys, passkeys

Vaults
  vaults                          list the vaults known to the app
  open <vault|file.hc32>          unlock the board if needed and mount a vault
                                  (a file: --password if it has one, --keyfile <id>)
  close <vault>|--all             dismount (close <vault> --force: even when in use)
  vault new <name>                --size 1GB --password --path --encryption --hash
                                  --filesystem --pim --full
                                  --keyfile 32|64|256   length of its keyfile in bytes (usual: 64)
  vault rename|remove|password|show <vault>   remove only takes it off the list
  vault delete <vault> [--force]  delete the file and its keyfile, for good
  vault rekey <vault>             a new keyfile, the old one is deleted; --keyfile 32|64|256
  vault expand <vault> --size 20GB   make it larger; the files in it stay
  veracrypt [install]             the VeraCrypt on this computer
  filetypes [on|off]              Linux: open encrypted files from the file manager, and
                                  encrypt with the right mouse button

Loose files
  encrypt <file|folder>...        make an encrypted .ef32 file next to each one, without a
                                  vault; --remove deletes the original after a check
  decrypt <file.ef32>...          put the original next to it; --to <folder>, --remove
  open <file.ef32>                open it in its own program; changes are saved encrypted

Wi-Fi
  wifi [board]                    wireless settings and paired computers
  wifi on [network]|off           --keep-password keeps the saved one
  wifi name|retry                 new radio name; on again after safe mode
  wifi remove <computer>          take a paired computer off the board
  pair [board]                    pair this computer with a board on USB,
                                  so the commands above also reach it over Wi-Fi
  paired, unpair [board]          the pairings of this computer
  scan                            every board on this network: ID, address, name

Mirror and backup
  mirror                          the two mirrored boards and whether they match
  mirror start <main> <backup>    make the second board a copy of the first
  mirror swap|stop                swap main and backup, or stop
  mirror keep main|backup         choose a side when both changed
  sync                            copy the newer side of the mirror to the other
  backup [file|folder]            save a board to a file
  backup daily                    save it now in the folder for daily backups, and remove the
                                  oldest ones there (settings auto-backup on does it every day,
                                  while the app, espcrypt or espcrypt --web is open)
  backup server [name|off]        put the daily backups on a server of yours too, and list the
                                  ones that are there
  backup get [file|latest] [to]   bring a backup from the server to this computer
  backup show <file>              what is in a backup
  restore <file>                  put a backup back; --only a,b --no-passkeys --no-codes

Firmware and program
  update [image|latest] [board]   install the latest firmware, or a signed OTA image (USB)
  install [port]                  new board or reinstall; --keep --firmware full|lite
                                  --file <image> --no-touch --reset auto|usb|uart|manual
  ports, chip [port]              ESP32 boards on USB, and what chip one has
  firmware                        the firmware releases
  settings [name on|off]          the settings of the app
  self-update [check]             update this command
  app-update                      update the app
  version

Everywhere
  -b, --board <board>             which board, when more than one is connected
  -H, --host <board>              use a board over Wi-Fi, even when it is on USB: an IPv4
                                  address, espcrypt-<id>.local, or its ID or the end of it
                                  (also ESPCRYPT_HOST)
  -y, --yes                       erase or replace without typing the word

[board] is a serial number suffix (for example 46D98C) or a port; without it
the only connected board is used. A paired board that is not on USB is found
on the local network by itself, or at its last address.

For scripts: ESPCRYPT_PASSPHRASE, ESPCRYPT_NEW_PASSPHRASE, ESPCRYPT_VAULT_PASSWORD
and ESPCRYPT_BACKUP_PASSPHRASE. Other secrets are read from the input, one line each.`

type board struct {
	port string
	dev  *espcrypt.Device
	st   espcrypt.DeviceStatus
}

func (b *board) label() string { return b.st.Chip + " · " + b.st.DeviceID }

func boards() ([]*board, error) {
	ports, err := esp.ListPorts()
	if err != nil {
		return nil, err
	}
	var out []*board
	var busy []string
	for _, p := range ports {
		if !p.USBJTAG && !p.Vault {
			continue
		}
		d := &espcrypt.Device{Port: p.Name}
		st, err := d.Status()
		if err != nil {
			d.Close()
			if strings.Contains(err.Error(), "in use") {
				busy = append(busy, p.Name)
			}
			continue
		}
		if espcrypt.SupportedChip(st.Chip) && !st.Recovery {
			out = append(out, &board{port: p.Name, dev: d, st: st})
		} else {
			d.Close()
		}
	}
	usbBusy = len(out) == 0 && len(busy) > 0
	sort.Slice(out, func(i, j int) bool { return out[i].st.DeviceID < out[j].st.DeviceID })
	return out, nil
}

func closeAll(bs []*board) {
	for _, b := range append(bs, extra...) {
		b.dev.Close()
	}
}

func pickFrom(bs []*board, sel string) (*board, error) {
	if len(bs) == 0 {
		return nil, errors.New("no espvault on USB")
	}
	if sel == "" {
		if len(bs) > 1 {
			return nil, fmt.Errorf("%d boards connected: name one (%s)", len(bs), serials(bs))
		}
		return bs[0], nil
	}
	sel = strings.ToUpper(sel)
	for _, b := range bs {
		if strings.HasSuffix(strings.ToUpper(b.st.DeviceID), sel) || strings.EqualFold(b.port, sel) {
			return b, nil
		}
	}
	return nil, fmt.Errorf("no board %q (connected: %s)", sel, serials(bs))
}

func serials(bs []*board) string {
	s := make([]string, len(bs))
	for i, b := range bs {
		s[i] = b.st.DeviceID[len(b.st.DeviceID)-6:]
	}
	return strings.Join(s, ", ")
}

func passphrase(prompt string) (string, error) {
	if p := os.Getenv("ESPCRYPT_PASSPHRASE"); p != "" {
		return p, nil
	}
	return secret(prompt)
}

func ensureUnlocked(b *board) error {
	if b.st.Unlocked {
		return nil
	}
	if !b.st.Initialized {
		return errors.New("this board has no passphrase yet: run `espcrypt setup`")
	}
	if os.Getenv("ESPCRYPT_PASSPHRASE") == "" && interactive() && quickSaved(b.st.DeviceID) {
		_, err := quickUnlock(b)
		if err == nil {
			fmt.Fprintln(os.Stderr, "Unlocked with", quickunlock.Name)
			return nil
		}
		if !errors.Is(err, quickunlock.ErrCancelled) {
			fmt.Fprintln(os.Stderr, quickunlock.Name+":", err)
		}
	}
	pin, err := passphrase("Passphrase for " + b.label() + ": ")
	if err != nil {
		return err
	}
	start := time.Now()
	if err := b.dev.Unlock(pin); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Unlocked in %.1f s\n", time.Since(start).Seconds())
	b.st.Unlocked = true
	return nil
}

func main() {
	if server.IsKeeper(os.Args[1:]) {
		os.Exit(server.RunKeeper(os.Args[1:]))
	}
	if len(os.Args) > 1 && os.Args[1] == vmachine.RunnerArg {
		os.Exit(vmachine.RunRunner())
	}
	if len(os.Args) > 1 && os.Args[1] == vmachine.USBArg {
		os.Exit(vmachine.RunUSB(os.Args[2:]))
	}
	if len(os.Args) < 2 {
		if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
			fmt.Println(usage)
			return
		}
		if err := runTUI(); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	if os.Args[1] == "--web" || os.Args[1] == "web" {
		if err := webCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	args := takeFlags(os.Args[1:])
	if len(args) == 0 {
		args = []string{"status"}
	}
	if err := run(args[0], args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if slices.Contains(args, "--pause") && interactive() {
			fmt.Fprint(os.Stderr, "Press Enter to close this window ")
			_, _ = fmt.Scanln()
		}
		os.Exit(1)
	}
}

func arg(a []string, i int) string {
	if i < len(a) {
		return a[i]
	}
	return ""
}

// run does one command. runAlone has those that find their own board, or need
// none.
func run(cmd string, a []string) error {
	done, err := runAlone(cmd, a)
	if done {
		return err
	}
	do := boardCommand(cmd)
	if do == nil {
		return fmt.Errorf("unknown command %q (espcrypt help)", cmd)
	}
	bs, err := boards()
	if err != nil {
		return err
	}
	defer closeAll(bs)
	return do(a, bs)
}

func runAlone(cmd string, a []string) (done bool, err error) {
	switch cmd {
	case "version", "--version", "-v":
		fmt.Println("espcrypt", version)
		return true, nil
	case "help", "--help", "-h":
		fmt.Println(usage)
		return true, nil
	case "vaults":
		return true, listVaults()
	case "paired":
		return true, pairedCmd()
	case "scan":
		return true, scanCmd()
	case "agent":
		return true, agentCmd(a)
	case "pam":
		return true, pamCmd(a)
	case "ssh-config":
		return true, sshConfigCmd(a)
	case "veracrypt":
		return true, veracryptCmd(a)
	case "filetypes":
		return true, fileTypesCmd(a)
	case "ports":
		return true, portsCmd()
	case "chip":
		return true, chipCmd(a)
	case "firmware":
		return true, releasesCmd()
	case "install", "flash":
		return true, installCmd(a)
	case "settings":
		return true, settingsCmd(a)
	case "passwords":
		if name, _ := sub(a, "help"); name == "help" {
			fmt.Println(passwordsUsage)
			return true, nil
		}
	case "self-update":
		return true, selfUpdateCmd(a)
	case "app-update":
		return true, appUpdateCmd()
	case "backup":
		if name, rest := sub(a, "show"); name == "show" {
			return true, backupShowCmd(rest)
		}
	}
	return false, nil
}

// boardCommand is a command that uses the boards, or nil.
func boardCommand(cmd string) func(a []string, bs []*board) error {
	return map[string]func(a []string, bs []*board) error{
		"status": statusCmd, "info": infoCmd, "unlock": unlockCmd, "lock": lockCmd, "setup": setupCmd,
		"passphrase": passphraseCmd, "confirm": confirmCmd, "reset": resetCmd, "health": healthCmd, "passwords": passwordsCmd, "led": ledCmd, "codes": codesCmd, "keys": keysCmd, "keyfiles": keyfilesCmd,
		"ssh": sshCmd, "rsa": rsaCmd, "cert": certCmd, "codesign": codesignCmd, "secure-boot": secureBootCmd, "passkeys": passkeysCmd, "usage": usageCmd, "vault": vaultCmd, "open": openCmd, "close": closeCmd, "encrypt": encryptCmd, "decrypt": decryptCmd,
		"wifi": wifiCmd, "vm": vmCmd, "server": serverCmd, "mirror": mirrorCmds, "backup": backupCmd, "restore": restoreCmd, "update": updateCmd,
		"ssh-new": func(a []string, bs []*board) error { return sshNew(bs, arg(a, 0), arg(a, 1), "") },
		"sync":    func(_ []string, bs []*board) error { return mirrorCmd(true, bs) },
		"pair":    func(a []string, bs []*board) error { return pairCmd(bs, arg(a, 0)) },
		"unpair":  func(a []string, bs []*board) error { return unpairCmd(bs, arg(a, 0)) },
	}[cmd]
}

func statusCmd(a []string, bs []*board) error {
	all := bs
	if wifiHost == "" && boardSel == "" && arg(a, 0) == "" {
		ws, err := wirelessBoards(bs, "")
		if err != nil {
			fmt.Fprintln(os.Stderr, "Wi-Fi:", err)
		}
		all = append(append([]*board{}, bs...), ws...)
	} else {
		b, err := pick(bs, arg(a, 0))
		if err != nil {
			return err
		}
		all = []*board{b}
	}
	if len(all) == 0 {
		if usbBusy {
			fmt.Println("The boards on USB are in use by the app, and no paired board answers over Wi-Fi.")
		} else {
			fmt.Println("No espvault on USB or over Wi-Fi.")
		}
		return nil
	}
	var rows []string
	for _, b := range all {
		state := "locked"
		if !b.st.Initialized {
			state = "no passphrase"
		} else if b.st.Unlocked {
			state = "unlocked"
		}
		rows = append(rows, fmt.Sprintf("%s\t%s\t%s\t%s\t%s %s\t%s", b.st.DeviceID, b.st.Chip, state,
			b.st.Storage.Text(), firmware.DisplayName(firmware.Of(b.st)), b.st.Version, b.port))
	}
	return table("BOARD\tCHIP\tSTATE\tSTORAGE\tFIRMWARE\tCONNECTION", rows)
}

func lockCmd(a []string, bs []*board) error {
	b, err := pick(bs, arg(a, 0))
	if err != nil {
		return err
	}
	if err := lockBoard(context.Background(), manager(bs), b); err != nil {
		return err
	}
	fmt.Println(b.label(), "locked")
	return nil
}

func manager(bs []*board) *vault.Manager {
	pickFor := func() (vault.KeyStore, error) {
		if len(bs) == 1 {
			return bs[0].dev, nil
		}
		return nil, errors.New("several boards connected: unplug the others")
	}
	m := vault.NewManager(pickFor)
	m.Devices = func() []vault.KeyStore {
		out := make([]vault.KeyStore, 0, len(bs))
		for _, b := range bs {
			out = append(out, b.dev)
		}
		return out
	}
	m.SameData = mirrorPartners
	m.UsedElsewhere = func(v vault.Vault) string { return servers(bs).drives.UsesKeyfile(v) }
	m.Progress = func(s string) { report(s, 0, 0) }
	m.Step = func(done, total int, s string) { report(s, done, total) }
	return m
}

func knownVaults() []vault.View {
	return vault.NewManager(func() (vault.KeyStore, error) { return nil, errors.New("no board") }).List()
}

func listVaults() error {
	views := knownVaults()
	if len(views) == 0 {
		fmt.Println("No vaults yet (espcrypt vault new <name>).")
		return nil
	}
	var rows []string
	for _, v := range views {
		state := "closed"
		if v.Mounted {
			state = "open at " + v.MountPoint
		} else if !v.Exists {
			state = "file missing"
		}
		size := "-"
		if v.Size > 0 {
			size = vault.SizeText(v.Size)
		}
		rows = append(rows, fmt.Sprintf("%s\t%s\t%s\t%s\t%s", v.Name, state, size, v.DeviceSerial, v.Path))
	}
	return table("NAME\tSTATE\tSIZE\tBOARD\tPATH", rows)
}

func findVault(m *vault.Manager, name string) (vault.View, error) {
	for _, v := range m.List() {
		if strings.EqualFold(v.Name, name) || v.ID == name {
			return v, nil
		}
	}
	return vault.View{}, fmt.Errorf("no vault %q (espcrypt vaults)", name)
}

func closeCmd(a []string, bs []*board) error {
	name := arg(a, 0)
	if name == "" {
		return errors.New("usage: espcrypt close <vault> [--force] | --all")
	}
	m, ctx := manager(bs), context.Background()
	if name == "--all" {
		n, err := m.LockAll(ctx)
		if err == nil {
			fmt.Println("closed", n, "vault(s)")
		}
		return err
	}
	v, err := findVault(m, name)
	if err != nil {
		return err
	}
	if arg(a, 1) == "--force" {
		err = m.ForceLock(ctx, v.ID)
	} else if err = m.Lock(ctx, v.ID); errors.Is(err, vault.ErrInUse) {
		err = fmt.Errorf("%w; `espcrypt close %q --force` closes it anyway, what is not saved is lost", err, v.Name)
	}
	if err != nil {
		return err
	}
	fmt.Println(v.Name, "closed")
	return nil
}

func openCmd(a []string, bs []*board) error {
	f, err := parseFlags(a, "keyfile", "password no-start pause")
	if err != nil {
		return err
	}
	name := arg(f.args, 0)
	if name == "" {
		return errors.New("usage: espcrypt open <vault|file.hc32|file.vm32|file.ef32>")
	}
	if strings.EqualFold(filepath.Ext(cleanPath(name)), sealfile.Ext) {
		return openSealed(cleanPath(name), bs)
	}
	if strings.EqualFold(filepath.Ext(cleanPath(name)), vault.MachineExt) {
		return vmOpen(context.Background(), name, f, bs)
	}
	v, err := findVault(manager(bs), name)
	if err != nil {
		path := cleanPath(name)
		if info, serr := os.Stat(path); serr == nil && !info.IsDir() {
			return openFile(path, f, bs)
		}
		return err
	}
	if v.Mounted {
		fmt.Println(v.Name, "is already open at", v.MountPoint)
		return nil
	}
	if bs, err = unlockFor(v, bs); err != nil {
		return err
	}
	password := ""
	if v.HasPassword {
		if password, err = vaultPassword("VeraCrypt password for " + v.Name + ": "); err != nil {
			return err
		}
	}
	view, err := manager(bs).Unlock(context.Background(), v.ID, password)
	if err != nil {
		return err
	}
	fmt.Println(view.Name, "open at", view.MountPoint)
	return nil
}

func vaultBoardOnUSB(bs []*board, serial string) bool {
	for _, b := range bs {
		if strings.Contains(serial, b.st.DeviceID) {
			return true
		}
	}
	return false
}
