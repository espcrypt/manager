package main

// The commands for vaults, wireless, the mirror, backups, firmware, settings
// and updates.

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"espcrypt/internal/backup"
	"espcrypt/internal/esp"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/firmware"
	"espcrypt/internal/pgpkey"
	"espcrypt/internal/quickunlock"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"

	"golang.org/x/crypto/ssh"
)

// ---- vaults ----

func vaultCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "new rename remove delete password show rekey expand")
	f, err := parseFlags(rest, "size path encryption hash filesystem pim keyfile", "password full force")
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch cmd {
	case "":
		return errors.New("usage: espcrypt vault new|show|rename|remove|delete|password|rekey|expand <vault>")
	case "new":
		return newVaultCmd(ctx, f, bs)
	}
	m := manager(bs)
	v, err := findVault(m, arg(f.args, 0))
	if err != nil {
		return err
	}
	switch cmd {
	case "show":
		revealPath(v.Path)
		fmt.Println(v.Path)
	case "rename":
		name := strings.TrimSpace(arg(f.args, 1))
		if name == "" {
			return errors.New("give the old and the new name")
		}
		if err := m.Rename(v.ID, name); err != nil {
			return err
		}
		fmt.Println("Renamed to", name)
	case "remove":
		if err := m.Forget(v.ID); err != nil {
			return err
		}
		fmt.Println(v.Name, "removed from the list; the vault file and its keyfile are kept")
	case "delete":
		if bs, err = unlockFor(v, bs); err != nil {
			return err
		}
		if err := yes(f, "Delete the vault "+v.Name+" ("+v.Path+") and its keyfile? Everything in it is gone for good."); err != nil {
			return err
		}
		m := manager(bs)
		if f.has("force") {
			if err := m.ForceLock(ctx, v.ID); err != nil {
				return err
			}
		}
		left, err := m.Destroy(ctx, v.ID)
		if errors.Is(err, vault.ErrInUse) {
			err = fmt.Errorf("%w; --force closes it anyway", err)
		}
		if err != nil {
			return err
		}
		fmt.Println(v.Name, "deleted")
		if left != "" {
			fmt.Println(left)
		}
	case "password":
		if bs, err = unlockFor(v, bs); err != nil {
			return err
		}
		old := ""
		if v.HasPassword {
			if old, err = secret("Current password: "); err != nil {
				return err
			}
		}
		pw, err := newSecret("New password (empty: keyfile only): ", "")
		if err != nil {
			return err
		}
		if err := manager(bs).ChangePassword(ctx, v.ID, old, pw); err != nil {
			return err
		}
		fmt.Println("Password changed")
	case "expand":
		if !f.has("size") {
			return errors.New("usage: espcrypt vault expand <vault> --size 20GB")
		}
		mb, err := parseSize(f.val["size"])
		if err != nil {
			return err
		}
		if bs, err = unlockFor(v, bs); err != nil {
			return err
		}
		pw := ""
		if v.HasPassword {
			if pw, err = vaultPassword("Password of " + v.Name + ": "); err != nil {
				return err
			}
		}
		if err := yes(f, "Replace "+v.Name+" by a larger copy? The recycle bin in it is not copied, and a hidden volume made with VeraCrypt itself is lost."); err != nil {
			return err
		}
		err = manager(bs).Expand(ctx, v.ID, pw, mb)
		endReport()
		if err != nil {
			return err
		}
		fmt.Println(v.Name, "is", vault.SizeText(int64(mb)<<20), "now")
	case "rekey":
		size, err := keyfileLength(f)
		if err != nil {
			return err
		}
		if bs, err = unlockFor(v, bs); err != nil {
			return err
		}
		pw := ""
		if v.HasPassword {
			if pw, err = vaultPassword("Password of " + v.Name + ": "); err != nil {
				return err
			}
		}
		left, err := manager(bs).NewKeyfile(ctx, v.ID, pw, size)
		endReport()
		if err != nil {
			return err
		}
		fmt.Println(v.Name, "has a new keyfile; nothing in it changed")
		if left != "" {
			fmt.Println(left)
		}
	}
	return nil
}

func keyfileLength(f *flagSet) (int, error) {
	n, err := f.number("keyfile", 0)
	if err == nil && f.has("keyfile") && !slices.Contains(vault.KeyfileSizes, n) {
		err = errors.New("--keyfile is 32, 64 or 256 (bytes)")
	}
	return n, err
}

func newVaultCmd(ctx context.Context, f *flagSet, bs []*board) error {
	name := strings.Join(f.args, " ")
	if strings.TrimSpace(name) == "" {
		return errors.New("usage: espcrypt vault new <name> [--size 1GB] [--password]")
	}
	mb, err := parseSize(f.get("size", "1 GB"))
	if err != nil {
		return err
	}
	pim, err := f.number("pim", 0)
	if err != nil {
		return err
	}
	keyfile, err := keyfileLength(f)
	if err != nil {
		return err
	}
	if !veracrypt.Detect().Installed {
		return errors.New("vaults need VeraCrypt: run `espcrypt veracrypt install`")
	}
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	req := vault.CreateRequest{Name: name, SizeMB: mb, Encryption: f.val["encryption"], Hash: f.val["hash"],
		Filesystem: f.val["filesystem"], PIM: pim, FullFormat: f.has("full"), KeyfileSize: keyfile}
	if f.has("path") {
		req.Path = absPath(f.val["path"])
	}
	if f.has("password") {
		if req.Password, err = newSecret("Password for the vault: ", "ESPCRYPT_VAULT_PASSWORD"); err != nil {
			return err
		}
		if req.Password == "" {
			return errors.New("the password is empty; leave --password out for a vault with only a keyfile")
		}
	}
	v, err := manager([]*board{b}).Create(ctx, req)
	endReport()
	if err != nil {
		return err
	}
	fmt.Println(v.Name, "made in", v.Path, "and open at", v.MountPoint)
	return nil
}

func absPath(p string) string {
	p = cleanPath(p)
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// unlockFor reaches and unlocks the board that holds the keyfile of v, or else
// the other board of the mirror, which holds the same one.
func unlockFor(v vault.View, bs []*board) ([]*board, error) {
	if wifiHost != "" || !vaultBoardOnUSB(bs, v.DeviceSerial) {
		if ws, _ := wirelessBoards(bs, ""); len(ws) > 0 {
			bs = append(append([]*board{}, bs...), ws...)
		}
	}
	for _, b := range bs {
		if b.st.DeviceID != "" && strings.Contains(v.DeviceSerial, b.st.DeviceID) {
			return bs, ensureUnlocked(b)
		}
	}
	for _, b := range bs {
		if mirrorPartners(v.DeviceSerial, serialKey(b.st)) {
			return bs, ensureUnlocked(b)
		}
	}
	return bs, nil
}

// vaultPassword asks for the password of a vault. Scripts give it in
// ESPCRYPT_VAULT_PASSWORD; ESPCRYPT_PASSPHRASE also works when there is no
// terminal to ask on, as it always did.
func vaultPassword(prompt string) (string, error) {
	if p := os.Getenv("ESPCRYPT_VAULT_PASSWORD"); p != "" {
		return p, nil
	}
	if p := os.Getenv("ESPCRYPT_PASSPHRASE"); p != "" && !interactive() {
		return p, nil
	}
	return secret(prompt)
}

// openFile opens a vault file that may not be in the list yet.
func openFile(path string, f *flagSet, bs []*board) error {
	id, err := f.number("keyfile", -1)
	if err != nil {
		return err
	}
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	pw := ""
	if f.has("password") {
		if pw, err = vaultPassword("Password of the vault: "); err != nil {
			return err
		}
	}
	r, err := manager([]*board{b}).OpenFile(context.Background(), absPath(path), pw, id, pw != "")
	if err != nil {
		if pw == "" {
			return fmt.Errorf("%w\nIf this vault has a password, add --password", err)
		}
		return err
	}
	if r.Vault == nil {
		fmt.Println("More than one keyfile can belong to this vault. Choose one with --keyfile:")
		for _, c := range r.Choices {
			fmt.Printf("  %d  %s\n", c.ID, c.Label)
		}
		return nil
	}
	fmt.Println(r.Vault.Name, "open at", r.Vault.MountPoint)
	return nil
}

func veracryptCmd(a []string) error {
	if cmd, _ := sub(a, "install"); cmd == "install" {
		err := veracrypt.Install(context.Background(), report)
		endReport()
		if err != nil {
			return err
		}
		veracrypt.InvalidateDetect()
	}
	vc := veracrypt.Detect()
	switch {
	case vc.Broken:
		fmt.Println(vc.BrokenReason)
	case vc.Installed:
		fmt.Println(strings.Join(strings.Fields("VeraCrypt "+vc.Version+" "+vc.Fuse), " "))
		if vc.Outdated {
			fmt.Println("This version can leave a closed vault readable until you restart, and makes macOS say there is a problem with the server fuse-t. Update it with: espcrypt veracrypt install")
		}
	default:
		fmt.Println("VeraCrypt is not installed (espcrypt veracrypt install)")
	}
	return nil
}

// ---- wireless ----

func wifiCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "on off name retry remove")
	f, err := parseFlags(rest, "", "keep-password")
	if err != nil {
		return err
	}
	if cmd == "" {
		return wifiStatus(arg(f.args, 0), bs)
	}
	b, err := pickUSB(bs, "")
	if err != nil {
		return err
	}
	var body map[string]any
	switch cmd {
	case "remove":
		return removeComputer(b, strings.Join(f.args, " "))
	case "name":
		body = map[string]any{"features": map[string]bool{}, "newName": true}
	case "off":
		body = map[string]any{"features": map[string]bool{"wifiMirror": false}}
	case "retry":
		r, err := readRadio(b)
		if err != nil {
			return err
		}
		body = map[string]any{"features": r.Features}
	case "on":
		body = map[string]any{"features": map[string]bool{"wifiMirror": true}}
		if ssid := strings.Join(f.args, " "); ssid != "" {
			body["ssid"] = ssid
			if !f.has("keep-password") {
				pw, err := secret("Password of " + ssid + " (empty keeps the saved one): ")
				if err != nil {
					return err
				}
				if pw != "" {
					body["password"] = pw
				}
			}
		} else if r, err := readRadio(b); err != nil {
			return err
		} else if r.SSID == "" {
			return errors.New("name the network: espcrypt wifi on <network>")
		}
	}
	fmt.Fprintf(os.Stderr, "Press BOOT on %s if it blinks white...\n", b.label())
	if err := setRadio(b, body); err != nil {
		return err
	}
	fmt.Println(b.label(), "saved its wireless settings and restarts")
	return nil
}

func wifiStatus(sel string, bs []*board) error {
	b, err := pick(bs, sel)
	if err != nil {
		return err
	}
	r, err := readRadio(b)
	if err != nil {
		return err
	}
	fmt.Println(b.label()+":", radioLine(r))
	if r.SafeMode {
		fmt.Println("Wireless is off after repeated crashes: `espcrypt wifi retry` turns it on again.")
	}
	if r.TooWarm {
		fmt.Println("Wi-Fi is off for a while because the espvault got too warm. It comes back by itself.")
	}
	if len(r.Clients) == 0 {
		return nil
	}
	own := knownPairings()[strings.ToUpper(b.st.DeviceID)].KeyID
	var rows []string
	for _, c := range r.Clients {
		id := c.KeyID
		if c.KeyID == own {
			id += "  (this computer)"
		}
		rows = append(rows, c.Label+"\t"+id)
	}
	return table("PAIRED COMPUTER\tID", rows)
}

func removeComputer(b *board, name string) error {
	r, err := readRadio(b)
	if err != nil {
		return err
	}
	for _, c := range r.Clients {
		if !strings.EqualFold(c.KeyID, name) && !strings.EqualFold(c.Label, name) {
			continue
		}
		if err := sureOn(b, c.Label+" can no longer reach this board over Wi-Fi."); err != nil {
			return err
		}
		if err := removeClient(b, c.KeyID); err != nil {
			return err
		}
		fmt.Println(c.Label, "removed")
		return nil
	}
	return fmt.Errorf("no paired computer %q (espcrypt wifi lists them)", name)
}

// ---- mirror ----

func mirrorCmds(a []string, bs []*board) error {
	cmd, rest := sub(a, "start swap stop keep")
	ctx := context.Background()
	switch cmd {
	case "start":
		if len(rest) < 2 {
			return errors.New("usage: espcrypt mirror start <main board> <backup board>")
		}
		if appRunning() {
			return errAppRunning
		}
		all := bs
		if ws, _ := wirelessBoards(bs, ""); len(ws) > 0 {
			all = append(append([]*board{}, bs...), ws...)
		}
		main, err := pickFrom(all, rest[0])
		if err != nil {
			return err
		}
		other, err := pickFrom(all, rest[1])
		if err != nil {
			return err
		}
		if main == other {
			return errors.New("name two different boards")
		}
		if err := sureOn(main, "Everything on "+other.label()+" is replaced by the data on "+main.label()+"."); err != nil {
			return err
		}
		msg, err := startMirror(ctx, manager(all), main, other)
		if err != nil {
			return err
		}
		fmt.Println(msg)
	case "keep":
		side := strings.ToLower(arg(rest, 0))
		if side != "main" && side != "backup" {
			return errors.New("usage: espcrypt mirror keep main|backup")
		}
		s, err := mirrorCheck(bs)
		if err != nil {
			return err
		}
		defer s.close()
		var keeper *board
		if side == "main" && s.main != nil && s.main.dev != nil {
			keeper = &board{dev: s.main.dev, st: s.main.st}
		} else if side == "backup" && s.backup != nil && s.backup.dev != nil {
			keeper = &board{dev: s.backup.dev, st: s.backup.st}
		}
		if err := sureOn(keeper, "The other board is overwritten with the data of "+side+"."); err != nil {
			return err
		}
		msg, err := s.keep(ctx, manager(bs), side)
		if err != nil {
			return err
		}
		fmt.Println(msg)
	case "swap", "stop":
		c := currentMirror()
		if c.Main == "" {
			return errors.New("no mirror set up")
		}
		if appRunning() {
			return errAppRunning
		}
		msg := "Main and backup swapped"
		c = c.swapped()
		if cmd == "stop" {
			c, msg = mirrorCfg{}, "Mirror stopped; both boards keep their data"
		}
		if err := saveMirror(c); err != nil {
			return err
		}
		fmt.Println(msg)
	default:
		return mirrorCmd(false, bs)
	}
	return nil
}

// ---- backup ----

func backupCmd(a []string, bs []*board) error {
	switch cmd, rest := sub(a, "daily server get"); cmd {
	case "daily":
		return backupDailyCmd(bs)
	case "server":
		return backupServerCmd(rest, bs)
	case "get":
		return backupGetCmd(rest, bs)
	}
	b, err := pick(bs, "")
	if err != nil {
		return err
	}
	// Only unlocked does the backup hold the passkeys and codes too.
	if b.st.Passkey || b.st.TOTP {
		if err := ensureUnlocked(b); err != nil {
			return err
		}
	}
	path, note, err := saveBackup(b, cleanPath(or(arg(a, 0), ".")))
	if err != nil {
		return err
	}
	noteBackup(b)
	fmt.Println("Saved " + path + note)
	return nil
}

type openedBackup struct {
	file    *backup.File
	opened  *backup.Opened
	entries []backup.Entry
	sealed  []byte
	pass    string
}

func openBackupFile(path string) (*openedBackup, error) {
	if path == "" {
		return nil, errors.New("name the backup file")
	}
	f, sealed, err := readBackup(path)
	if err != nil {
		return nil, err
	}
	pass := os.Getenv("ESPCRYPT_BACKUP_PASSPHRASE")
	if pass == "" {
		if pass, err = secret("Passphrase of the backup (in use on " + f.Created + "): "); err != nil {
			return nil, err
		}
	}
	o, entries, err := backup.Decrypt(f, sealed, pass)
	if err != nil {
		return nil, err
	}
	return &openedBackup{f, o, entries, sealed, pass}, nil
}

func backupShowCmd(a []string) error {
	o, err := openBackupFile(arg(a, 0))
	if err != nil {
		return err
	}
	defer o.opened.Wipe()
	fmt.Printf("%s %s, made %s\n", o.file.Chip, o.file.DeviceID, o.file.Created)
	var rows []string
	for _, e := range o.entries {
		rows = append(rows, fmt.Sprintf("%d\t%s\t%s\t%d", e.Index+1, e.Label, e.Kind, e.Bytes))
	}
	if o.file.Passkeys != "" {
		rows = append(rows, "-\tPasskeys\tpasskeys\t-")
	}
	if o.file.Slots != "" {
		rows = append(rows, fmt.Sprintf("-\t%d codes and passwords\tcodes\t-", o.file.SlotCount))
	}
	return table("NR\tNAME\tKIND\tBYTES", rows)
}

func restoreCmd(a []string, bs []*board) error {
	f, err := parseFlags(a, "only", "no-passkeys no-codes")
	if err != nil {
		return err
	}
	o, err := openBackupFile(arg(f.args, 0))
	if err != nil {
		return err
	}
	defer o.opened.Wipe()
	b, err := pick(bs, "")
	if err != nil {
		return err
	}
	ctx, vm := context.Background(), manager([]*board{b})
	warn := fmt.Sprintf("Everything on %s is replaced by the backup of %s %s from %s.", b.label(), o.file.Chip, short(o.file.DeviceID), o.file.Created)
	if len(f.val) == 0 {
		if err := sureOn(b, warn+" Afterwards it opens with the passphrase of the backup."); err != nil {
			return err
		}
		msg, rest, err := restoreAll(ctx, vm, b, o.file, o.sealed)
		if err != nil {
			return err
		}
		fmt.Println(msg)
		if rest.empty() {
			return nil
		}
		if err := b.dev.Unlock(o.pass); err != nil {
			return fmt.Errorf("the passkeys and codes are not restored yet: %w", err)
		}
		fmt.Println(rest.putBack(b))
		return nil
	}
	var picked []int
	if !f.has("only") {
		for i := range o.entries {
			picked = append(picked, i)
		}
	} else {
		for _, n := range strings.Split(f.val["only"], ",") {
			e, err := findNamed(o.entries, strings.TrimSpace(n), "entry", func(e backup.Entry) string { return e.Label }, func(e backup.Entry) int { return e.Index + 1 })
			if err != nil {
				return err
			}
			picked = append(picked, e.Index)
		}
	}
	if err := sureOn(b, fmt.Sprintf("%s %d of %d entries are put back; the board keeps its own passphrase.", warn, len(picked), len(o.entries))); err != nil {
		return err
	}
	var target string
	if b.st.Initialized {
		target, err = passphrase("Passphrase of " + b.label() + ": ")
	} else {
		target, err = askNewPassphrase()
	}
	if err != nil {
		return err
	}
	msg, err := restoreSome(ctx, vm, b, o.opened, picked, !f.has("no-passkeys") && o.file.Passkeys != "", !f.has("no-codes") && o.file.Slots != "", target)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

// ---- firmware ----

func portsCmd() error {
	ports, err := esp.ListPorts()
	if err != nil {
		return err
	}
	var rows []string
	for _, p := range boardPorts(ports) {
		what := or(p.Product, p.Kind)
		switch {
		case p.Vault:
			what = "espvault"
		case p.Passkey:
			what = "security key"
		}
		rows = append(rows, p.Name+"\t"+what+"\t"+p.Serial)
	}
	if len(rows) == 0 {
		fmt.Println("No ESP32 on USB. Hold BOOT while plugging it in if it does not show.")
		return nil
	}
	return table("PORT\tBOARD\tSERIAL", rows)
}

func flashPort(a []string) (string, error) {
	if arg(a, 0) != "" {
		return a[0], nil
	}
	ports, err := esp.ListPorts()
	if err != nil {
		return "", err
	}
	fit := boardPorts(ports)
	if len(fit) != 1 {
		return "", fmt.Errorf("%d ESP32 boards on USB: name the port (espcrypt ports)", len(fit))
	}
	return fit[0].Name, nil
}

func resetMode(s string) (esp.ResetMode, error) {
	for _, m := range resetModes {
		if strings.EqualFold(or(s, resetModes[0].flag), m.flag) {
			return m.mode, nil
		}
	}
	return "", errors.New("--reset is auto, usb, uart or manual")
}

func chipCmd(a []string) error {
	f, err := parseFlags(a, "reset", "")
	if err != nil {
		return err
	}
	mode, err := resetMode(f.val["reset"])
	if err != nil {
		return err
	}
	port, err := flashPort(f.args)
	if err != nil {
		return err
	}
	info, err := chipInfo(port, mode)
	if err != nil {
		return err
	}
	fmt.Println(info)
	return nil
}

func releasesCmd() error {
	list, err := firmware.List()
	if err != nil {
		return err
	}
	var rows []string
	for _, r := range list {
		rows = append(rows, fmt.Sprintf("%s\t%s\t%s\t%s", firmware.DisplayName(r.Firmware), r.Chip, r.Version, r.Built))
	}
	if err := firmware.LastError(); err != nil {
		fmt.Fprintln(os.Stderr, "Could not check for a newer release:", err)
	}
	return table("FIRMWARE\tCHIP\tVERSION\tBUILT", rows)
}

// updateCmd: espcrypt update [image|latest] [board]. Without an image it
// installs the latest release when that is newer.
func updateCmd(a []string, bs []*board) error {
	file, sel := arg(a, 0), arg(a, 1)
	b, err := pickUSB(bs, sel)
	if err != nil {
		// A board whose update broke off waits in its recovery.
		rec, st, none := firmware.FindRecovery("", 0)
		if none != nil {
			return err
		}
		defer rec.Close()
		fmt.Fprintln(os.Stderr, st.DeviceID+" is in its recovery; putting the firmware back. Its data stays.")
		err = firmware.Restore(rec, st, func(done, total int) { report("Uploading signed firmware…", done, total) })
		endReport()
		if err == nil {
			fmt.Println("Firmware put back; the board restarts")
		}
		return err
	}
	var data []byte
	if file != "" && file != "latest" {
		if data, err = os.ReadFile(cleanPath(file)); err != nil {
			return err
		}
	} else {
		list, err := firmware.List()
		if err != nil {
			return err
		}
		if r, ok := latestFor(list, b.st); ok && file == "" && !firmware.Newer(r.Version, b.st.Version) {
			fmt.Printf("%s already runs %s %s (`espcrypt update latest` installs it again)\n", b.label(), firmware.DisplayName(r.Firmware), b.st.Version)
			return nil
		}
	}
	msg, err := updateFirmware(context.Background(), manager(bs), b, data)
	endReport()
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

func installCmd(a []string) error {
	f, err := parseFlags(a, "firmware file baud reset", "keep no-touch")
	if err != nil {
		return err
	}
	j := flashJob{keep: f.has("keep"), noTouch: f.has("no-touch")}
	if j.mode, err = resetMode(f.val["reset"]); err != nil {
		return err
	}
	if j.baud, err = f.number("baud", 460800); err != nil {
		return err
	}
	switch strings.ToLower(f.val["firmware"]) {
	case "":
	case "full":
		j.fw = firmware.VaultKey
	case "lite":
		j.fw = firmware.Vault
	default:
		return errors.New("--firmware is full or lite")
	}
	if f.has("file") {
		if j.image, err = os.ReadFile(cleanPath(f.val["file"])); err != nil {
			return err
		}
	}
	if j.port, err = flashPort(f.args); err != nil {
		return err
	}
	if !j.keep {
		if err := sureOn(nil, "The board on "+j.port+" is erased: keyfiles, SSH keys, passkeys and codes on it are lost."); err != nil {
			return err
		}
	}
	bs, err := boards()
	if err != nil {
		return err
	}
	defer closeAll(bs)
	for _, b := range bs {
		if !strings.EqualFold(b.port, j.port) {
			continue
		}
		if err := closeVaultsOf(context.Background(), manager(bs), b); err != nil {
			return err
		}
		b.dev.Close()
	}
	msg, err := j.flash(func(s string) { fmt.Fprintln(os.Stderr, s) })
	endReport()
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

// ---- settings and updates ----

func settingsCmd(a []string) error {
	if len(a) == 0 {
		raw := loadRawSettings()
		rows := []string{"folder\t" + mountFolder(raw) + "\tWhere vaults open"}
		for _, s := range appSettings {
			rows = append(rows, s.name+"\t"+onWord(s.on(raw))+"\t"+s.label)
		}
		dir, keep := backupSettings(raw)
		rows = append(rows, "lock-after\t"+lockAfterText(lockAfter(raw))+"\tLock when nobody used the computer for this long",
			"backup-folder\t"+dir+"\tWhere daily backups go", fmt.Sprintf("backup-keep\t%d\tHow many daily backups of a board stay", keep))
		return table("SETTING\tNOW\tWHAT", rows)
	}
	if len(a) > 1 && appRunning() {
		return errAppRunning
	}
	if len(a) == 1 && strings.EqualFold(a[0], "folder") {
		fmt.Println(mountFolder(loadRawSettings()))
		return nil
	}
	if strings.EqualFold(a[0], "folder") {
		p := ""
		if arg(a, 1) != "" && arg(a, 1) != "default" {
			p = absPath(a[1])
		}
		if err := setAppSetting("mountBase", p); err != nil {
			return err
		}
		fmt.Println("Vaults open in", mountFolder(loadRawSettings()))
		return nil
	}
	if strings.EqualFold(a[0], "lock-after") {
		if len(a) > 1 {
			if err := setLockAfter(a[1]); err != nil {
				return err
			}
		}
		fmt.Println("Lock when nobody used the computer for:", lockAfterText(lockAfter(loadRawSettings())))
		return nil
	}
	if name := strings.ToLower(a[0]); name == "backup-folder" || name == "backup-keep" {
		if len(a) > 1 {
			var err error
			switch {
			case name == "backup-keep":
				err = setBackupKeep(a[1])
			case a[1] == "" || a[1] == "default":
				err = setBackupFolder("")
			default:
				err = setBackupFolder(absPath(a[1]))
			}
			if err != nil {
				return err
			}
		}
		dir, keep := backupSettings(loadRawSettings())
		fmt.Printf("Daily backups go to %s; the last %d of a board stay\n", dir, keep)
		return nil
	}
	names := []string{"folder", "lock-after", "backup-folder", "backup-keep"}
	for _, s := range appSettings {
		if !strings.EqualFold(s.name, a[0]) {
			names = append(names, s.name)
			continue
		}
		if len(a) == 1 {
			fmt.Println(s.label+":", onWord(s.on(loadRawSettings())))
			return nil
		}
		on, err := onOff(a[1])
		if err != nil {
			return err
		}
		if err := s.set(on); err != nil {
			return err
		}
		fmt.Println(s.label+":", onWord(on))
		return nil
	}
	return fmt.Errorf("no setting %q (%s)", a[0], strings.Join(names, ", "))
}

func selfUpdateCmd(a []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if cmd, _ := sub(a, "check"); cmd == "check" {
		rel, err := latestRelease(ctx)
		if err != nil {
			return err
		}
		latest := strings.TrimPrefix(rel.Tag, "v")
		if version != "dev" && !firmware.Newer(latest, version) {
			fmt.Println("espcrypt", version, "is up to date")
		} else {
			fmt.Printf("espcrypt %s is available (this is %s); `espcrypt self-update` installs it\n", latest, version)
		}
		return nil
	}
	msg, err := updateSelf(ctx)
	endReport()
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

func appUpdateCmd() error {
	if err := sureOn(nil, "The espcrypt app is closed and replaced by the latest release. Close your vaults first."); err != nil {
		return err
	}
	msg, err := updateApp(context.Background())
	endReport()
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

// ---- RSA keys ----

func rsaCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list new generate import public sign verify export-private pgp-public pgp-sign pgp-verify rename delete")
	f, err := parseFlags(rest, "bits name passphrase out sig type", "openssh pem")
	if err != nil {
		return err
	}
	sel := ""
	if cmd == "" || cmd == "list" {
		sel = arg(f.args, 0)
	}
	b, err := unlockedBoard(bs, sel)
	if err != nil {
		return err
	}
	if st, err := b.dev.CachedStatus(10 * time.Second); err == nil && st.Version != "" && !st.RSAKeys {
		return fmt.Errorf("%s runs firmware %s, which has no keys yet (espcrypt update)", b.label(), st.Version)
	}
	switch cmd {
	case "new", "generate":
		name := strings.TrimSpace(strings.Join(f.args, " "))
		if name == "" {
			return errors.New("usage: espcrypt rsa generate <name> [--type rsa|ed25519|p256|p384] [--bits 2048|3072|4096]")
		}
		bits, err := f.number("bits", 2048)
		if err != nil {
			return err
		}
		alg := strings.ToLower(or(f.val["type"], espcrypt.AlgRSA))
		if alias, ok := map[string]string{"p-256": "p256", "p-384": "p384", "ecdsa": "p256", "ed": "ed25519"}[alg]; ok {
			alg = alias
		}
		if !slices.Contains(espcrypt.KeyAlgs, alg) {
			return errors.New("--type is rsa, ed25519, p256 or p384")
		}
		if alg != espcrypt.AlgRSA && !slices.Contains(b.st.KeyTypes, alg) {
			return fmt.Errorf("firmware %s makes no %s keys yet (espcrypt update)", b.st.Version, espcrypt.AlgName(alg, 0))
		}
		if alg == espcrypt.AlgRSA {
			fmt.Fprintf(os.Stderr, "Making an RSA-%d key with the chip's RSA hardware…\n", bits)
		} else {
			fmt.Fprintf(os.Stderr, "Making an %s key on the board…\n", espcrypt.AlgName(alg, 0))
		}
		k, millis, err := b.dev.GenerateKey(name, alg, bits)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Done in %.1f s on the board\n", float64(millis)/1000)
		fmt.Print(espcrypt.RSAPublicPEM(k.Public))
		return nil
	case "import":
		path := arg(f.args, 0)
		if path == "" {
			return errors.New("usage: espcrypt rsa import <file|-> [--name <name>] [--passphrase <p>]")
		}
		var data []byte
		if path == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(cleanPath(path))
		}
		if err != nil {
			return err
		}
		defer func() {
			for i := range data {
				data[i] = 0
			}
		}()
		name := f.val["name"]
		if name == "" && path != "-" {
			name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		}
		if strings.TrimSpace(name) == "" {
			return errors.New("give the key a name with --name")
		}
		pass := f.val["passphrase"]
		parsed, err := espcrypt.ParseRSAKey(data, pass)
		if errors.Is(err, espcrypt.ErrPassphraseNeeded) && path != "-" {
			if pass, err = secret("Passphrase of the key file: "); err != nil {
				return err
			}
			parsed, err = espcrypt.ParseRSAKey(data, pass)
		}
		if err != nil {
			return err
		}
		defer parsed.Wipe()
		k, err := b.dev.ImportRSAKey(name, parsed.DER)
		if err != nil {
			return err
		}
		kind := "public key"
		if parsed.Private {
			kind = "private key"
		}
		fmt.Printf("%s %s %q stored on %s (%s)\n", k.AlgName(), kind, name, b.label(), espcrypt.RSAFingerprint(k.Public))
		if parsed.Cert != nil && b.st.Certificates {
			if err := b.dev.SetCertificate(k, parsed.Cert); err != nil {
				fmt.Fprintln(os.Stderr, "The certificate in the file was not attached:", err)
			} else {
				fmt.Println("Its certificate is attached too")
			}
		}
		return nil
	}
	keys, err := b.dev.ListRSAKeys()
	if err != nil {
		return err
	}
	if cmd == "pgp-verify" {
		text, err := readInput(arg(f.args, 0))
		if err != nil {
			return err
		}
		res, err := pgpkey.Verify(keys, string(text))
		if err != nil {
			return err
		}
		if !res.Valid {
			return fmt.Errorf("NOT valid: the message was changed, or the signature does not belong to %q", res.Key)
		}
		fmt.Fprintf(os.Stderr, "Valid signature by %q (%s), signed %s\n", res.Key, res.Fingerprint, res.Signed)
		fmt.Print(res.Message)
		return nil
	}
	if cmd == "" || cmd == "list" {
		if len(keys) == 0 {
			fmt.Println("No keys (espcrypt rsa generate <name> [--type ed25519], espcrypt rsa import <file>)")
		}
		for _, k := range keys {
			kind := "public only"
			if k.Private {
				kind = "private"
			}
			cert := ""
			if c := k.Certificate(); c != nil {
				cert = "  cert " + c.Subject.CommonName + " until " + c.NotAfter.Format("2006-01-02")
			}
			fmt.Printf("%-24s %-12s %-11s %-9s %s%s\n", k.Label, k.AlgName(), kind, k.Origin, espcrypt.RSAFingerprint(k.Public), cert)
		}
		return nil
	}
	k, err := findNamed(keys, arg(f.args, 0), "key", func(k espcrypt.RSAKey) string { return k.Label }, func(k espcrypt.RSAKey) int { return k.ID })
	if err != nil {
		return err
	}
	switch cmd {
	case "public":
		out := espcrypt.RSAPublicPEM(k.Public)
		if f.val["openssh"] != "" {
			out = espcrypt.RSAPublicOpenSSH(k.Public, strings.ReplaceAll(k.Label, " ", "-")+"@espcrypt") + "\n"
		}
		if p := f.val["out"]; p != "" {
			return os.WriteFile(cleanPath(p), []byte(out), 0o644)
		}
		fmt.Print(out)
		return nil
	case "sign":
		file := arg(f.args, 1)
		if file == "" {
			return errors.New("usage: espcrypt rsa sign <name> <file> [--out <file.sig>]")
		}
		content, err := os.ReadFile(cleanPath(file))
		if err != nil {
			return err
		}
		var sig []byte
		how := "SHA-256, PKCS#1 v1.5"
		switch k.Alg {
		case espcrypt.AlgEd25519:
			sum := sha512.Sum512(content)
			sig, err = b.dev.SignMessage(k, sum[:])
			how = "Ed25519 over SHA-512"
		case espcrypt.AlgP384:
			sum := sha512.Sum384(content)
			sig, err = b.dev.SignRSA(k, crypto.SHA384, sum[:])
			how = "ECDSA, SHA-384"
		case espcrypt.AlgP256:
			sum := sha256.Sum256(content)
			sig, err = b.dev.SignRSA(k, crypto.SHA256, sum[:])
			how = "ECDSA, SHA-256"
		default:
			sum := sha256.Sum256(content)
			sig, err = b.dev.SignRSA(k, crypto.SHA256, sum[:])
		}
		if err != nil {
			return err
		}
		out := f.val["out"]
		if out == "" {
			out = cleanPath(file) + ".sig"
		}
		if err := os.WriteFile(out, sig, 0o644); err != nil {
			return err
		}
		fmt.Println("Signature ("+how+") saved as", out)
		return nil
	case "verify":
		file := arg(f.args, 1)
		if file == "" {
			return errors.New("usage: espcrypt rsa verify <name> <file> [--sig <file.sig>]")
		}
		sig := f.val["sig"]
		if sig == "" {
			sig = cleanPath(file) + ".sig"
		}
		msg, err := pgpkey.VerifyFile(k, cleanPath(file), cleanPath(sig))
		if err != nil {
			return err
		}
		fmt.Println(msg)
		return nil
	case "pgp-public":
		key, err := pgpkey.PublicKey(b.dev, k)
		if err != nil {
			return err
		}
		if p := f.val["out"]; p != "" {
			return os.WriteFile(cleanPath(p), []byte(key.Armored), 0o644)
		}
		fmt.Fprintln(os.Stderr, "PGP fingerprint", key.Fingerprint)
		fmt.Print(key.Armored)
		return nil
	case "pgp-sign":
		text, err := readInput(arg(f.args, 1))
		if err != nil {
			return err
		}
		out, err := pgpkey.Sign(b.dev, k, string(text))
		if err != nil {
			return err
		}
		if p := f.val["out"]; p != "" {
			return os.WriteFile(cleanPath(p), []byte(out), 0o644)
		}
		fmt.Print(out)
		return nil
	case "export-private":
		if !k.Private {
			return errors.New("only the public part of this key is stored")
		}
		out := f.val["out"]
		if out == "" {
			return errors.New("usage: espcrypt rsa export-private <name> --out <file> [--openssh]")
		}
		if err := sureOn(nil, "The private key of "+k.Label+" is saved to "+out+" WITHOUT any protection: whoever gets that file can sign as you."); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, bootHint(b))
		der, err := b.dev.ExportRSAPrivateKey(k)
		if err != nil {
			return err
		}
		defer clear(der)
		var data []byte
		if f.val["openssh"] != "" {
			parsed, err := x509.ParsePKCS8PrivateKey(der)
			if err != nil {
				return err
			}
			block, err := ssh.MarshalPrivateKey(parsed, strings.ReplaceAll(k.Label, " ", "-")+"@espcrypt")
			if err != nil {
				return err
			}
			data = pem.EncodeToMemory(block)
		} else {
			data = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		}
		defer clear(data)
		if err := os.WriteFile(cleanPath(out), data, 0o600); err != nil {
			return err
		}
		fmt.Println("Private key saved (unprotected) to", out)
		return nil
	case "rename":
		return renameObject(b, k.ID, f.args[1:])
	case "delete":
		what := "The public key " + k.Label + " is erased from " + b.label() + "."
		if k.Private {
			what = "The private key " + k.Label + " is erased from " + b.label() + ". Unless you kept a copy or a backup, it is gone."
		}
		if err := sureOn(b, what); err != nil {
			return err
		}
		if err := b.dev.DeleteDataObject(k.ID); err != nil {
			return err
		}
		fmt.Println("Key", k.Label, "deleted")
		return nil
	}
	return nil
}

// readInput reads a file, or standard input for "-" or nothing.
func readInput(path string) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(cleanPath(path))
}

// ---- secure boot ----

func secureBootCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "status chip-key enable")
	b, err := pick(bs, arg(rest, 0))
	if err != nil {
		return err
	}
	st := b.st
	fmt.Printf("%s: chip key %s, secure boot %s\n", b.label(), chipKeyState(st), onOffText(st.SecureBoot))
	if cmd == "" || cmd == "status" {
		return nil
	}
	switch {
	case firmware.SecureBootChips[st.Chip] == 0:
		return errors.New("only the ESP32-S3 and ESP32-C3 have the chip key and secure boot")
	case !st.Hardening:
		return fmt.Errorf("firmware %s cannot do this yet (espcrypt update)", st.Version)
	case remote(b):
		return errors.New("connect the board with USB: this is never done over Wi-Fi")
	}
	if err := ensureUnlocked(b); err != nil {
		return err
	}
	hs, err := b.dev.HardenState()
	if err != nil {
		return err
	}
	chipKey := cmd == "chip-key"
	if chipKey && hs.ChipKey {
		return errors.New("the chip key is already on")
	}
	if !chipKey && hs.SecureBoot {
		return errors.New("secure boot is already on")
	}
	if !chipKey && !hs.ChipKey {
		return errors.New("turn on the chip key first: espcrypt secure-boot chip-key")
	}
	if blocked := map[bool]string{true: hs.ChipKeyBlocked, false: hs.SecureBootBlocked}[chipKey]; blocked != "" {
		return errors.New(blocked)
	}
	var image []byte
	if !chipKey {
		var release string
		if image, release, err = firmware.SecureBootloader(st.Chip); err != nil {
			return err
		}
		fmt.Println("Secure boot bootloader of", release, "checked")
	}
	what := "A random secret is burned into the chip's eFuses; its data is then sealed with it and opens on this chip only."
	if !chipKey {
		what = "The chip will only ever start firmware signed by espcrypt."
	}
	if err := sureOn(nil, what+" This is permanent. Have a recent backup."); err != nil {
		return err
	}
	fmt.Println(bootHint(b))
	if chipKey {
		err = b.dev.BurnChipKey()
	} else {
		err = b.dev.InstallSecureBootloader(image)
	}
	if err != nil {
		return err
	}
	fmt.Println("Done; the board restarts. Leave it plugged in…")
	nb, ok := waitRestarted(b, 90*time.Second)
	if !ok {
		return errors.New("the board did not come back; unplug it, plug it in again and run espcrypt secure-boot")
	}
	fmt.Printf("%s is back: chip key %s, secure boot %s\n", nb.label(), chipKeyState(nb.st), onOffText(nb.st.SecureBoot))
	if chipKey && chipKeyState(nb.st) != "on" || !chipKey && !nb.st.SecureBoot {
		return errors.New("the step did not take; see espcrypt info")
	}
	return nil
}

// waitRestarted lets go of a board that restarts and waits until it answers on
// USB again. The board it returns is closed: only its status counts.
func waitRestarted(b *board, wait time.Duration) (*board, bool) {
	b.dev.Close()
	time.Sleep(2 * time.Second)
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(time.Second) {
		found, _ := boards()
		closeAll(found)
		for _, nb := range found {
			if nb.st.DeviceID == b.st.DeviceID {
				return nb, true
			}
		}
	}
	return nil, false
}

// resetCmd erases everything on a board, for its next owner. The board does it
// itself, so it needs no passphrase and also works with secure boot on.
func resetCmd(a []string, bs []*board) error {
	b, err := pickUSB(bs, arg(a, 0))
	if err != nil {
		return err
	}
	if remote(b) {
		return errors.New("a reset only goes over USB: plug the espvault in with a cable")
	}
	if !b.st.FactoryReset {
		return fmt.Errorf("firmware %s cannot do this yet (espcrypt update)", b.st.Version)
	}
	if err := sureOn(nil, "Everything on "+b.label()+" is erased for good: keyfiles, SSH keys, passwords, codes, passkeys, Wi-Fi and the passphrase. A vault whose keyfile is only on it can never be opened again."); err != nil {
		return err
	}
	if err := closeVaultsOf(context.Background(), manager(bs), b); err != nil {
		return err
	}
	fmt.Println("Press BOOT on the board, then hold BOOT for 5 seconds (within 30 seconds)…")
	if err := b.dev.FactoryReset(); err != nil {
		return err
	}
	if err := forgetBoard(b); err != nil {
		fmt.Fprintln(os.Stderr, "What this computer kept for the board could not be removed:", err)
	}
	fmt.Println("The board restarts and erases itself, which can take two minutes. Leave it plugged in…")
	nb, ok := waitRestarted(b, 3*time.Minute)
	if !ok {
		return errors.New("the board did not come back; unplug it, plug it in again and run espcrypt info")
	}
	if nb.st.Initialized {
		return errors.New("the board came back, but it is not empty; run espcrypt reset again")
	}
	fmt.Println(nb.label(), "is empty and ready for its next owner")
	return nil
}

// forgetBoard drops what this computer kept to use a board: the passphrase, the
// Wi-Fi pairing, and the mirror, which would fill it again.
func forgetBoard(b *board) error {
	quickunlock.Forget(b.st.DeviceID)
	id := strings.ToUpper(b.st.DeviceID)
	if s := loadCLIStore(); s.Pairings[id].KeyID != "" {
		delete(s.Pairings, id)
		delete(s.Hosts, id)
		if err := s.save(); err != nil {
			return err
		}
	}
	if c := currentMirror(); strings.HasSuffix(strings.ToUpper(c.Main), ":"+id) || strings.HasSuffix(strings.ToUpper(c.Backup), ":"+id) {
		return saveMirror(mirrorCfg{})
	}
	return nil
}

func chipKeyState(st espcrypt.DeviceStatus) string {
	if st.ChipKey == nil || st.ChipKey.State == "" {
		return "absent"
	}
	return st.ChipKey.State
}

func onOffText(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// bootHint says what the board wants for a dangerous step.
func bootHint(b *board) string {
	if b.st.DangerConfirm {
		return "Press BOOT on the board, then hold BOOT for 2 seconds (within 30 seconds)…"
	}
	return "Press BOOT on the board within 30 seconds…"
}
