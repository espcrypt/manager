package main

// The commands for a board and for what is stored on it. Vaults, wireless,
// backup, firmware and settings are in commands_more.go.

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/passkey"
	"espcrypt/internal/quickunlock"
	"espcrypt/internal/slots"
	"espcrypt/internal/sshagent"
	"espcrypt/internal/statickeys"
)

// sub splits "codes add GitHub" into "add" and the rest. The first word is
// only taken when it is one of names; otherwise it is a board.
func sub(a []string, names string) (string, []string) {
	if len(a) > 0 {
		for _, n := range strings.Fields(names) {
			if strings.EqualFold(a[0], n) {
				return n, a[1:]
			}
		}
	}
	return "", a
}

func unlockedBoard(bs []*board, sel string) (*board, error) {
	b, err := pick(bs, sel)
	if err != nil {
		return nil, err
	}
	return b, ensureUnlocked(b)
}

func lockedErr(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "VAULT_LOCKED")
}

// ---- the board ----

func infoCmd(a []string, bs []*board) error {
	b, err := pick(bs, arg(a, 0))
	if err != nil {
		return err
	}
	fmt.Println(boardDetails(boardView{Port: b.port, St: b.st, Remote: remote(b)}))
	return nil
}

func askNewPassphrase() (string, error) {
	pin, err := newSecret("New passphrase (4 to 64 characters): ", "ESPCRYPT_NEW_PASSPHRASE")
	if err != nil {
		return "", err
	}
	return pin, checkPassphrase(pin, pin)
}

func setupCmd(a []string, bs []*board) error {
	b, err := pick(bs, arg(a, 0))
	if err != nil {
		return err
	}
	if b.st.Initialized {
		return errors.New(b.label() + " already has a passphrase (espcrypt passphrase changes it)")
	}
	fmt.Fprintln(os.Stderr, "There is no way to recover a passphrase: without it the data on the board is lost.")
	pin, err := askNewPassphrase()
	if err != nil {
		return err
	}
	if err := setupPassphrase(b, pin); err != nil {
		return err
	}
	fmt.Println(b.label(), "is ready")
	return nil
}

func passphraseCmd(a []string, bs []*board) error {
	b, err := pick(bs, arg(a, 0))
	if err != nil {
		return err
	}
	if !b.st.Initialized {
		return errors.New("this board has no passphrase yet: run `espcrypt setup`")
	}
	old, err := passphrase("Current passphrase for " + b.label() + ": ")
	if err != nil {
		return err
	}
	pin, err := askNewPassphrase()
	if err != nil {
		return err
	}
	if err := changeBoardPassphrase(b, old, pin); err != nil {
		return err
	}
	fmt.Println("Passphrase changed")
	return nil
}

func unlockCmd(a []string, bs []*board) error {
	f, err := parseFlags(a, "", "remember forget")
	if err != nil {
		return err
	}
	b, err := pick(bs, arg(f.args, 0))
	if err != nil {
		return err
	}
	if f.has("forget") {
		quickunlock.Forget(b.st.DeviceID)
		fmt.Println("The passphrase of", b.label(), "is no longer kept on this computer")
		return nil
	}
	if f.has("remember") {
		if appSettingBool("noQuickUnlock") || !quickunlock.Available() {
			return errors.New(or(quickunlock.Name, "quick unlock") + " is not available here, or turned off in the settings")
		}
		pin, err := passphrase("Passphrase for " + b.label() + ": ")
		if err != nil {
			return err
		}
		if err := b.dev.Unlock(pin); err != nil {
			return err
		}
		if err := quickunlock.Save(b.st.DeviceID, []byte(pin)); err != nil {
			return fmt.Errorf("unlocked, but %s could not be set up: %w", quickunlock.Name, err)
		}
		fmt.Println(b.label(), "unlocked; from now on", quickunlock.Name, "is enough")
		return nil
	}
	if b.st.Unlocked {
		fmt.Println(b.label(), "is already unlocked")
		return nil
	}
	if err := ensureUnlocked(b); err != nil {
		return err
	}
	fmt.Println(b.label(), "unlocked")
	return nil
}

func ledCmd(a []string, bs []*board) error {
	var levels, board []string
	reset := false
	for _, x := range a {
		switch {
		case strings.Contains(x, "="):
			levels = append(levels, x)
		case x == "reset":
			reset = true
		default:
			board = append(board, x)
		}
	}
	// What was typed is checked before the board is touched.
	percent := map[string]int{}
	for _, l := range levels {
		name, value, _ := strings.Cut(l, "=")
		pct := atoi(strings.TrimSuffix(value, "%"))
		if pct < 0 || pct > 100 || (pct == 0 && strings.Trim(value, "0%") != "") || value == "" {
			return fmt.Errorf("%s: give a brightness from 0 to 100", name)
		}
		found := false
		for _, st := range ledStates {
			if strings.EqualFold(name, st.id) || strings.EqualFold(name, "all") {
				percent[st.id], found = pct, true
			}
		}
		if !found {
			return fmt.Errorf("no LED state %q (espcrypt led lists them)", name)
		}
	}
	b, err := pick(bs, arg(board, 0))
	if err != nil {
		return err
	}
	s, err := b.dev.LEDSettings()
	if err != nil {
		return err
	}
	if !s.Adjustable {
		return errors.New("this board has no adjustable LED")
	}
	set := map[string]int{}
	if reset {
		set = ledDefaults(s)
	}
	for id, pct := range percent {
		set[id] = ledLevel(pct)
	}
	if len(set) > 0 {
		if s, err = b.dev.SetLEDBrightness(set); err != nil {
			return err
		}
	}
	var rows []string
	for _, st := range ledStates {
		rows = append(rows, fmt.Sprintf("%s\t%s\t%d%%", st.id, st.label, ledBrightness(s, st.id)))
	}
	return table("STATE\tWHEN\tBRIGHTNESS", rows)
}

// ---- codes and passwords ----

// slotStore opens the codes of a board. Only older firmware and espcrypt lite
// keep them in the vault, so the passphrase is asked when the board wants it.
func slotStore(b *board) (slots.Store, []slots.Slot, error) {
	for try := 0; ; try++ {
		store, err := slots.For(b.dev, nil)
		var list []slots.Slot
		if err == nil {
			list, err = slots.List(store)
		}
		if lockedErr(err) && try == 0 {
			b.st.Unlocked = false
			if err := ensureUnlocked(b); err != nil {
				return nil, nil, err
			}
			continue
		}
		return store, list, err
	}
}

// bootPattern reads --presses and --hold, or takes the first free pattern.
func bootPattern(f *flagSet, list []slots.Slot) (int, int, error) {
	presses, hold, ok := freePattern(list)
	if !f.has("presses") && !f.has("hold") {
		if !ok {
			return 0, 0, errors.New("no free BOOT pattern left")
		}
		return presses, hold, nil
	}
	n, err1 := f.number("presses", 1)
	h, err2 := f.number("hold", 0)
	return n, h, errors.Join(err1, err2)
}

func slotLabel(s slots.Slot) string { return s.Label }
func slotID(s slots.Slot) int       { return s.ID }

func codesCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list show copy add edit delete import")
	f, err := parseFlags(rest, "presses hold algorithm digits period name enter", "password all new-password")
	if err != nil {
		return err
	}
	sel := ""
	if cmd == "" || cmd == "list" {
		sel = arg(f.args, 0)
	}
	b, err := pick(bs, sel)
	if err != nil {
		return err
	}
	store, list, err := slotStore(b)
	if err != nil {
		return err
	}
	name := strings.Join(f.args, " ")
	switch cmd {
	case "", "list":
		return listCodes(b, list)
	case "import":
		return importCodes(f, store, list)
	case "add":
		return addCode(f, b, store, list, name)
	}
	s, err := findNamed(list, name, "code", slotLabel, slotID)
	if err != nil {
		return err
	}
	switch cmd {
	case "show", "copy":
		v, err := slots.Value(store, s.ID)
		if err != nil {
			return err
		}
		if cmd == "copy" {
			return copyOut(v, s.Label)
		}
		fmt.Println(v)
	case "edit":
		return editCode(f, store, s)
	case "delete":
		msg := fmt.Sprintf("%s is erased from %s.", s.Label, b.label())
		if s.Kind == slots.KindTOTP {
			msg += " Make sure you can still sign in to this account another way."
		}
		if err := sureOn(b, msg); err != nil {
			return err
		}
		if err := store.Remove(s.ID); err != nil {
			return err
		}
		fmt.Println(s.Label, "deleted")
	}
	return nil
}

func listCodes(b *board, list []slots.Slot) error {
	if len(list) == 0 {
		fmt.Println("No codes or passwords yet (espcrypt codes add <name>).")
		return nil
	}
	var rows []string
	for _, s := range list {
		what, value := "password", fmt.Sprintf("%d characters", s.Length)
		if s.Kind == slots.KindTOTP {
			what, value = "code", fmt.Sprintf("%s (%d s)", s.Code, s.Remaining)
		}
		press := "-"
		if canType(b.st) {
			press = pattern(s.BootPresses, s.BootHoldMS)
		}
		rows = append(rows, fmt.Sprintf("%d\t%s\t%s\t%s\t%s", s.ID, s.Label, what, value, press))
	}
	return table("ID\tNAME\tKIND\tVALUE\tTYPED BY", rows)
}

func editCode(f *flagSet, store slots.Store, s slots.Slot) error {
	presses, err1 := f.number("presses", s.BootPresses)
	hold, err2 := f.number("hold", s.BootHoldMS)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	enter, pw, err := s.Enter, "", error(nil)
	if f.has("enter") {
		if enter, err = onOff(f.val["enter"]); err != nil {
			return err
		}
	}
	if f.has("new-password") {
		if s.Kind != slots.KindPassword {
			return errors.New("the secret of a code cannot be changed; add the account again")
		}
		if pw, err = newSecret("New password: ", ""); err != nil {
			return err
		}
		if pw == "" {
			return errors.New("the new password is empty")
		}
	}
	label, err := slots.Update(store, s.ID, f.get("name", s.Label), pw, enter, presses, hold)
	if err != nil {
		return err
	}
	fmt.Println(label, "saved")
	return nil
}

func addCode(f *flagSet, b *board, store slots.Store, list []slots.Slot, name string) error {
	if _, err := slots.CheckLabel(name); err != nil {
		return fmt.Errorf("%w (espcrypt codes add <name> [--password])", err)
	}
	presses, hold, err := bootPattern(f, list)
	if err != nil {
		return err
	}
	if f.has("password") {
		enter := false
		if f.has("enter") {
			if enter, err = onOff(f.val["enter"]); err != nil {
				return err
			}
		}
		pw, err := newSecret("Password (up to 64 characters, US keyboard): ", "")
		if err != nil {
			return err
		}
		if name, err = slots.AddPassword(store, name, pw, enter, presses, hold); err != nil {
			return err
		}
	} else {
		digits, err1 := f.number("digits", 6)
		period, err2 := f.number("period", 30)
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		key, err := secret("Secret key (Base32): ")
		if err != nil {
			return err
		}
		if name, err = slots.AddTOTP(store, name, key, f.get("algorithm", "SHA1"), digits, period, presses, hold); err != nil {
			return err
		}
	}
	if canType(b.st) {
		fmt.Printf("%s saved; %s types it\n", name, pattern(presses, hold))
	} else {
		fmt.Println(name, "saved")
	}
	return nil
}

// alreadyAdded tells which accounts of an import are on the board, by name.
func alreadyAdded(list []slots.Slot) func(slots.ImportItem) bool {
	have := map[string]bool{}
	for _, s := range list {
		have[strings.ToLower(strings.TrimSpace(s.Label))] = true
	}
	return func(it slots.ImportItem) bool { return have[strings.ToLower(strings.TrimSpace(it.Label))] }
}

func importCodes(f *flagSet, store slots.Store, list []slots.Slot) error {
	if len(f.args) == 0 {
		return errors.New("usage: espcrypt codes import <file> [name ...|--all]")
	}
	data, err := os.ReadFile(cleanPath(f.args[0]))
	if err != nil {
		return err
	}
	items, skipped, err := slots.ParseImport(data)
	slots.Wipe(data)
	for _, s := range skipped {
		fmt.Fprintln(os.Stderr, "skipped", s)
	}
	if err != nil {
		return err
	}
	added, free := alreadyAdded(list), slots.Max-len(list)
	if len(f.args) == 1 && !f.has("all") {
		fmt.Printf("%d found, %d of %d places free:\n", len(items), free, slots.Max)
		for _, it := range items {
			note := ""
			if added(it) {
				note = "  (already added)"
			}
			fmt.Printf("  %s%s\n", it.Label, note)
		}
		fmt.Println("Name the ones to add, or use --all.")
		return nil
	}
	var chosen []slots.ImportItem
	if f.has("all") {
		for _, it := range items {
			if !added(it) {
				chosen = append(chosen, it)
			}
		}
	} else {
		for _, n := range f.args[1:] {
			it, err := findNamed(items, n, "account", func(i slots.ImportItem) string { return i.Label }, func(slots.ImportItem) int { return -1 })
			if err != nil {
				return err
			}
			chosen = append(chosen, it)
		}
	}
	if len(chosen) > free {
		return fmt.Errorf("%d accounts chosen, but only %d places are free: name the ones to add", len(chosen), free)
	}
	n, err := addImported(store, chosen)
	fmt.Printf("Imported %d account(s)\n", n)
	return err
}

// ---- static keys ----

func keysCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list show copy add rename delete")
	sel := ""
	if cmd == "" || cmd == "list" {
		sel = arg(rest, 0)
	}
	b, err := unlockedBoard(bs, sel)
	if err != nil {
		return err
	}
	if cmd == "add" {
		value, err := secret("Value: ")
		if err != nil {
			return err
		}
		label, err := statickeys.Add(b.dev, strings.Join(rest, " "), value)
		if err != nil {
			return err
		}
		fmt.Println(label, "saved")
		return nil
	}
	list, err := statickeys.List(b.dev)
	if err != nil {
		return err
	}
	if cmd == "" || cmd == "list" {
		if len(list) == 0 {
			fmt.Println("No static keys yet (espcrypt keys add <name>).")
			return nil
		}
		var rows []string
		for _, k := range list {
			rows = append(rows, fmt.Sprintf("%d\t%s\t%d characters", k.ID, k.Label, k.Size))
		}
		return table("ID\tNAME\tSIZE", rows)
	}
	k, err := findNamed(list, arg(rest, 0), "static key", func(k statickeys.Key) string { return k.Label }, func(k statickeys.Key) int { return k.ID })
	if err != nil {
		return err
	}
	switch cmd {
	case "show", "copy":
		v, err := statickeys.Value(b.dev, k.ID)
		if err != nil {
			return err
		}
		if cmd == "copy" {
			return copyOut(v, k.Label)
		}
		fmt.Println(v)
	case "rename":
		return renameObject(b, k.ID, rest)
	case "delete":
		if err := sureOn(b, k.Label+" is erased from "+b.label()+" and cannot be read back."); err != nil {
			return err
		}
		if _, err := statickeys.Delete(b.dev, k.ID); err != nil {
			return err
		}
		fmt.Println(k.Label, "deleted")
	}
	return nil
}

// renameObject is `rename <old> <new>` for anything kept in the vault.
func renameObject(b *board, id int, rest []string) error {
	name := strings.TrimSpace(arg(rest, 1))
	if name == "" {
		return errors.New("give the old and the new name")
	}
	if err := b.dev.RenameDataObject(byte(id), name); err != nil {
		return err
	}
	fmt.Println("Renamed to", name)
	return nil
}

// ---- keyfiles ----

func keyfilesCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list new import export rename delete")
	f, err := parseFlags(rest, "size name", "")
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
	switch cmd {
	case "new":
		size, err := f.number("size", 64)
		if err != nil {
			return err
		}
		name := strings.Join(f.args, " ")
		if err := newKeyfile(b.dev, name, size); err != nil {
			return err
		}
		fmt.Println("Keyfile", name, "made on the board")
		return nil
	case "import":
		if arg(f.args, 0) == "" {
			return errors.New("usage: espcrypt keyfiles import <file> [--name <name>]")
		}
		label, err := importKeyfile(b.dev, cleanPath(f.args[0]), f.val["name"])
		if err != nil {
			return err
		}
		fmt.Println("Keyfile", label, "imported")
		return nil
	}
	objs, err := b.dev.ListDataObjects()
	if err != nil {
		return err
	}
	var files []*espcrypt.DataObject
	for _, o := range objs {
		if statickeys.IsKeyfile(o.App) {
			files = append(files, o)
		}
	}
	views := knownVaults()
	if cmd == "" || cmd == "list" {
		var rows []string
		for _, o := range files {
			rows = append(rows, fmt.Sprintf("%d\t%s\t%d\t%s\t%s", o.ID, o.Label, o.Size, or(strings.Join(vaultsWith(views, o.FID), ", "), "-"), ago(o.Usage.LastUsed)))
		}
		return table("ID\tLABEL\tSIZE\tOPENS\tLAST USED", rows)
	}
	o, err := findNamed(files, arg(f.args, 0), "keyfile", func(o *espcrypt.DataObject) string { return o.Label }, func(o *espcrypt.DataObject) int { return o.ID })
	if err != nil {
		return err
	}
	switch cmd {
	case "export":
		path := cleanPath(or(arg(f.args, 1), safeFileName(o.Label)+".key"))
		if err := exportKeyfile(b.dev, o.ID, path); err != nil {
			return err
		}
		fmt.Println("Saved", path)
		fmt.Fprintln(os.Stderr, "Anyone with this file and the vault can open it: keep it safe.")
	case "rename":
		return renameObject(b, o.ID, f.args)
	case "delete":
		msg := "Keyfile " + o.Label + " is erased from the board for ever. What it protects can never be opened again without a backup."
		if used := vaultsWith(views, o.FID); len(used) > 0 {
			msg += " It opens: " + strings.Join(used, ", ") + "."
		}
		if err := sureOn(b, msg); err != nil {
			return err
		}
		if err := b.dev.DeleteDataObject(byte(o.ID)); err != nil {
			return err
		}
		fmt.Println("Keyfile", o.Label, "deleted")
	}
	return nil
}

// ---- SSH keys ----

func sshCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list new rename delete")
	sel := ""
	if cmd == "" || cmd == "list" {
		sel = arg(rest, 0)
	}
	if cmd == "new" {
		return sshNew(bs, strings.Join(rest, " "), "")
	}
	b, err := unlockedBoard(bs, sel)
	if err != nil {
		return err
	}
	keys, err := b.dev.ListSSHKeys()
	if err != nil {
		return err
	}
	if cmd == "" || cmd == "list" {
		for _, k := range keys {
			line, _, err := publicKeyLine(k)
			if err != nil {
				return err
			}
			fmt.Println(line)
		}
		return nil
	}
	k, err := findNamed(keys, arg(rest, 0), "SSH key", func(k espcrypt.SSHKey) string { return k.Label }, func(k espcrypt.SSHKey) int { return k.ID })
	if err != nil {
		return err
	}
	if cmd == "rename" {
		return renameObject(b, k.ID, rest)
	}
	if err := sureOn(b, "SSH key "+k.Label+" is erased from "+b.label()+". It exists nowhere else: servers that only trust it no longer let you in."); err != nil {
		return err
	}
	if err := b.dev.DeleteDataObject(byte(k.ID)); err != nil {
		return err
	}
	fmt.Println("SSH key", k.Label, "deleted")
	return nil
}

func sshNew(bs []*board, label, sel string) error {
	if label = strings.TrimSpace(label); label == "" {
		return errors.New("usage: espcrypt ssh new <name>")
	}
	b, err := unlockedBoard(bs, sel)
	if err != nil {
		return err
	}
	k, err := b.dev.GenerateSSHKey(label)
	if err != nil {
		return err
	}
	line, _, err := publicKeyLine(k)
	if err != nil {
		return err
	}
	fmt.Println(line)
	return nil
}

func sshConfigCmd(a []string) error {
	if arg(a, 0) != "" {
		on, err := onOff(a[0])
		if err != nil {
			return err
		}
		if err := sshagent.SetConfig(on); err != nil {
			return err
		}
	}
	if sshagent.ConfigInstalled() {
		fmt.Println("~/.ssh/config uses the espcrypt agent on", sshagent.ConfigPath())
	} else {
		fmt.Println("~/.ssh/config does not use the espcrypt agent (espcrypt ssh-config on)")
	}
	return nil
}

// agentCmd runs the SSH agent in this terminal until Ctrl+C.
func agentCmd(a []string) error {
	if cmd, _ := sub(a, "status"); cmd == "status" {
		if sshagent.Answers() {
			fmt.Println("running on", sshagent.SocketPath())
		} else {
			fmt.Println("not running")
		}
		return nil
	}
	if sshagent.Answers() {
		return errors.New("an SSH agent already runs on " + sshagent.SocketPath())
	}
	bs, err := boards()
	if err != nil {
		return err
	}
	sel := or(arg(a, 0), boardSel)
	if wifiHost != "" || len(bs) == 0 || sel != "" {
		b, err := pick(bs, sel)
		if err != nil {
			closeAll(bs)
			return err
		}
		for _, o := range bs {
			if o != b {
				o.dev.Close()
			}
		}
		bs, extra = []*board{b}, nil
	}
	s := newSession()
	s.boards, s.echo = bs, true
	defer s.close()
	for _, b := range bs {
		if !b.st.Initialized {
			continue
		}
		if err := ensureUnlocked(b); err != nil {
			return err
		}
		keys, err := b.dev.ListSSHKeys()
		if err != nil {
			return err
		}
		for _, k := range keys {
			s.keys[b.st.DeviceID] = append(s.keys[b.st.DeviceID], sshEntry{Board: b.st.DeviceID, Key: k})
		}
		fmt.Printf("%s: %d SSH key(s)\n", b.label(), len(keys))
	}
	if err := s.startAgent(); err != nil {
		return err
	}
	fmt.Println("Ctrl+C stops it.")
	if !sshagent.ConfigInstalled() {
		fmt.Println("ssh uses it after `espcrypt ssh-config on`.")
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println()
	return nil
}

var askMu sync.Mutex

// askOnTerminal is how `espcrypt agent` asks before a signature.
func askOnTerminal(comment string, pub ssh.PublicKey) error {
	askMu.Lock()
	defer askMu.Unlock()
	if !interactive() {
		return errors.New("no terminal to ask on")
	}
	fmt.Fprintf(os.Stderr, "Sign in with SSH key %s (%s)? [y/N] ", comment, ssh.FingerprintSHA256(pub))
	if s, err := readLine(); err != nil || !strings.HasPrefix(strings.ToLower(s), "y") {
		return errors.New("denied by user")
	}
	return nil
}

// ---- passkeys ----

// securityKeys finds the security keys a passkey command can be about.
func securityKeys(s *session, sel string) ([]pkView, error) {
	var keys []pkView
	if wifiHost == "" {
		keys = s.listPasskeys(s.boards)
	}
	if len(keys) == 0 {
		b, err := pick(s.boards, sel)
		if err != nil {
			return nil, err
		}
		if !b.st.Passkey {
			return nil, errors.New("passkeys need an espvault with espcrypt on an ESP32-S3")
		}
		if remote(b) {
			s.boards = append(append([]*board{}, s.boards...), b)
		}
		keys = []pkView{s.readPasskey(b.port, b.st.DeviceID)}
	}
	var fit []pkView
	for _, k := range keys {
		if matches(k.Board, sel) || strings.EqualFold(k.Port, sel) {
			fit = append(fit, k)
		}
	}
	if len(fit) == 0 {
		return nil, fmt.Errorf("no security key %q", sel)
	}
	return fit, nil
}

func passkeysCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list delete rename pin touch blink erase")
	sel := boardSel
	if (cmd == "" || cmd == "list") && arg(rest, 0) != "" {
		sel = rest[0]
	}
	s := newSession()
	s.boards = bs
	fit, err := securityKeys(s, sel)
	if err != nil {
		return err
	}
	if cmd == "" || cmd == "list" {
		return listPasskeyTable(fit)
	}
	if len(fit) > 1 {
		return fmt.Errorf("%d security keys: name one with --board", len(fit))
	}
	key := fit[0]
	if key.Err != "" {
		return errors.New(key.Err)
	}
	d := s.passkeyDevice(key.Port)
	switch cmd {
	case "blink":
		return d.Wink()
	case "touch":
		on, err := onOff(arg(rest, 0))
		if err != nil {
			return err
		}
		mode, msg := "auto", "Signing in no longer waits for BOOT"
		if on {
			mode, msg = "button", "Signing in waits for a BOOT press"
		}
		if err := d.SetTouch(mode); err != nil {
			return err
		}
		fmt.Println(msg)
	case "pin":
		old := ""
		if key.Status.PinSet {
			if old, err = secret("Current PIN: "); err != nil {
				return err
			}
		}
		pin, err := newSecret("New PIN (4 to 63 characters): ", "")
		if err != nil {
			return err
		}
		if len(pin) < 4 || len(pin) > 63 {
			return errors.New("a PIN has 4 to 63 characters")
		}
		if key.Status.PinSet {
			err = d.ChangePIN(old, pin)
		} else {
			err = d.SetPIN(pin)
		}
		if err != nil {
			return err
		}
		fmt.Println("PIN saved")
	case "delete":
		return deletePasskey(d, key, arg(rest, 0), arg(rest, 1))
	case "rename":
		return renamePasskey(d, key, arg(rest, 0), arg(rest, 1), arg(rest, 2))
	case "erase":
		if err := sureOn(nil, "Every passkey and the PIN on this key are erased for good."); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Press BOOT on the board within 30 seconds...")
		if err := d.Reset(); err != nil {
			return err
		}
		fmt.Println("Security key erased")
	}
	return nil
}

func listPasskeyTable(keys []pkView) error {
	for _, k := range keys {
		name := or(k.Board, k.Port)
		if k.Err != "" {
			fmt.Printf("%s: %s\n", name, k.Err)
			continue
		}
		pin, touch := "no PIN yet", "BOOT press required"
		if k.Status.PinSet {
			pin = fmt.Sprintf("PIN set, %d tries left", k.Status.PinRetries)
		}
		if k.Status.Touch != "button" {
			touch = "no BOOT press"
		}
		fmt.Printf("%s: %d of %d passkeys, %s, %s\n", name, k.Status.Credentials, k.Status.MaxCredentials, pin, touch)
		var rows []string
		for _, c := range k.Creds {
			uses := "never"
			if c.Uses > 0 {
				uses = fmt.Sprint(c.Uses)
			}
			protect := ""
			switch c.Protect {
			case 2:
				protect = " (PIN to find)"
			case 3:
				protect = " (PIN only)"
			}
			rows = append(rows, c.RPID+protect+"\t"+or(c.UserName, c.DisplayName)+"\t"+uses+"\t"+ago(c.LastUsed))
		}
		if len(rows) > 0 {
			if err := table("SITE\tACCOUNT\tUSES\tLAST USED", rows); err != nil {
				return err
			}
		}
	}
	return nil
}

func deletePasskey(d *passkey.Device, key pkView, site, who string) error {
	var hits []passkey.Credential
	for _, c := range key.Creds {
		if strings.EqualFold(c.RPID, site) && (who == "" || strings.EqualFold(c.UserName, who) || strings.EqualFold(c.DisplayName, who)) {
			hits = append(hits, c)
		}
	}
	switch {
	case len(hits) == 0:
		return errors.New("no such passkey: espcrypt passkeys delete <site> [account]")
	case len(hits) > 1:
		return fmt.Errorf("%d passkeys for %s: name the account too", len(hits), site)
	}
	c := hits[0]
	if err := sureOn(nil, fmt.Sprintf("%s can no longer sign in to %s with this key.", or(or(c.UserName, c.DisplayName), "This account"), c.RPID)); err != nil {
		return err
	}
	if err := d.Delete(c.ID); err != nil {
		return err
	}
	fmt.Println("Passkey deleted")
	return nil
}
