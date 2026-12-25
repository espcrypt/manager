package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"espcrypt/internal/server"
	"espcrypt/internal/vault"
	"espcrypt/internal/vmachine"
)

const serverUsage = `usage: espcrypt server <command>

  server list                      the servers on your espvault
  server add <user@host[:port]>    connect to a Linux server and set it up: SSH key on your espvault,
                                   the packages it needs, a storage folder, and a test of everything
      --name <name>                what to call it
      --key <file>                 sign in the first time with this private key instead of a password
      --outside <host[:port]>      a second address, for when you are not in the network of the server
      --folder <folder>            where espcrypt keeps its files (default: espcrypt in your home folder)
      --fingerprint SHA256:...     the host key you expect, instead of the question
  server test <server>             is it there, what is on it, and how fast is it
  server rename <server> <name>
  server address <server> [<host[:port]>] [--outside <host[:port]>|none]
                                   where the same server is: its address in your own network, and the one
                                   for when you are somewhere else. Each time espcrypt uses the one that works
  server remove <server>           forget it, delete its vaults and machines, and take the key off the server and your espvault
      --keep-key                   leave the key on the server (also when it no longer answers)
      --keep-files                 leave the vaults and machines on the server

Files; add --vault <vault> to work inside an encrypted vault on the server
  server ls <server> [folder]
  server get <server> <path>... [--to <folder>]
  server put <server> <file>... [--to <folder>]
  server mkdir <server> <folder>
  server mv <server> <path> <new path>
  server edit <server> <file>      open it on this computer; every save goes back to the server
  server rm <server> <path>...
      --replace, --keep-both, --skip   what to do with files that exist already

Vaults on a server
  server vaults <server>
  server vault new <server> <name>        a vault that several computers use at the same time
      --size 1GB                          a VeraCrypt vault instead, for one computer at a time; also
                                          --password --encryption --hash --filesystem --pim --keyfile
  server vault rename <server> <vault> <name>
  server vault password <server> <vault>  another password for a VeraCrypt vault
  server vault delete <server> <vault> [--force]   --force: also when another computer has it open
  server vault key <server> <vault>       the folder and password for the gocryptfs program
  server vault open <server> <vault> [--take-over]   mount a vault live; leave it running
  server vault close <server> <vault>     lock it
  server vault rekey <server> <vault> [--keyfile 32|64|256]   a new keyfile, the old one is deleted
  server vault move <vault> --to <server> [--keep]   put a VeraCrypt vault of this computer on a server
  server vault fetch <server> <vault> [--to <file>] [--keep]   and back

Set the server up again with the same "server add" whenever something is missing; that is safe.`

type link struct {
	*server.Manager
	drives *server.Drives
	remote *vmachine.Remote
	local  *vmachine.Manager
	vaults *vault.Manager
}

func reporter(text string) server.Progress {
	report(text, 0, 0)
	return func(done, total int64) { report(text, int(done>>10), int(total>>10)) }
}

func servers(bs []*board) *link {
	l := &link{vaults: manager(bs)}
	log := func(level, format string, args ...any) {
		if level == "warn" || level == "error" {
			endReport()
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}
	all := func() []server.Board {
		out := make([]server.Board, 0, len(bs))
		for _, b := range bs {
			out = append(out, b.dev)
		}
		return out
	}
	l.Manager = server.NewManager(all, func() (server.Board, error) {
		if len(bs) == 1 {
			return bs[0].dev, nil
		}
		return nil, errors.New("several boards connected: choose one with --board")
	})
	l.Log = log
	l.WorkDir = filepath.Join(vault.ConfigDir(), "server-files")
	l.drives = &server.Drives{Servers: l.Manager, Vaults: l.vaults, Progress: reporter, Notice: func(title, body string) {
		endReport()
		fmt.Fprintln(os.Stderr, title+". "+body)
	}, Apart: true}
	l.vaults.AfterLock = l.drives.AfterLock
	l.local = vmachine.NewManager(l.vaults)
	l.vaults.BeforeLock = l.local.StopForVault
	l.local.Progress = func(stage string, done, total int64) { report(stage, int(done>>10), int(total>>10)) }
	l.remote = vmachine.NewRemote(l.Manager, l.local)
	l.remote.Progress, l.remote.Log = l.local.Progress, log
	return l
}

func (l *link) find(name string) (server.View, error) {
	list, err := l.List()
	if err != nil {
		return server.View{}, err
	}
	if name == "" && len(list) == 1 {
		return list[0], nil
	}
	var names []string
	for _, s := range list {
		if s.ID == name || strings.EqualFold(s.Name, name) || strings.EqualFold(s.Host, name) || s.Outside != "" && strings.EqualFold(s.Outside, name) {
			return s, nil
		}
		names = append(names, s.Name)
	}
	if len(names) == 0 {
		return server.View{}, errors.New("no server on your espvault yet (espcrypt server add user@address)")
	}
	return server.View{}, fmt.Errorf("no server %q (you have: %s)", name, strings.Join(names, ", "))
}

func (l *link) folderVault(ctx context.Context, s server.View, name string) (server.VaultInfo, error) {
	list, err := l.Vaults(ctx, s.ID)
	if err != nil {
		return server.VaultInfo{}, err
	}
	for _, v := range list {
		if v.ID == name || strings.EqualFold(v.Name, name) {
			return v, nil
		}
	}
	return server.VaultInfo{}, fmt.Errorf("no shared vault %q on %s", name, s.Name)
}

func (l *link) fileVault(ctx context.Context, s server.View, name string) (server.DriveView, error) {
	list, err := l.drives.List(ctx, s.ID)
	if err != nil {
		return server.DriveView{}, err
	}
	for _, v := range list {
		if v.ID == name || strings.EqualFold(v.Name, name) {
			return v, nil
		}
	}
	return server.DriveView{}, fmt.Errorf("no VeraCrypt vault %q on %s", name, s.Name)
}

func (l *link) place(ctx context.Context, s server.View, f *flagSet) (string, server.FS, string, error) {
	place, home := server.FilesPlace(s.ID), "/"
	if name := f.val["vault"]; name != "" {
		v, err := l.folderVault(ctx, s, name)
		if err != nil {
			return "", nil, "", err
		}
		if v, err = l.OpenVault(ctx, s.ID, v.ID); err != nil {
			return "", nil, "", err
		}
		place = v.Place
	} else {
		files, err := l.Files(s.ID)
		if err != nil {
			return "", nil, "", err
		}
		if home, err = files.Home(ctx); err != nil {
			return "", nil, "", err
		}
	}
	fs, err := l.Place(place)
	return place, fs, home, err
}

func remotePath(home, p string) string {
	if p == "" || p == "~" {
		return home
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		p = rest
	}
	if strings.HasPrefix(p, "/") {
		return p
	}
	return strings.TrimSuffix(home, "/") + "/" + p
}

func (l *link) transfer(ctx context.Context, r server.TransferRequest, f *flagSet) error {
	switch {
	case f.has("replace"):
		r.Policy = server.PolicyReplace
	case f.has("keep-both"):
		r.Policy = server.PolicyKeep
	case f.has("skip"):
		r.Policy = server.PolicySkip
	default:
		have, err := l.Conflicts(ctx, r)
		if err != nil {
			return err
		}
		if len(have) > 0 {
			return fmt.Errorf("%s exists already; add --replace, --keep-both or --skip", strings.Join(have, ", "))
		}
	}
	title := map[string]string{"copy": "Copying", "move": "Moving", "delete": "Deleting"}[r.Kind]
	l.OnTransfer = func(t server.Transfer) {
		if t.State != server.TransferRunning {
			return
		}
		text := title + " " + t.Title
		if t.Note != "" {
			text = t.Note
		}
		report(text, int(t.Done>>10), int(t.Total>>10))
	}
	t, err := l.StartTransfer(r)
	if err != nil {
		return err
	}
	t, err = l.WaitTransfer(ctx, t.ID)
	endReport()
	if err != nil {
		return err
	}
	if t.State != server.TransferDone {
		return errors.New(strings.Join(t.Errors, "\n"))
	}
	speed := ""
	if r.Kind == "copy" && t.Speed > 0 {
		speed = fmt.Sprintf(", %.1f MB/s", t.Speed/1e6)
	}
	skipped := ""
	if t.Skipped > 0 {
		skipped = fmt.Sprintf(", %d skipped", t.Skipped)
	}
	fmt.Printf("%d file(s) done%s%s\n", t.FilesDone, speed, skipped)
	return nil
}

func splitAddress(s string) (user, host string, port int, err error) {
	if u, h, ok := strings.Cut(s, "@"); ok {
		user, s = u, h
	}
	host = s
	if i := strings.LastIndex(s, ":"); i > 0 && (strings.Count(s, ":") == 1 || strings.HasPrefix(s, "[")) && !strings.HasSuffix(s, "]") {
		if port, err = strconv.Atoi(s[i+1:]); err != nil {
			return "", "", 0, errors.New("the port is a number from 1 to 65535")
		}
		host = s[:i]
	}
	return user, strings.Trim(host, "[]"), port, nil
}

func serverSecret(prompt, variable string) (string, error) {
	if v := os.Getenv(variable); v != "" {
		return v, nil
	}
	return secret(prompt)
}

// signInOnce asks what is needed to sign in to a server that espcrypt does not
// know yet: is it the right one, and the password or key file.
func signInOnce(ctx context.Context, address string, f *flagSet) (server.SetupRequest, error) {
	var none server.SetupRequest
	user, host, port, err := splitAddress(address)
	if err != nil {
		return none, err
	}
	r := server.SetupRequest{Name: f.val["name"], Host: host, Port: port, User: user, Folder: f.val["folder"], Method: "password"}
	if outside := f.val["outside"]; outside != "" {
		if _, r.Outside, r.OutsidePort, err = splitAddress(outside); err != nil {
			return none, err
		}
	}
	if key := f.val["key"]; key != "" {
		r.Method, r.KeyPath = "keyfile", absPath(key)
	}
	if err := server.CleanRequest(&r); err != nil {
		return none, err
	}
	note := ""
	if r.HostKey, note, err = server.Probe(ctx, r); err != nil {
		return none, err
	}
	if note != "" {
		fmt.Fprintln(os.Stderr, note)
	}
	print := server.Fingerprint(r.HostKey)
	if want := f.val["fingerprint"]; want != "" {
		if want != print {
			return none, fmt.Errorf("the server has host key %s, not %s; it may be another computer", print, want)
		}
	} else {
		if !interactive() {
			return none, fmt.Errorf("the server has host key %s; check it and add --fingerprint %s", print, print)
		}
		fmt.Fprintf(os.Stderr, "%s has host key\n  %s\nOn the server itself this shows it: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\nIs this your server? [y/N] ", r.Host, print)
		if s, err := readLine(); err != nil || !strings.HasPrefix(strings.ToLower(s), "y") {
			return none, errors.New("cancelled")
		}
	}
	if r.Method == "password" {
		if r.Password, err = serverSecret("Password of "+r.User+" on "+r.Host+" (used once, never stored): ", "ESPCRYPT_SERVER_PASSWORD"); err != nil {
			return none, err
		}
	}
	return r, nil
}

func (l *link) add(ctx context.Context, address string, f *flagSet) error {
	r, err := signInOnce(ctx, address, f)
	if err != nil {
		return err
	}
	shown := map[string]string{}
	setup, err := l.NewSetup(r, func(st server.SetupState) {
		for _, step := range st.Steps {
			if shown[step.ID] == step.State {
				continue
			}
			shown[step.ID] = step.State
			detail := ""
			if step.Detail != "" {
				detail = ": " + step.Detail
			}
			switch step.State {
			case "done":
				fmt.Printf("  ok      %s%s\n", step.Title, detail)
			case "failed":
				fmt.Printf("  failed  %s: %s\n", step.Title, step.Error)
			}
		}
	})
	if err != nil {
		return err
	}
	defer func() {
		done, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		setup.Close(done)
	}()
	err = setup.Run(ctx)
	for err != nil {
		need := ""
		for _, step := range setup.State().Steps {
			if step.State == "failed" {
				need = step.Need
			}
		}
		if !interactive() && !(need == "sudo" && os.Getenv("ESPCRYPT_SERVER_SUDO") != "" && r.SudoPassword == "") {
			return err
		}
		again := server.SetupRequest{Folder: r.Folder}
		var aerr error
		switch need {
		case "password":
			again.Password, aerr = secret("Password of " + r.User + ": ")
		case "passphrase":
			again.KeyPassphrase, aerr = secret("Passphrase of the key: ")
		case "sudo":
			again.SudoPassword, aerr = serverSecret("Password for sudo on the server: ", "ESPCRYPT_SERVER_SUDO")
			r.SudoPassword = again.SudoPassword
		default:
			fmt.Fprint(os.Stderr, "Try this step again? [y/N] ")
			var s string
			if s, aerr = readLine(); aerr == nil && !strings.HasPrefix(strings.ToLower(s), "y") {
				return err
			}
		}
		if aerr != nil {
			return err
		}
		err = setup.Retry(ctx, again)
	}
	st := setup.State()
	if s := st.Speed; s != nil {
		printSpeed(*s)
	}
	fmt.Println(r.Name, "is ready. Its address and key are on your espvault, so it is there on every computer you use it on.")
	return nil
}

func printSpeed(s server.Speed) {
	fmt.Printf("Files  %4.0f MB/s up, %4.0f MB/s down\nDisk   %4.0f MB/s write, %4.0f MB/s read, %.1f ms\n", s.Upload, s.Download, s.DiskWrite, s.DiskRead, s.Latency)
}

func ownerText(o *server.Owner) string {
	switch {
	case o == nil:
		return "free"
	case o.Mine:
		return "in use here"
	case o.Silent():
		return "in use on " + o.PC + " (silent)"
	}
	return "in use on " + o.PC
}

func yes(f *flagSet, question string) error {
	if f.has("yes") || assumeYes {
		return nil
	}
	if !interactive() {
		return errors.New(question + " Add --yes to confirm")
	}
	fmt.Fprint(os.Stderr, question+" [y/N] ")
	if s, err := readLine(); err != nil || !strings.HasPrefix(strings.ToLower(s), "y") {
		return errors.New("cancelled")
	}
	return nil
}

func serverCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list add test rename address remove ls get put mkdir mv rm edit vaults vault")
	f, err := parseFlags(rest, "name key folder fingerprint outside vault to password keyfile size encryption hash filesystem pim", "full keep-key keep-files replace keep-both skip keep take-over yes force")
	if err != nil {
		return err
	}
	if cmd == "" {
		fmt.Println(serverUsage)
		return nil
	}
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	ctx := context.Background()
	l := servers([]*board{b})
	defer l.CloseAll()
	switch cmd {
	case "list":
		list, err := l.List()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("No servers yet (espcrypt server add user@address)")
			return nil
		}
		var rows []string
		for _, s := range list {
			outside := or(server.Address{Host: s.Outside, Port: s.OutsidePort}.String(), "-")
			rows = append(rows, fmt.Sprintf("%s\t%s@%s\t%d\t%s\t%s\t%s", s.Name, s.User, s.Host, s.Port, outside, s.Folder, s.Fingerprint))
		}
		return table("SERVER\tADDRESS\tPORT\tFROM OUTSIDE\tFOLDER\tHOST KEY", rows)
	case "add":
		if len(f.args) != 1 {
			return errors.New("usage: espcrypt server add user@address[:port]")
		}
		return l.add(ctx, f.args[0], f)
	case "vault":
		return l.vaultCmd(ctx, f)
	}
	s, err := l.find(arg(f.args, 0))
	if err != nil {
		return err
	}
	args := f.args[min(1, len(f.args)):]
	switch cmd {
	case "test":
		v, err := l.Check(ctx, s.ID)
		if err != nil {
			return err
		}
		c, err := l.Contents(ctx, s.ID)
		if err != nil {
			return err
		}
		fmt.Printf("%s answers. %s of %s free.\n%d machine(s), %d shared vault(s), %d VeraCrypt vault(s)\n", s.Name, vault.SizeText(v.Free), vault.SizeText(v.Total), c.Machines, c.Vaults, c.Containers)
		speed, err := l.Measure(ctx, s.ID, func(text string) { report(text, 0, 0) })
		endReport()
		if err != nil {
			return err
		}
		printSpeed(speed)
	case "rename":
		if len(args) == 0 {
			return errors.New("usage: espcrypt server rename <server> <name>")
		}
		return l.Rename(s.ID, strings.Join(args, " "))
	case "address":
		if len(args) > 1 || len(args) == 0 && f.val["outside"] == "" {
			return errors.New("usage: espcrypt server address <server> [<host[:port]>] [--outside <host[:port]>|none]")
		}
		at, outside := server.Address{Host: s.Host, Port: s.Port}, server.Address{Host: s.Outside, Port: s.OutsidePort}
		if len(args) == 1 {
			if _, at.Host, at.Port, err = splitAddress(args[0]); err != nil {
				return err
			}
		}
		if to := f.val["outside"]; to == "none" {
			outside = server.Address{}
		} else if to != "" {
			if _, outside.Host, outside.Port, err = splitAddress(to); err != nil {
				return err
			}
		}
		note, err := l.SetAddresses(ctx, s.ID, at, outside)
		if note != "" {
			fmt.Fprintln(os.Stderr, note)
		}
		return err
	case "remove":
		data := !f.has("keep-files")
		question := "Remove " + s.Name + " from your espvault?"
		if data {
			question = "Remove " + s.Name + " and delete every vault and machine espcrypt keeps on it? This cannot be undone."
		}
		if err := yes(f, question); err != nil {
			return err
		}
		if err := l.Remove(ctx, s.ID, server.RemoveOptions{ServerKey: !f.has("keep-key"), BoardKey: true, Data: data}); err != nil {
			return err
		}
		fmt.Println(s.Name, "is removed")
	case "vaults":
		return l.listVaults(ctx, s)
	default:
		return l.filesCmd(ctx, cmd, s, args, f)
	}
	return nil
}

func (l *link) filesCmd(ctx context.Context, cmd string, s server.View, args []string, f *flagSet) error {
	place, fs, home, err := l.place(ctx, s, f)
	if err != nil {
		return err
	}
	if cmd != "ls" && len(args) == 0 {
		return errors.New("name a file or folder (espcrypt server for the commands)")
	}
	switch cmd {
	case "ls":
		list, err := fs.List(ctx, remotePath(home, arg(args, 0)))
		if err != nil {
			return err
		}
		for _, e := range list {
			size, slash := vault.SizeText(e.Size), ""
			if e.Dir {
				size, slash = "", "/"
			}
			fmt.Printf("%10s  %s  %s%s\n", size, time.Unix(e.Modified, 0).Format("2006-01-02 15:04"), e.Name, slash)
		}
	case "get":
		to := absPath(f.get("to", "."))
		if err := os.MkdirAll(to, 0o755); err != nil {
			return err
		}
		for i := range args {
			args[i] = remotePath(home, args[i])
		}
		return l.transfer(ctx, server.TransferRequest{Kind: "copy", From: place, Paths: args, To: server.LocalPlace, Dir: to}, f)
	case "put":
		for i := range args {
			args[i] = absPath(args[i])
			if _, err := os.Stat(args[i]); err != nil {
				return fmt.Errorf("file not found: %s", args[i])
			}
		}
		return l.transfer(ctx, server.TransferRequest{Kind: "copy", From: server.LocalPlace, Paths: args, To: place, Dir: remotePath(home, f.val["to"])}, f)
	case "mkdir":
		return fs.Mkdir(ctx, remotePath(home, args[0]))
	case "mv":
		if len(args) != 2 {
			return errors.New("usage: espcrypt server mv <server> <path> <new path>")
		}
		return fs.Rename(ctx, remotePath(home, args[0]), remotePath(home, args[1]), f.has("replace"))
	case "edit":
		return l.edit(ctx, place, remotePath(home, args[0]))
	case "rm":
		if err := yes(f, fmt.Sprintf("Delete %s from %s? This cannot be undone.", strings.Join(args, ", "), s.Name)); err != nil {
			return err
		}
		for i := range args {
			args[i] = remotePath(home, args[i])
		}
		return l.transfer(ctx, server.TransferRequest{Kind: "delete", From: place, Paths: args}, f)
	}
	return nil
}

func (l *link) listVaults(ctx context.Context, s server.View) error {
	shared, err := l.Vaults(ctx, s.ID)
	if err != nil {
		return err
	}
	files, err := l.drives.List(ctx, s.ID)
	if err != nil {
		return err
	}
	var rows []string
	for _, v := range shared {
		rows = append(rows, fmt.Sprintf("%s\tshared\t\tany number of computers at once%s", v.Name, v.Error))
	}
	for _, v := range files {
		state := ownerText(v.Owner)
		if v.Mounted {
			state = "open at " + v.MountPoint
		}
		rows = append(rows, fmt.Sprintf("%s\tVeraCrypt\t%s\t%s%s", v.Name, vault.SizeText(v.Size), state, v.Error))
	}
	if len(rows) == 0 {
		fmt.Printf("No vaults on %s yet (espcrypt server vault new %q <name>)\n", s.Name, s.Name)
		return nil
	}
	return table("VAULT\tKIND\tSIZE\tSTATE", rows)
}

func (l *link) vaultCmd(ctx context.Context, f *flagSet) error {
	cmd, args := sub(f.args, "new rename delete key open close move fetch rekey password")
	if cmd == "" {
		return errors.New("usage: espcrypt server vault new|rename|delete|key|open|close|move|fetch|rekey|password (espcrypt server for details)")
	}
	if cmd == "move" {
		name := strings.Join(args, " ")
		if name == "" || f.val["to"] == "" {
			return errors.New("usage: espcrypt server vault move <vault> --to <server> [--keep]")
		}
		s, err := l.find(f.val["to"])
		if err != nil {
			return err
		}
		for _, v := range l.vaults.List() {
			if v.ID == name || strings.EqualFold(v.Name, name) {
				if _, err := l.drives.MoveToServer(ctx, v.ID, s.ID, f.has("keep")); err != nil {
					return err
				}
				endReport()
				fmt.Println(v.Name, "is on", s.Name, "now")
				return nil
			}
		}
		return fmt.Errorf("no vault %q on this computer (espcrypt vaults)", name)
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: espcrypt server vault %s <server> <vault>", cmd)
	}
	s, err := l.find(args[0])
	if err != nil {
		return err
	}
	name := strings.Join(args[1:], " ")
	switch cmd {
	case "new":
		if f.has("size") {
			return l.newContainer(ctx, s, name, f)
		}
		v, err := l.CreateVault(ctx, s.ID, name)
		if err != nil {
			return err
		}
		fmt.Printf("%s is ready; put files in it with: espcrypt server put %q <file> --vault %q\n", v.Name, s.Name, v.Name)
	case "rename":
		if len(args) != 3 {
			return errors.New("usage: espcrypt server vault rename <server> <vault> <name>")
		}
		if v, err := l.folderVault(ctx, s, args[1]); err == nil {
			return l.RenameVault(ctx, s.ID, v.ID, args[2])
		}
		v, err := l.fileVault(ctx, s, args[1])
		if err != nil {
			return err
		}
		return l.drives.Rename(ctx, s.ID, v.ID, args[2])
	case "delete":
		if err := yes(f, fmt.Sprintf("Delete the vault %s and everything in it from %s? This cannot be undone.", name, s.Name)); err != nil {
			return err
		}
		if v, err := l.folderVault(ctx, s, name); err == nil {
			return l.DeleteVault(ctx, s.ID, v.ID)
		}
		v, err := l.fileVault(ctx, s, name)
		if err != nil {
			return err
		}
		left, err := l.drives.Delete(ctx, s.ID, v.ID, f.has("force"))
		if left != "" {
			fmt.Println(left)
		}
		return err
	case "key":
		v, err := l.folderVault(ctx, s, name)
		if err != nil {
			return err
		}
		k, err := l.VaultKey(s.ID, v.ID)
		if err != nil {
			return err
		}
		fmt.Printf("%s is a normal gocryptfs folder.\nFolder    %s\nPassword  %s\n", v.Name, k.Folder, k.Password)
	case "open":
		v, err := l.fileVault(ctx, s, name)
		if err != nil {
			if shared, serr := l.folderVault(ctx, s, name); serr == nil {
				return fmt.Errorf("%s is a shared vault: use espcrypt server ls|get|put with --vault, or the app", shared.Name)
			}
			return err
		}
		password := f.get("password", os.Getenv("ESPCRYPT_VAULT_PASSWORD"))
		if v.HasPassword && password == "" {
			if password, err = secret("Password of " + v.Name + ": "); err != nil {
				return err
			}
		}
		view, err := l.drives.Open(ctx, s.ID, v.ID, f.has("take-over"), password)
		endReport()
		if err != nil {
			return busyHint(err, "--take-over opens it here anyway; only do that when the other computer crashed or is off")
		}
		if !l.drives.AnyLive() {
			fmt.Printf("%s is open at %s\nLock it with: espcrypt server vault close %q %q\n", view.Name, view.MountPoint, s.Name, view.Name)
			return nil
		}
		fmt.Printf("%s is open at %s, live on the server\nLeave this running. Lock it with Ctrl-C, or from another window: espcrypt server vault close %q %q\n", view.Name, view.MountPoint, s.Name, view.Name)
		return l.keepOpen(ctx, s.ID, v.ID, view.Name)
	case "rekey":
		size, err := keyfileLength(f)
		if err != nil {
			return err
		}
		v, err := l.fileVault(ctx, s, name)
		if err != nil {
			return err
		}
		password := f.get("password", os.Getenv("ESPCRYPT_VAULT_PASSWORD"))
		if v.HasPassword && password == "" {
			if password, err = secret("Password of " + v.Name + ": "); err != nil {
				return err
			}
		}
		left, err := l.drives.NewKeyfile(ctx, s.ID, v.ID, password, size)
		endReport()
		if err != nil {
			return err
		}
		fmt.Println(v.Name, "has a new keyfile; nothing in it changed")
		if left != "" {
			fmt.Println(left)
		}
	case "password":
		return l.containerPassword(ctx, s, name)
	case "close":
		v, err := l.fileVault(ctx, s, name)
		if err != nil {
			return err
		}
		if v.VaultID == "" {
			return errors.New(v.Name + " is not open on this computer")
		}
		if v.Mounted || v.Path == "" {
			if err = l.drives.Close(ctx, s.ID, v.ID, f.has("force")); errors.Is(err, vault.ErrInUse) {
				err = fmt.Errorf("%w; --force closes it anyway, what is not saved is lost", err)
			}
		} else {
			err = l.drives.CheckIn(ctx, s.ID, v.ID, v.Name, v.Path)
		}
		endReport()
		if err != nil {
			return err
		}
		fmt.Println(v.Name, "is locked")
	case "fetch":
		v, err := l.fileVault(ctx, s, name)
		if err != nil {
			return err
		}
		to := f.val["to"]
		if to != "" {
			to = absPath(to)
		}
		view, err := l.drives.MoveToComputer(ctx, s.ID, v.ID, to, f.has("keep"))
		endReport()
		if err != nil {
			return err
		}
		fmt.Println(view.Name, "is on this computer now:", view.Path)
	}
	return nil
}

// keepOpen stays until the vault is locked: this process is its disk.
func (l *link) keepOpen(ctx context.Context, server, id, name string) error {
	watch, done := context.WithCancel(ctx)
	defer done()
	go l.drives.Watch(watch)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			err := l.drives.Close(ctx, server, id, false)
			if errors.Is(err, vault.ErrInUse) {
				fmt.Fprintln(os.Stderr, name+" is still in use: close the files in it and press Ctrl-C again")
				continue
			}
			if err != nil {
				return err
			}
			fmt.Println(name, "is locked; everything is saved on the server")
			return nil
		case <-t.C:
			if !l.drives.AnyLive() {
				fmt.Println(name, "is locked")
				return nil
			}
		}
	}
}

func busyHint(err error, hint string) error {
	var busy *server.BusyError
	if errors.As(err, &busy) {
		return fmt.Errorf("%s (%s)", strings.TrimPrefix(err.Error(), "SERVER_IN_USE: "), hint)
	}
	return err
}
