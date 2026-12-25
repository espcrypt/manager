package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"espcrypt/internal/front"
	"espcrypt/internal/server"
	"espcrypt/internal/vault"
	"espcrypt/internal/vmachine"
)

func (a *App) emit(name string, data any) {
	if a.ctx != nil {
		front.Emit(name, data)
	}
}

func (a *App) serverBoards() []server.Board {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]server.Board, 0, len(a.vaultdevs))
	for _, entry := range a.vaultdevs {
		out = append(out, entry.Device)
	}
	return out
}

func (a *App) chosenBoard() (server.Board, error) {
	entry, err := a.activeVault()
	if err != nil {
		return nil, server.ErrNoBoard
	}
	return entry.Device, nil
}

func (a *App) ownServer(id string) error { return a.servers().Records.Mine(id) }

func (a *App) servers() *server.Manager {
	a.serverOnce.Do(func() {
		m := server.NewManager(a.serverBoards, func() (server.Board, error) {
			if _, err := a.keyStore(); err != nil {
				return nil, err
			}
			return a.chosenBoard()
		})
		m.Records.Chosen = a.chosenBoard
		m.Log = a.logf
		m.WorkDir = filepath.Join(configDir(), "server-files")
		m.OnChange = func() { a.emit("servers:changed", nil) }
		m.OnTransfer = func(t server.Transfer) { a.emit("server:transfer", t) }
		m.OnWork = func(f server.OpenFile) {
			if f.State == server.WorkConflict {
				a.notifyForce(f.Name+" was also changed on another computer", f.Message, "servers")
			}
			a.emit("server:file", f)
		}
		m.OnTaken = a.vaultTaken
		r := vmachine.NewRemote(m, a.machines())
		r.Progress = a.machines().Progress
		r.Log = a.logf
		r.OnChange = func() { a.emit("vms:changed", nil) }
		d := &server.Drives{Servers: m, Vaults: a.vm, Progress: a.serverProgress, Notice: func(title, body string) {
			a.notifyForce(title, body, "vaults")
			a.emit("server:note", title+". "+body)
		}, OnWait: a.recoverLater, Apart: true}
		a.mu.Lock()
		a.srv, a.remote, a.drives = m, r, d
		a.mu.Unlock()
	})
	return a.srv
}

func (a *App) remoteMachines() *vmachine.Remote {
	a.servers()
	return a.remote
}

func (a *App) serverProgress(text string) server.Progress {
	a.progress("server", 0, 0, text)
	return func(done, total int64) { a.progress("server", int(done>>10), int(total>>10), text) }
}

func (a *App) closeServers(serial string, stopMachines bool) {
	a.closeFiles(serial, !stopMachines)
	if stopMachines {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		vmachine.StopRunning(ctx, func(s vmachine.RunState) bool { return serial == "" || s.Board == serial })
	}
	a.mu.Lock()
	m, d := a.srv, a.drives
	a.mu.Unlock()
	if m != nil {
		if serial == "" {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			d.CloseAllLive(ctx, "")
			cancel()
		}
		m.CloseFor(serial)
	}
}

func (a *App) lockDevice(serial string) error {
	if _, err := a.vm.LockForDevice(a.ctxOrBg(), serial); err != nil {
		return err
	}
	a.closeServers(serial, true)
	return nil
}

func (a *App) machineNotesLoop() {
	a.servers()
	go func() {
		go a.drives.Watch(a.ctxOrBg())
		a.drives.CleanStale(a.ctxOrBg())
		a.emit("vaults:changed", nil)
	}()
	for {
		select {
		case <-a.ctxOrBg().Done():
			return
		case <-time.After(3 * time.Second):
		}
		for _, note := range a.remote.TakeNotes() {
			a.notifyForce("Virtual machine", note, "machines")
			a.emit("machine:note", note)
			a.emit("vms:changed", nil)
		}
	}
}

func (a *App) ListServers() ([]server.View, error) { return a.servers().List() }

func (a *App) CheckServer(id string) (server.View, error) {
	if err := a.ownServer(id); err != nil {
		return server.View{}, err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 25*time.Second)
	defer cancel()
	v, err := a.servers().Check(ctx, id)
	if err != nil {
		return v, err
	}
	a.mu.Lock()
	first := !a.recovered[v.ID]
	if a.recovered == nil {
		a.recovered = map[string]bool{}
	}
	a.recovered[v.ID] = true
	a.mu.Unlock()
	if first {
		go a.recoverServer(v)
	}
	return v, nil
}

func (a *App) recoverLater(serverID string) {
	a.mu.Lock()
	delete(a.recovered, serverID)
	a.mu.Unlock()
}

func (a *App) recoverServer(v server.View) {
	ctx := a.ctxOrBg()
	m := a.servers()
	again := func() { a.recoverLater(v.ID) }
	n, err := m.Recover(ctx, v.ID)
	if err != nil {
		a.logf("warn", "[Server] Some changes from last time are not on %s yet: %v", v.Name, err)
		again()
	}
	if n > 0 {
		a.logf("info", "[Server] %d changed file(s) from last time are on %s now", n, v.Name)
		a.emit("servers:changed", nil)
	}
	if err := a.drives.Recover(ctx, v.ID); err != nil {
		again()
	}
	a.emit("vaults:changed", nil)
}

type ServerProbe struct {
	Request     server.SetupRequest `json:"request"`
	Fingerprint string              `json:"fingerprint"`
	Known       string              `json:"known"`
	// Note is about an address that could not be checked from here.
	Note string `json:"note"`
}

func (a *App) ProbeServer(r server.SetupRequest) (ServerProbe, error) {
	r.Password, r.SudoPassword, r.KeyPassphrase = "", "", ""
	if err := server.CleanRequest(&r); err != nil {
		return ServerProbe{}, err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 30*time.Second)
	defer cancel()
	line, note, err := server.Probe(ctx, r)
	if err != nil {
		return ServerProbe{}, err
	}
	r.HostKey = line
	p := ServerProbe{Request: r, Fingerprint: server.Fingerprint(line), Note: note}
	if list, err := a.servers().List(); err == nil {
		for _, s := range list {
			if s.Fingerprint == p.Fingerprint {
				p.Known = s.Name
			}
		}
	}
	return p, nil
}

func (a *App) StartServerSetup(r server.SetupRequest) (server.SetupState, error) {
	a.CloseServerSetup()
	s, err := a.servers().NewSetup(r, func(st server.SetupState) { a.emit("server:setup", st) })
	if err != nil {
		return server.SetupState{}, err
	}
	a.mu.Lock()
	a.setup = s
	a.mu.Unlock()
	go func() { _ = s.Run(a.ctxOrBg()) }()
	return s.State(), nil
}

func (a *App) currentSetup() *server.Setup {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.setup
}

// ServerSetupState is the setup that was going on when the page was left.
func (a *App) ServerSetupState() *server.SetupState {
	s := a.currentSetup()
	if s == nil {
		return nil
	}
	st := s.State()
	return &st
}

func (a *App) RetryServerSetup(r server.SetupRequest) error {
	s := a.currentSetup()
	if s == nil {
		return errors.New("start the wizard again")
	}
	go func() { _ = s.Retry(a.ctxOrBg(), r) }()
	return nil
}

func (a *App) CloseServerSetup() {
	a.mu.Lock()
	s := a.setup
	a.setup = nil
	a.mu.Unlock()
	if s != nil {
		ctx, cancel := context.WithTimeout(a.ctxOrBg(), 20*time.Second)
		defer cancel()
		s.Close(ctx)
	}
}

func (a *App) ServerBoardKeys() ([]server.BoardKey, error) { return a.servers().BoardKeys() }

// AddKeyToServer puts the public key of an SSH key on a server and tries it.
func (a *App) AddKeyToServer(q server.AddKeyRequest) (server.AddedKey, error) {
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 3*time.Minute)
	defer cancel()
	return a.servers().AddKey(ctx, q)
}

func (a *App) ChooseServerKey() (string, error) {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".ssh")
	if _, err := os.Stat(dir); err != nil {
		dir = home
	}
	path, err := front.OpenFile(front.Files{Title: "Choose the private key you use for this server", Folder: dir, Hidden: true, Later: true})
	if err != nil || path == "" {
		return "", errors.New("cancelled")
	}
	return path, nil
}

func (a *App) RenameServer(id, name string) error { return a.servers().Rename(id, name) }

// SetServerAddresses changes where a server is: inside its network, and from
// outside. It returns a note about an address that does not answer from here.
func (a *App) SetServerAddresses(id string, inside, outside server.Address) (string, error) {
	if err := a.ownServer(id); err != nil {
		return "", err
	}
	return a.servers().SetAddresses(a.ctxOrBg(), id, inside, outside)
}

func (a *App) MeasureServer(id string) (server.Speed, error) {
	if err := a.ownServer(id); err != nil {
		return server.Speed{}, err
	}
	return a.servers().Measure(a.ctxOrBg(), id, func(text string) { a.progress("server", 0, 0, text) })
}

func (a *App) ServerContents(id string) (server.Contents, error) {
	if err := a.ownServer(id); err != nil {
		return server.Contents{}, err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 20*time.Second)
	defer cancel()
	return a.servers().Contents(ctx, id)
}

func (a *App) RemoveServer(id string, o server.RemoveOptions) error {
	if err := a.ownServer(id); err != nil {
		return err
	}
	for _, s := range vmachine.Running() {
		if s.Server == id {
			return fmt.Errorf("%s still runs from this server; shut it down first", s.Name)
		}
	}
	for _, v := range a.vm.List() {
		if v.Server == id && v.Mounted {
			return fmt.Errorf("the vault %s from this server is still open; lock it first", v.Name)
		}
	}
	if err := a.servers().Remove(a.ctxOrBg(), id, o); err != nil {
		return err
	}
	a.mu.Lock()
	backups := a.settings.BackupServer == id
	a.mu.Unlock()
	if backups {
		return a.SetBackupServer("")
	}
	return nil
}

func (a *App) ServerHome(place string) (string, error) {
	fs, err := a.servers().Place(place)
	if err != nil {
		return "", err
	}
	if p, ok := fs.(*server.PlainFS); ok {
		return p.Home(a.ctxOrBg())
	}
	return "/", nil
}

func (a *App) ListServerFolder(place, dir string) ([]server.Entry, error) {
	fs, err := a.servers().Place(place)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 60*time.Second)
	defer cancel()
	list, err := fs.List(ctx, dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("SERVER_NO_FOLDER: this folder is no longer there")
	}
	return list, err
}

func entryName(name string) (string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", errors.New("type a name")
	case name == "." || name == ".." || strings.ContainsAny(name, "/\x00"):
		return "", errors.New("a name cannot contain /")
	}
	return name, nil
}

func (a *App) MakeServerFolder(place, dir, name string) (string, error) {
	name, err := entryName(name)
	if err != nil {
		return "", err
	}
	fs, err := a.servers().Place(place)
	if err != nil {
		return "", err
	}
	return name, fs.Mkdir(a.ctxOrBg(), fs.Join(dir, name))
}

func (a *App) RenameServerEntry(place, path, name string) (string, error) {
	name, err := entryName(name)
	if err != nil {
		return "", err
	}
	fs, err := a.servers().Place(place)
	if err != nil {
		return "", err
	}
	dir, old := fs.Split(path)
	if old == name {
		return name, nil
	}
	return name, fs.Rename(a.ctxOrBg(), path, fs.Join(dir, name), false)
}

func (a *App) TransferConflicts(r server.TransferRequest) ([]string, error) {
	return a.servers().Conflicts(a.ctxOrBg(), r)
}

func (a *App) StartTransfer(r server.TransferRequest) (server.Transfer, error) {
	return a.servers().StartTransfer(r)
}

func (a *App) ListTransfers() []server.Transfer { return a.servers().Transfers() }

func (a *App) CancelTransfer(id string) { a.servers().CancelTransfer(id) }

func (a *App) ClearTransfers() { a.servers().ClearTransfers() }

func (a *App) ChooseUploads(folder bool) ([]string, error) {
	if folder {
		path, err := front.OpenFolder(front.Files{Title: "Choose a folder to upload"})
		if err != nil || path == "" {
			return nil, errors.New("cancelled")
		}
		return []string{path}, nil
	}
	paths, err := front.OpenFiles(front.Files{Title: "Choose files to upload", Later: true})
	if err != nil || len(paths) == 0 {
		return nil, errors.New("cancelled")
	}
	return paths, nil
}

func (a *App) ChooseDownloadFolder() (string, error) {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, "Downloads")
	if _, err := os.Stat(dir); err != nil {
		dir = home
	}
	path, err := front.OpenFolder(front.Files{Title: "Where should the files go?", Folder: dir})
	if err != nil || path == "" {
		return "", errors.New("cancelled")
	}
	return path, nil
}

func (a *App) OpenServerFile(place, path string) (server.OpenFile, error) {
	m := a.servers()
	fs, err := m.Place(place)
	if err != nil {
		return server.OpenFile{}, err
	}
	_, name := fs.Split(path)
	f, err := m.OpenForEdit(a.ctxOrBg(), place, path, a.serverProgress("Opening "+name+"…"))
	if err != nil {
		return f, err
	}
	a.OpenPath(f.Local)
	return f, nil
}

func (a *App) ServerOpenFiles() []server.OpenFile { return a.servers().OpenFiles() }

func (a *App) SaveServerFile(id string) error {
	return a.servers().SaveOpenFile(a.ctxOrBg(), id)
}

func (a *App) CloseServerFile(id string, discard bool) error {
	return a.servers().CloseFile(a.ctxOrBg(), id, discard)
}

type ServerVaultList struct {
	Folders    []server.VaultInfo `json:"folders"`
	Containers []server.DriveView `json:"containers"`
}

func (a *App) ServerVaults(id string) (ServerVaultList, error) {
	if err := a.ownServer(id); err != nil {
		return ServerVaultList{}, err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 25*time.Second)
	defer cancel()
	var out ServerVaultList
	var err error
	if out.Folders, err = a.servers().Vaults(ctx, id); err != nil {
		return out, err
	}
	out.Containers, err = a.drives.List(ctx, id)
	return out, err
}

func (a *App) CreateServerVault(serverID, name string) (server.VaultInfo, error) {
	if err := a.ownServer(serverID); err != nil {
		return server.VaultInfo{}, err
	}
	a.progress("server", 0, 0, "Making the vault on the server…")
	return a.servers().CreateVault(a.ctxOrBg(), serverID, name)
}

func (a *App) OpenServerVault(serverID, id string) (server.VaultInfo, error) {
	if err := a.ownServer(serverID); err != nil {
		return server.VaultInfo{}, err
	}
	return a.servers().OpenVault(a.ctxOrBg(), serverID, id)
}

func (a *App) CloseServerVault(serverID, id string) error {
	return a.servers().CloseVault(a.ctxOrBg(), serverID, id)
}

func (a *App) RenameServerVault(serverID, id, name string) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	return a.servers().RenameVault(a.ctxOrBg(), serverID, id, name)
}

func (a *App) DeleteServerVault(serverID, id string) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	return a.servers().DeleteVault(a.ctxOrBg(), serverID, id)
}

func (a *App) ServerVaultKey(serverID, id string) (server.VaultKey, error) {
	if err := a.ownServer(serverID); err != nil {
		return server.VaultKey{}, err
	}
	return a.servers().VaultKey(serverID, id)
}

func (a *App) vaultTaken(serverID, id string) {
	for _, v := range a.vm.Registry() {
		if v.Server == serverID && v.ServerItem == id {
			a.notifyForce(v.Name+" was opened on another computer", "That computer took it over, so changes you make here are no longer saved. Lock it here.", "vaults")
			a.emit("vaults:changed", nil)
		}
	}
	a.emit("servers:changed", nil)
}

func (a *App) vaultLocked(ctx context.Context, v vault.Vault) error {
	if v.Server == "" {
		return nil
	}
	a.servers()
	return a.drives.AfterLock(ctx, v)
}

func (a *App) OpenServerContainer(serverID, id string, take bool, password string) (vault.View, error) {
	if err := a.ownServer(serverID); err != nil {
		return vault.View{}, err
	}
	a.servers()
	view, err := a.drives.Open(a.ctxOrBg(), serverID, id, take, password)
	if err == nil {
		a.reveal(view)
	}
	a.emit("servers:changed", nil)
	return view, err
}

func (a *App) RenameServerContainer(serverID, id, name string) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	a.servers()
	err := a.drives.Rename(a.ctxOrBg(), serverID, id, name)
	a.emit("servers:changed", nil)
	return err
}

// inUse marks the error of a vault that a program still uses, so that the page
// can offer to go on anyway.
func inUse(err error) error {
	if errors.Is(err, vault.ErrInUse) {
		return fmt.Errorf("VAULT_IN_USE: %w", err)
	}
	return err
}

// DeleteServerContainer deletes a vault from a server, also when it is open on
// this computer. force goes on when a program still uses it or when another
// computer has it open.
func (a *App) DeleteServerContainer(serverID, id string, force bool) (string, error) {
	if err := a.ownServer(serverID); err != nil {
		return "", err
	}
	a.servers()
	left, err := a.drives.Delete(a.ctxOrBg(), serverID, id, force)
	a.emit("servers:changed", nil)
	return left, inUse(err)
}

func (a *App) ChangeServerContainerPassword(serverID, id, oldPassword, newPassword string) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	a.servers()
	err := a.drives.ChangePassword(a.ctxOrBg(), serverID, id, oldPassword, newPassword)
	a.emit("servers:changed", nil)
	return inUse(err)
}

func (a *App) NewServerContainerKeyfile(serverID, id, password string, size int) (string, error) {
	if err := a.ownServer(serverID); err != nil {
		return "", err
	}
	a.servers()
	left, err := a.drives.NewKeyfile(a.ctxOrBg(), serverID, id, password, size)
	a.emit("servers:changed", nil)
	return left, inUse(err)
}

func (a *App) CreateServerContainer(serverID string, r vault.CreateRequest) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	a.servers()
	_, err := a.drives.Create(a.ctxOrBg(), serverID, r)
	a.emit("servers:changed", nil)
	return err
}

func (a *App) MoveVaultToServer(id, serverID string, keepOld bool) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	a.servers()
	_, err := a.drives.MoveToServer(a.ctxOrBg(), id, serverID, keepOld)
	return inUse(err)
}

func (a *App) MoveVaultToComputer(serverID, id, path string, keepOld bool) (vault.View, error) {
	if err := a.ownServer(serverID); err != nil {
		return vault.View{}, err
	}
	a.servers()
	v, err := a.drives.MoveToComputer(a.ctxOrBg(), serverID, id, path, keepOld)
	a.emit("servers:changed", nil)
	return v, inUse(err)
}

func (a *App) ServerMachines(serverID string) ([]vmachine.ServerMachine, error) {
	if err := a.ownServer(serverID); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 25*time.Second)
	defer cancel()
	list, err := a.remoteMachines().List(ctx, serverID)
	for i := range list {
		list[i].SSHLine = sshCommand(list[i].VM)
	}
	return list, err
}

func (a *App) CreateServerMachine(serverID string, r vmachine.Request) (vmachine.VM, error) {
	if err := a.ownServer(serverID); err != nil {
		return vmachine.VM{}, err
	}
	return a.createMachine(r, func(r vmachine.Request) (vmachine.VM, error) {
		return a.remoteMachines().Create(a.ctxOrBg(), serverID, r)
	})
}

func (a *App) StartServerMachine(serverID, id string, take bool) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	return a.remoteMachines().Start(a.ctxOrBg(), serverID, id, take)
}

// UpgradeServerMachine gives a machine of an older espcrypt a disk that is
// encrypted completely.
func (a *App) UpgradeServerMachine(serverID, id string) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	return a.remoteMachines().Upgrade(a.ctxOrBg(), serverID, id)
}

func (a *App) StopServerMachine(id string, force bool) error {
	return a.remoteMachines().Stop(id, force)
}

func (a *App) UpdateServerMachine(serverID string, vm vmachine.VM) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	was, _ := a.remoteMachines().Get(a.ctxOrBg(), serverID, vm.ID)
	if err := a.remoteMachines().Update(a.ctxOrBg(), serverID, vm); err != nil {
		return err
	}
	return a.handUSB(was.USB, vm.USB)
}

func (a *App) RedoServerMachineSetup(serverID, id string) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	return a.remoteMachines().Resetup(a.ctxOrBg(), serverID, id)
}

func (a *App) DeleteServerMachine(serverID, id string, force bool) error {
	if err := a.ownServer(serverID); err != nil {
		return err
	}
	vm, _ := a.remoteMachines().Get(a.ctxOrBg(), serverID, id)
	err := a.remoteMachines().Delete(a.ctxOrBg(), serverID, id, force)
	if err == nil {
		a.dropMachineKey(vm)
		_ = a.handUSB(vm.USB, nil)
	}
	return err
}

func (a *App) MoveMachineToServer(id, serverID string, keepOld bool) (vmachine.VM, error) {
	if err := a.ownServer(serverID); err != nil {
		return vmachine.VM{}, err
	}
	return a.remoteMachines().MoveToServer(a.ctxOrBg(), id, serverID, keepOld)
}

func (a *App) MoveMachineToComputer(serverID, id, folder, storage string, keepOld bool) (vmachine.VM, error) {
	if err := a.ownServer(serverID); err != nil {
		return vmachine.VM{}, err
	}
	return a.remoteMachines().MoveToLocal(a.ctxOrBg(), serverID, id, folder, storage, keepOld)
}

func (a *App) checkUpdatePossible() error {
	if goruntime.GOOS == "windows" && vmachine.AnyRunning() {
		return errors.New("shut down the machines that run from a server first: Windows cannot replace espcrypt while they run")
	}
	return nil
}
