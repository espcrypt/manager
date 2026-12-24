package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"espcrypt/internal/vmachine"
)

const vmUsage = `usage: espcrypt vm <command>

  vm list                          your virtual machines
  vm distros                       Linux systems that can be installed
  vm check                         QEMU, accelerator and GPU passthrough support
  vm install-qemu                  install QEMU
  vm new <name> [options]          make a machine on its own encrypted drive
      --distro ubuntu|debian|fedora|mint|arch|opensuse|kali|alpine
      --iso <file.iso>             install from your own ISO instead
      --auto --user <u> --password <p> [--desktop]
                                   fully automatic Ubuntu or Debian
      --ssh password|key|open|off  signing in with SSH after --auto (open: no password at all)
      --ssh-key <file.pub>         the public key for --ssh key; without it a new key on your espvault
      --os linux|windows|other     (default linux)
      --disk 40GB --memory 4GB --cpus 4
      --network nat|bridged|hostonly|none  [--bridge br0]
      --gpu std|virtio|virtio-gl|passthrough|none  [--pci 0000:01:00.0,0000:01:00.1]
      --arch x86_64|aarch64
      --storage any|local          other computers too (exFAT) or only this one (macOS Extended, Ext4, NTFS)
      --cipher fast|max            AES (hardware fast, default) or AES-Twofish-Serpent
      --win11                      Windows 11: skip the TPM, Secure Boot, RAM and CPU checks
      --server <server>            keep the disk on a server (espcrypt server add); it runs here
  vm open <file.vm32>              add a machine from its file and start it, also when it was
                                   made on another computer; [--keyfile <id>] [--no-start]
  vm portable <name>               make a machine of "--storage local" work on every computer
  vm start <name> [--take-over]    unlock its drive and start it; --take-over starts a server machine
                                   that another computer still holds (only after it crashed)
      --ssh password|key|open|off  set up signing in with SSH while it runs (key: a new key on your
                                   espvault); [--user <u>] [--password <p>]
  vm stop <name> [--force]         shut it down
  vm set <name>                    show its settings, or change them while it is stopped:
      --name --memory 4GB --cpus 4 --threads 2 --cpu-model <m> --arch --lock-after on|off
      --network nat|bridged|hostonly|none --bridge br0 --mac <address> --forward tcp:8080:80,...
      --gpu --pci --iso <file> --usb <vendor:product>,... --bypass on|off --extra "<QEMU arguments>"
      --with-desktop on|off          used when it is set up (again): espcrypt vm redo <name>
      an empty value ("") takes a list or a file away
  vm ssh <name>                    the ssh command that signs in to it
      --ssh password|key|open|off  set that up in a machine on a server that runs here
  vm usb                          the USB devices of this computer, for vm set --usb
  vm usb back <vendor:product>    give a USB device back to this computer
  vm redo <name>                   start from the installer again the next time
  vm share <name> <vault>          let this Linux machine use a vault while it is open; --off stops it
  vm upgrade <name>                a safer disk for a server machine of an older espcrypt (once)
  vm delete <name> [--keep-drive]  delete the machine, its encrypted drive and the keyfile on your espvault
                                   (without that espvault the keyfile stays behind on it)
  vm move <name> --to <server>     put a machine of this computer on a server
  vm move <name> --to local        and back; [--folder <dir>] [--storage any|local]
      --keep                       keep the old copy too

A machine is one .vm32 file with its disk and its settings, encrypted. Shut it
down, copy the file to another computer (Mac, Windows or Linux), and open it there.
A machine on a server runs on this computer with its disk on the server, on one
computer at a time.`

func vmCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list distros check install-qemu new open portable start stop delete move share upgrade set ssh usb redo")
	f, err := parseFlags(rest, "distro iso os disk memory cpus network bridge gpu pci arch user password storage cipher keyfile server to folder ssh ssh-key "+vmSetFlags, "auto desktop force win11 keep-drive no-start take-over keep yes off")
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch cmd {
	case "":
		fmt.Println(vmUsage)
		return nil
	case "distros":
		for _, d := range vmachine.Distros {
			auto := ""
			if d.Auto {
				auto = " (automatic install)"
			}
			fmt.Printf("%-9s %-24s %s%s\n", d.ID, d.Name, strings.Join(d.Arches, ", "), auto)
		}
		return nil
	case "check":
		in := vmachine.Detect()
		fmt.Println("QEMU installed:", in.Installed)
		fmt.Println("Architectures: ", strings.Join(in.Arches, ", "))
		fmt.Println("Accelerator:   ", in.Accel)
		fmt.Println("GPU passthrough:", in.CanPCI)
		for _, d := range vmachine.ListPCI() {
			fmt.Printf("  %s  %-5s  %s  (driver %s)\n", d.Address, d.Class, d.Name, d.Driver)
		}
		if !in.Installed {
			fmt.Println("Install with:", in.Install)
		}
		return nil
	case "usb":
		return vmUSB(ctx, f)
	case "install-qemu":
		line := strings.Fields(vmachine.Detect().Install)
		if len(line) == 0 || line[0] == "install" {
			return errors.New("install QEMU with your package manager")
		}
		c := exec.Command(line[0], line[1:]...)
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		return c.Run()
	}
	m := manager(bs)
	vmm := vmachine.NewManager(m)
	m.BeforeLock = vmm.StopForVault
	vmm.Progress = func(stage string, done, total int64) { report(stage, int(done>>10), int(total>>10)) }
	switch cmd {
	case "list":
		list := vmm.List()
		if len(list) == 0 {
			fmt.Println("No virtual machines yet (espcrypt vm new <name> --distro ubuntu)")
		}
		for _, v := range list {
			state := machineState(v)
			fmt.Printf("%-20s %-8s %-8s %2d CPU  %5d MB  %4d GB  net %s  gpu %s\n", v.Name, v.OS, state, v.CPUs, v.MemoryMB, v.DiskGB, v.Network, v.GPU)
			if v.File != "" {
				missing := ""
				if !v.Exists {
					missing = "  (not found)"
				}
				fmt.Printf("  %s%s\n", v.File, missing)
			}
			if v.Setup {
				fmt.Println("  " + or(v.Stalled, v.SetupText))
			}
			for _, n := range v.Notes {
				fmt.Println("  " + n)
			}
		}
		return listServerMachines(ctx, bs)
	case "new":
		if f.val["server"] != "" {
			return vmNewOnServer(ctx, f, bs)
		}
		return vmNew(ctx, vmm, f, bs)
	}
	name := strings.Join(f.args, " ")
	if name == "" {
		return errors.New("usage: espcrypt vm " + cmd + " <name>")
	}
	switch cmd {
	case "open":
		return vmOpen(ctx, name, f, bs)
	case "set":
		return vmSet(ctx, vmm, name, f, bs)
	case "redo":
		return vmRedo(ctx, vmm, name, bs)
	case "share":
		return vmShare(ctx, vmm, f, bs)
	case "portable":
		if err := machineBoard(vmm, name, bs); err != nil {
			return err
		}
		vm, err := vmm.MakePortable(ctx, name)
		endReport()
		if err != nil {
			return err
		}
		fmt.Println(vm.Name, "now works on every computer. Its old drive stays in your vaults (espcrypt vaults) until you delete it.")
	case "move":
		return vmMove(ctx, name, f, bs)
	}
	if cmd == "ssh" && !f.has("ssh") {
		return vmSSH(ctx, vmm, name, bs)
	}
	if _, err := vmm.Store.Get(name); err != nil && len(bs) > 0 {
		return serverMachineCmd(ctx, cmd, name, f, bs)
	}
	switch cmd {
	case "upgrade":
		return errors.New(name + " is on this computer; only a machine on a server needs this")
	case "start":
		if err := machineBoard(vmm, name, bs); err != nil {
			return err
		}
		vm, err := vmm.Store.Get(name)
		if err != nil {
			return err
		}
		name = vm.ID // starting can read another name from its drive
		if err := vmm.Start(ctx, name); err != nil {
			return err
		}
		if f.has("ssh") {
			vm, err := vmm.Store.Get(name)
			if err == nil {
				b, _ := pick(bs, "")
				err = machineSSHSetup(ctx, b, vm, f, func(ctx context.Context, s vmachine.SSHSetup, show func(string)) (vmachine.VM, error) {
					return vmm.SetupSSH(ctx, vm.ID, s, show)
				})
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "SSH is not set up:", err)
			}
		}
		return whileRunning(vmm, name)
	case "ssh":
		return errors.New("a machine of this computer gets SSH while it starts: espcrypt vm start <name> --ssh " + f.val["ssh"])
	case "stop":
		vm, err := vmm.Store.Get(name)
		if err != nil {
			return err
		}
		if err := vmm.Stop(name, f.has("force")); err != nil {
			return err
		}
		return waitStopped(vm.Name, func() bool {
			return slices.ContainsFunc(vmm.List(), func(s vmachine.Status) bool { return s.ID == vm.ID && s.Running })
		})
	case "delete":
		_ = machineBoard(vmm, name, bs)
		vm, _ := vmm.Store.Get(name)
		if err := yes(f, "Delete the machine "+vm.Name+map[bool]string{true: "?", false: " and its disk? Everything in it is gone for good."}[f.has("keep-drive")]); err != nil {
			return err
		}
		left, err := vmm.Delete(ctx, name, !f.has("keep-drive"))
		if err != nil {
			return err
		}
		if b, berr := pick(bs, ""); berr == nil && vm.SSHKey != "" {
			boardKeys{b}.drop(vm)
		}
		if err := vmm.HandUSB(ctx, vm.USB, nil); err != nil {
			fmt.Fprintln(os.Stderr, "warning:", err)
		}
		if left != "" {
			left = "; " + left
		}
		fmt.Println(name, "deleted"+left)
	}
	return nil
}

// vmShare lets a machine use a vault, or no longer.
func vmShare(ctx context.Context, vmm *vmachine.Manager, f *flagSet, bs []*board) error {
	if len(f.args) != 2 {
		return errors.New("usage: espcrypt vm share <name> <vault> [--off]")
	}
	key, vaultName := "", f.args[1]
	for _, v := range vmm.Vaults.List() {
		if v.ID == vaultName || strings.EqualFold(v.Name, vaultName) {
			key, vaultName = vmachine.ShareKey(v.Vault), v.Name
		}
	}
	var l *link
	vm, err := vmm.Store.Get(f.args[0])
	if key == "" || err != nil {
		var lerr error
		if l, lerr = serverLink(bs); lerr != nil {
			return lerr
		}
		defer l.CloseAll()
	}
	if key == "" {
		list, lerr := l.List()
		if lerr != nil {
			return lerr
		}
		for _, s := range list {
			if v, verr := l.fileVault(ctx, s, vaultName); verr == nil {
				key, vaultName = s.ID+"/"+v.ID, v.Name
			}
		}
		if key == "" {
			return fmt.Errorf("no vault %q", vaultName)
		}
	}
	change := func(vm *vmachine.VM) {
		vm.Shares = slices.DeleteFunc(slices.Clone(vm.Shares), func(k string) bool { return k == key })
		if !f.has("off") {
			vm.Shares = append(vm.Shares, key)
		}
	}
	if err == nil {
		change(&vm)
		err = vmm.Update(vm)
	} else {
		var m vmachine.ServerMachine
		if m, err = l.remote.Find(ctx, f.args[0]); err == nil {
			vm = m.VM
			change(&vm)
			err = l.remote.Update(ctx, m.Server, vm)
		}
	}
	if err != nil {
		return err
	}
	if f.has("off") {
		fmt.Printf("%s no longer uses %s\n", vm.Name, vaultName)
	} else {
		fmt.Printf("%s can read and change everything in %s, when that vault is open before the machine starts\n", vm.Name, vaultName)
	}
	return nil
}

func machineBoard(vmm *vmachine.Manager, name string, bs []*board) error {
	vm, err := vmm.Store.Get(name)
	if err != nil {
		return err
	}
	view, err := vmm.Vaults.Get(vm.VaultID)
	if err != nil {
		return nil
	}
	_, err = unlockFor(view, bs)
	return err
}

func vmOpen(ctx context.Context, path string, f *flagSet, bs []*board) error {
	path = absPath(path)
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		return fmt.Errorf("file not found: %s", path)
	}
	id, err := f.number("keyfile", -1)
	if err != nil {
		return err
	}
	m := manager(bs)
	if v, ok := m.FindByPath(path); ok {
		if view, gerr := m.Get(v.ID); gerr == nil {
			if bs, err = unlockFor(view, bs); err != nil {
				return err
			}
		}
	} else {
		b, err := unlockedBoard(bs, "")
		if err != nil {
			return err
		}
		bs = []*board{b}
	}
	m = manager(bs)
	vmm := vmachine.NewManager(m)
	m.BeforeLock = vmm.StopForVault
	vmm.Progress = func(stage string, done, total int64) { report(stage, int(done>>10), int(total>>10)) }
	vmm.Log = func(level, format string, args ...any) {
		if level != "info" {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}
	r, err := vmm.OpenFile(ctx, path, id)
	endReport()
	if err != nil {
		return err
	}
	if r.Machine == nil {
		fmt.Println("More than one keyfile can belong to this machine. Choose one with --keyfile:")
		for _, c := range r.Choices {
			fmt.Printf("  %d  %s\n", c.ID, c.Label)
		}
		return nil
	}
	if r.Added {
		fmt.Println(r.Machine.Name, "is added to your machines")
	}
	if f.has("no-start") {
		return m.Lock(ctx, r.Machine.VaultID)
	}
	err = vmm.Start(ctx, r.Machine.ID)
	endReport()
	if err != nil {
		return err
	}
	return whileRunning(vmm, r.Machine.ID)
}

func machineState(v vmachine.Status) string {
	switch {
	case !v.Running:
		return "stopped"
	case v.Stopping > 0:
		return "stopping"
	case v.Setup:
		return "setup"
	}
	return "running"
}

const stopWait = 30 * time.Second

func waitStopped(name string, runs func() bool) error {
	for till := time.Now().Add(stopWait); time.Now().Before(till); time.Sleep(300 * time.Millisecond) {
		if !runs() {
			fmt.Println(name, "is off")
			return nil
		}
	}
	return fmt.Errorf("%s does not shut down by itself. Cut its power with: espcrypt vm stop %q --force", name, name)
}

// whileRunning stays until the machine is off, and shuts it down on Ctrl+C.
func whileRunning(vmm *vmachine.Manager, name string) error {
	vm, err := vmm.Store.Get(name)
	if err != nil {
		return err
	}
	status := func() vmachine.Status {
		for _, s := range vmm.List() {
			if s.ID == vm.ID {
				return s
			}
		}
		return vmachine.Status{}
	}
	if status().Setup {
		fmt.Println(vm.Name, "sets itself up now, without a window; it opens when that is ready. Press Ctrl+C to turn it off")
	} else {
		fmt.Println(vm.Name, "is running; close its window or press Ctrl+C to stop")
	}
	asked := make(chan os.Signal, 2)
	signal.Notify(asked, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(asked)
	done := make(chan struct{})
	go func() { vmm.Wait(vm.ID); close(done) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	force, setup, said := false, false, ""
	for {
		select {
		case <-done:
			endReport()
			return nil
		case <-asked:
			endReport()
			if force {
				fmt.Println("Cutting the power of", vm.Name)
			} else {
				fmt.Println("Shutting down "+vm.Name+"; press Ctrl+C again to cut its power")
			}
			if err := vmm.Stop(vm.ID, force); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
			force = true
		case <-tick.C:
			s := status()
			if s.Stalled != "" && s.Stalled != said {
				said = s.Stalled
				fmt.Fprintln(os.Stderr, said)
			}
			if setup && s.Running && !s.Setup {
				fmt.Println(vm.Name, "is ready")
			}
			setup = s.Setup
		}
	}
}

func vmNew(ctx context.Context, vmm *vmachine.Manager, f *flagSet, bs []*board) error {
	name := strings.Join(f.args, " ")
	if name == "" {
		return errors.New("usage: espcrypt vm new <name> --distro ubuntu [--disk 40GB --memory 4GB --cpus 4]")
	}
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	req, err := machineRequest(name, f)
	if err != nil {
		return err
	}
	vm, err := boardKeys{b}.withKey(req, func(r vmachine.Request) (vmachine.VM, error) { return vmm.Create(ctx, r) })
	endReport()
	if err != nil {
		return err
	}
	fmt.Printf("%s is ready on its own encrypted drive; start it with: espcrypt vm start %q\n", vm.Name, vm.Name)
	return nil
}

func machineRequest(name string, f *flagSet) (vmachine.Request, error) {
	gb := func(key, def string) (int, error) {
		mb, err := parseSize(f.get(key, def))
		return mb / 1024, err
	}
	disk, err := gb("disk", "40GB")
	if err != nil {
		return vmachine.Request{}, err
	}
	mem, err := parseSize(f.get("memory", "4GB"))
	if err != nil {
		return vmachine.Request{}, err
	}
	cpus, err := f.number("cpus", 2)
	if err != nil {
		return vmachine.Request{}, err
	}
	var pci []string
	if p := f.val["pci"]; p != "" {
		pci = strings.Split(p, ",")
	}
	sshKey := ""
	if p := f.val["ssh-key"]; p != "" {
		line, err := os.ReadFile(p)
		if err != nil {
			return vmachine.Request{}, err
		}
		if sshKey = vmachine.PublicKey(string(line)); sshKey == "" {
			return vmachine.Request{}, errors.New(p + " is not a public SSH key; use the .pub file")
		}
	}
	mode := f.val["ssh"]
	if mode == "" && sshKey != "" {
		mode = vmachine.SSHKeyOnly
	}
	return vmachine.Request{
		Name: name, OS: f.get("os", "linux"), Distro: f.val["distro"], ISO: f.val["iso"], Auto: f.has("auto"), User: f.val["user"], Password: f.val["password"], SSH: mode, SSHKey: sshKey,
		Desktop: f.has("desktop"), DiskGB: disk, MemoryMB: mem, CPUs: cpus, Network: f.get("network", "nat"), Bridge: f.val["bridge"],
		GPU: f.get("gpu", "std"), PCI: pci, Arch: f.val["arch"], Storage: f.get("storage", "any"), Cipher: f.get("cipher", "fast"), Win11: f.has("win11"), Bypass: f.has("win11"),
	}, nil
}
