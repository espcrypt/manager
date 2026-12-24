package main

// Changing machines, SSH into them, and USB devices for them.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/sshagent"
	"espcrypt/internal/vmachine"
)

// boardKeys are the SSH keys of the board, for machines.
type boardKeys struct{ b *board }

func (k boardKeys) find(public string) (espcrypt.SSHKey, bool) {
	if public == "" {
		return espcrypt.SSHKey{}, false
	}
	keys, err := k.b.dev.ListSSHKeys()
	if err != nil {
		return espcrypt.SSHKey{}, false
	}
	for _, key := range keys {
		if line, _, err := publicKeyLine(key); err == nil && vmachine.PublicKey(line) == public {
			return key, true
		}
	}
	return espcrypt.SSHKey{}, false
}

// add makes a key for a machine; undo deletes it again.
func (k boardKeys) add(name string) (public string, undo func(), err error) {
	alg := espcrypt.AlgP256
	if slices.Contains(k.b.st.SSHKeyTypes, espcrypt.AlgEd25519) {
		alg = espcrypt.AlgEd25519
	}
	key, err := k.b.dev.NewSSHKey(vmachine.KeyName(name), alg, 0)
	if err != nil {
		return "", nil, err
	}
	line, _, err := publicKeyLine(key)
	if err != nil {
		return "", nil, err
	}
	return vmachine.PublicKey(line), func() { _ = k.b.dev.DeleteDataObject(key.ID) }, nil
}

// drop deletes the key that was made for a machine.
func (k boardKeys) drop(vm vmachine.VM) {
	if key, ok := k.find(vm.SSHKey); ok && strings.HasPrefix(key.Label, vmachine.KeyPrefix) {
		if err := k.b.dev.DeleteDataObject(key.ID); err != nil {
			fmt.Fprintf(os.Stderr, "The SSH key of %s stays on your espvault: %v\n", vm.Name, err)
		}
	}
}

// withKey makes the key on the board that a new machine gets with --ssh key.
func (k boardKeys) withKey(r vmachine.Request, create func(vmachine.Request) (vmachine.VM, error)) (vmachine.VM, error) {
	if !r.Auto || r.SSH != vmachine.SSHKeyOnly || r.SSHKey != "" {
		return create(r)
	}
	public, undo, err := k.add(r.Name)
	if err != nil {
		return vmachine.VM{}, err
	}
	r.SSHKey = public
	vm, err := create(r)
	if err != nil {
		undo()
	}
	return vm, err
}

func machineSSHLine(vm vmachine.VM) string {
	agent := ""
	if !sshagent.ConfigInstalled() {
		agent = sshagent.ConfigPath()
	}
	return vmachine.SSHCommand(vm, agent)
}

// theMachine is a machine of this computer, or else of a server.
func theMachine(ctx context.Context, vmm *vmachine.Manager, name string, bs []*board) (vm vmachine.VM, server string, l *link, err error) {
	if vm, err = vmm.Store.Get(name); err == nil {
		return vm, "", nil, nil
	}
	if len(bs) == 0 {
		return vm, "", nil, err
	}
	if l, err = serverLink(bs); err != nil {
		return vm, "", nil, err
	}
	m, err := l.remote.Find(ctx, name)
	if err != nil {
		l.CloseAll()
		return vm, "", nil, err
	}
	return m.VM, m.Server, l, nil
}

const vmSetFlags = "name memory cpus network bridge gpu pci iso arch usb forward cpu-model threads mac extra lock-after bypass with-desktop"

func vmSet(ctx context.Context, vmm *vmachine.Manager, name string, f *flagSet, bs []*board) error {
	vm, server, l, err := theMachine(ctx, vmm, name, bs)
	if err != nil {
		return err
	}
	if l != nil {
		defer l.CloseAll()
	}
	usb := vm.USB
	changed := false
	for _, n := range strings.Fields(vmSetFlags) {
		changed = changed || f.has(n)
	}
	if !changed {
		fmt.Print(machineText(vm))
		return nil
	}
	for n, to := range map[string]*string{"name": &vm.Name, "network": &vm.Network, "bridge": &vm.Bridge, "gpu": &vm.GPU,
		"arch": &vm.Arch, "cpu-model": &vm.CPUModel, "mac": &vm.MAC, "extra": &vm.Extra} {
		if f.has(n) {
			*to = f.val[n]
		}
	}
	if f.has("iso") {
		if vm.ISO = f.val["iso"]; vm.ISO != "" {
			vm.ISO = absPath(vm.ISO)
		}
	}
	for n, to := range map[string]*[]string{"pci": &vm.PCI, "usb": &vm.USB, "forward": &vm.Forwards} {
		if !f.has(n) {
			continue
		}
		*to = nil
		for _, s := range strings.Split(f.val[n], ",") {
			if s = strings.TrimSpace(s); s != "" {
				*to = append(*to, s)
			}
		}
	}
	for n, to := range map[string]*bool{"lock-after": &vm.LockAfter, "bypass": &vm.Bypass, "with-desktop": &vm.Desktop} {
		if f.has(n) {
			if *to, err = onOff(f.val[n]); err != nil {
				return err
			}
		}
	}
	if vm.CPUs, err = f.number("cpus", vm.CPUs); err != nil {
		return err
	}
	if vm.Threads, err = f.number("threads", vm.Threads); err != nil {
		return err
	}
	if f.has("memory") {
		if vm.MemoryMB, err = parseSize(f.val["memory"]); err != nil {
			return err
		}
	}
	if l != nil {
		err = l.remote.Update(ctx, server, vm)
	} else {
		err = vmm.Update(vm)
	}
	if err != nil {
		return err
	}
	fmt.Println(vm.Name, "saved")
	if f.has("usb") {
		return vmm.HandUSB(ctx, usb, vm.USB)
	}
	return nil
}

func machineText(vm vmachine.VM) string {
	var b strings.Builder
	list := func(s []string) string { return or(strings.Join(s, ","), "-") }
	for _, l := range [][2]string{
		{"name", vm.Name}, {"os", vm.OS + " " + vm.Arch}, {"disk", fmt.Sprintf("%d GB", vm.DiskGB)},
		{"--memory", fmt.Sprintf("%dMB", vm.MemoryMB)}, {"--cpus", fmt.Sprint(vm.CPUs)}, {"--threads", fmt.Sprint(vm.Threads)},
		{"--cpu-model", or(vm.CPUModel, "-")}, {"--network", vm.Network}, {"--bridge", or(vm.Bridge, "-")}, {"--mac", or(vm.MAC, "-")},
		{"--forward", list(vm.Forwards)}, {"--gpu", vm.GPU}, {"--pci", list(vm.PCI)}, {"--usb", list(vm.USB)}, {"--iso", or(vm.ISO, "-")},
		{"--lock-after", onWord(vm.LockAfter)}, {"--with-desktop", onWord(vm.Desktop)}, {"--extra", or(vm.Extra, "-")}, {"ssh", or(machineSSHLine(vm), "-")},
	} {
		fmt.Fprintf(&b, "%-13s %s\n", l[0], l[1])
	}
	return b.String()
}

func vmRedo(ctx context.Context, vmm *vmachine.Manager, name string, bs []*board) error {
	vm, server, l, err := theMachine(ctx, vmm, name, bs)
	if err != nil {
		return err
	}
	if l != nil {
		defer l.CloseAll()
		err = l.remote.Resetup(ctx, server, vm.ID)
	} else {
		err = vmm.Resetup(vm.ID)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%s starts from its installer the next time: espcrypt vm start %q\n", vm.Name, vm.Name)
	return nil
}

// vmSSH shows the ssh command of a machine.
func vmSSH(ctx context.Context, vmm *vmachine.Manager, name string, bs []*board) error {
	vm, _, l, err := theMachine(ctx, vmm, name, bs)
	if err != nil {
		return err
	}
	if l != nil {
		l.CloseAll()
	}
	line := machineSSHLine(vm)
	if line == "" {
		return errors.New(vm.Name + " has no SSH from this computer. Start it with SSH set up: espcrypt vm start <name> --ssh password|key|open|off")
	}
	fmt.Println(line)
	return nil
}

// machineSSHSetup sets SSH up in a machine that this process runs, and waits
// for the user when espcrypt cannot get into it.
func machineSSHSetup(ctx context.Context, b *board, vm vmachine.VM, f *flagSet, do func(context.Context, vmachine.SSHSetup, func(string)) (vmachine.VM, error)) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	s := vmachine.SSHSetup{Mode: f.val["ssh"], User: f.val["user"], Password: f.val["password"]}
	undo := func() {}
	if b != nil {
		keys := boardKeys{b}
		if s.Mode == vmachine.SSHKeyOnly {
			if _, ok := keys.find(vm.SSHKey); ok {
				s.Key = vm.SSHKey
			} else {
				var err error
				if s.Key, undo, err = keys.add(vm.Name); err != nil {
					return err
				}
			}
		}
		for _, public := range []string{s.Key, vm.SSHKey} {
			if k, ok := keys.find(public); ok {
				if signer, err := ssh.NewSignerFromSigner(b.dev.Signer(k)); err == nil {
					s.Signers = append(s.Signers, signer)
				}
			}
		}
	} else if s.Mode == vmachine.SSHKeyOnly {
		return errors.New("--ssh key needs your espvault: connect it")
	}
	done, err := do(ctx, s, func(command string) {
		fmt.Printf("Run this in the machine itself, then it goes on by itself:\n\n  %s\n\n", command)
	})
	if err != nil {
		undo()
		return err
	}
	if b != nil && s.Mode != vmachine.SSHKeyOnly {
		boardKeys{b}.drop(vm)
	}
	if line := machineSSHLine(done); line != "" {
		fmt.Println("SSH is ready:", line)
	} else {
		fmt.Println("SSH in", done.Name+":", s.Mode)
	}
	return nil
}

func vmUSB(ctx context.Context, f *flagSet) error {
	if cmd, rest := sub(f.args, "back"); cmd == "back" {
		if len(rest) != 1 {
			return errors.New("usage: espcrypt vm usb back <vendor:product>")
		}
		return vmachine.ShareUSB(ctx, nil, []string{strings.ToLower(rest[0])})
	}
	list := vmachine.ListUSB()
	if len(list) == 0 {
		fmt.Println("No USB devices that a machine can use.")
		return nil
	}
	var rows []string
	for _, d := range list {
		by := "this computer"
		if runtime.GOOS == "windows" && d.Ready {
			by = "machines"
		}
		rows = append(rows, d.ID+"\t"+d.Name+"\t"+by)
	}
	return table("DEVICE\tNAME\tUSED BY", rows)
}
