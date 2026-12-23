package main

import (
	"context"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/sshagent"
	"espcrypt/internal/vmachine"
)

// SSH into virtual machines, with a key that stays on the espvault when the user
// wants that.

const machineKeyPrefix = "VM "

func machineKeyName(name string) string {
	name = machineKeyPrefix + strings.TrimSpace(name)
	if r := []rune(name); len(r) > 40 {
		name = string(r[:40])
	}
	return name
}

// newMachineKey makes a key for a machine; undo deletes it again.
func (a *App) newMachineKey(name string) (public string, undo func(), err error) {
	alg := espcrypt.AlgP256
	for _, t := range a.SSHKeyTypes() {
		if t.Alg == espcrypt.AlgEd25519 && t.Available {
			alg = t.Alg
		}
	}
	k, err := a.NewSSHKey(machineKeyName(name), alg, 0)
	if err != nil {
		return "", nil, err
	}
	return vmachine.PublicKey(k.Authorized), func() { _ = a.DeleteSSHKey(k.DeviceID, k.ID) }, nil
}

func (a *App) machineKey(public string) (sshKeyOn, bool) {
	keys, err := a.sshKeys()
	if err != nil || public == "" {
		return sshKeyOn{}, false
	}
	for _, k := range keys {
		if vmachine.PublicKey(sshView(k).Authorized) == public {
			return k, true
		}
	}
	return sshKeyOn{}, false
}

// dropMachineKey deletes the key that was made for a machine that is gone.
func (a *App) dropMachineKey(vm vmachine.VM) {
	if k, ok := a.machineKey(vm.SSHKey); ok && strings.HasPrefix(k.key.Label, machineKeyPrefix) {
		if err := a.DeleteSSHKey(k.entry.Info.ID, k.key.ID); err != nil {
			a.logf("warn", "The SSH key of %s stays on your espvault: %v", vm.Name, err)
		}
	}
}

// createMachine makes the SSH key that a new machine gets, when it needs one.
func (a *App) createMachine(r vmachine.Request, create func(vmachine.Request) (vmachine.VM, error)) (vmachine.VM, error) {
	if !r.Auto || r.SSH != vmachine.SSHKeyOnly {
		return create(r)
	}
	public, undo, err := a.newMachineKey(r.Name)
	if err != nil {
		return vmachine.VM{}, err
	}
	r.SSHKey = public
	vm, err := create(r)
	if err != nil {
		undo()
		return vm, err
	}
	_ = a.StartAgent()
	return vm, nil
}

func sshCommand(vm vmachine.VM) string {
	agent := ""
	if !sshagent.ConfigInstalled() {
		agent = sshagent.ConfigPath()
	}
	return vmachine.SSHCommand(vm, agent)
}

// SetupMachineSSH sets SSH up in a running machine. When espcrypt cannot get
// into it, the event "machine:ssh" has a command to run in the machine, and this
// waits for that. It returns the ssh command.
func (a *App) SetupMachineSSH(serverID, id string, s vmachine.SSHSetup) (string, error) {
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 20*time.Minute)
	defer cancel()
	a.mu.Lock()
	if a.sshSetup != nil {
		a.sshSetup()
	}
	a.sshSetup = cancel
	a.mu.Unlock()

	vm, err := a.findMachine(ctx, serverID, id)
	if err != nil {
		return "", err
	}
	s.Key, s.Signers = "", nil
	undo := func() {}
	if s.Mode == vmachine.SSHKeyOnly {
		if _, ok := a.machineKey(vm.SSHKey); ok {
			s.Key = vm.SSHKey
		} else if s.Key, undo, err = a.newMachineKey(vm.Name); err != nil {
			return "", err
		}
	}
	for _, public := range []string{s.Key, vm.SSHKey} {
		if k, ok := a.machineKey(public); ok {
			if signer, err := ssh.NewSignerFromSigner(k.entry.Device.Signer(k.key)); err == nil {
				s.Signers = append(s.Signers, signer)
			}
		}
	}
	show := func(command string) { a.emit("machine:ssh", map[string]string{"id": id, "command": command}) }
	var done vmachine.VM
	if serverID != "" {
		done, err = a.remoteMachines().SetupSSH(ctx, serverID, id, s, show)
	} else {
		done, err = a.machines().SetupSSH(ctx, id, s, show)
	}
	if err != nil {
		undo()
		return "", err
	}
	if s.Mode == vmachine.SSHKeyOnly {
		_ = a.StartAgent()
	} else {
		a.dropMachineKey(vm)
	}
	a.logf("info", "SSH in %s: %s", done.Name, s.Mode)
	return sshCommand(done), nil
}

// StopMachineSSH ends a setup that waits for the user.
func (a *App) StopMachineSSH() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sshSetup != nil {
		a.sshSetup()
	}
}

func (a *App) findMachine(ctx context.Context, serverID, id string) (vmachine.VM, error) {
	if serverID == "" {
		return a.machines().Store.Get(id)
	}
	return a.remoteMachines().Get(ctx, serverID, id)
}
