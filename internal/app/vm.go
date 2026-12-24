package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"

	"espcrypt/internal/front"
	"espcrypt/internal/vault"
	"espcrypt/internal/vmachine"
)

type VMOverview struct {
	Qemu     vmachine.Info        `json:"qemu"`
	Machines []vmachine.Status    `json:"machines"`
	Distros  []vmachine.Distro    `json:"distros"`
	PCI      []vmachine.PCIDevice `json:"pci"`
	HostOS   string               `json:"hostOs"`
	CPUs     int                  `json:"cpus"`
	FreeGB   int                  `json:"freeGb"`
	MemoryMB int                  `json:"memoryMb"`
}

func (a *App) machines() *vmachine.Manager {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.vmm == nil {
		m := vmachine.NewManager(a.vm)
		m.InApp = true
		m.Progress = func(stage string, done, total int64) {
			a.progress("vm", int(done>>10), int(total>>10), stage)
		}
		m.Log = a.logf
		a.vm.BeforeLock = m.StopForVault
		m.OnChange = func() {
			if a.ctx != nil {
				front.Emit("vms:changed", nil)
			}
		}
		a.vmm = m
	}
	return a.vmm
}

func (a *App) VMOverview() VMOverview {
	list := a.machines().List()
	for i := range list {
		list[i].SSHLine = sshCommand(list[i].VM)
	}
	return VMOverview{Qemu: vmachine.Detect(), Machines: list, Distros: vmachine.Distros, PCI: vmachine.ListPCI(), HostOS: goruntime.GOOS, CPUs: goruntime.NumCPU(), FreeGB: vmachine.FreeGB(""), MemoryMB: vmachine.HostMemoryMB()}
}

func (a *App) CreateMachine(r vmachine.Request) (vmachine.VM, error) {
	return a.createMachine(r, func(r vmachine.Request) (vmachine.VM, error) { return a.machines().Create(a.ctxOrBg(), r) })
}

func (a *App) StartMachine(id string) error { return a.machines().Start(a.ctxOrBg(), id) }

// OpenMachineScreen shows the screen of a running machine in its own window.
func (a *App) OpenMachineScreen(id string) error {
	name, path, err := a.machines().Screen(id)
	if err != nil {
		return err
	}
	return front.Screen(id, name, path)
}

func (a *App) StopMachine(id string, force bool) error { return a.machines().Stop(id, force) }

func (a *App) OpenMachineFile(path string, keyfileID int) (vmachine.OpenResult, error) {
	return a.machines().OpenFile(a.ctxOrBg(), path, keyfileID)
}

func (a *App) MakeMachinePortable(id string) (vmachine.VM, error) {
	return a.machines().MakePortable(a.ctxOrBg(), id)
}

func (a *App) PickMachineFile() (string, error) {
	_ = os.MkdirAll(vault.DefaultDir(), 0o700)
	path, err := front.OpenFile(front.Files{Title: "Open a virtual machine", Folder: vault.DefaultDir(), InPlace: true,
		Filters: []front.Filter{{Name: "Virtual machine (*" + vmachine.Ext + ")", Pattern: "*" + vmachine.Ext}}})
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", errors.New("cancelled")
	}
	return path, nil
}

func (a *App) DeleteMachine(id string, removeDrive bool) (string, error) {
	vm, _ := a.machines().Store.Get(id)
	left, err := a.machines().Delete(a.ctxOrBg(), id, removeDrive)
	if err == nil && removeDrive {
		a.dropMachineKey(vm)
	}
	if err == nil {
		_ = a.handUSB(vm.USB, nil)
	}
	return left, err
}

func (a *App) RedoMachineSetup(id string) error { return a.machines().Resetup(id) }

// ListUSBDevices lists the USB devices that can be handed to a machine.
func (a *App) ListUSBDevices() []vmachine.USBDevice { return vmachine.ListUSB() }

func (a *App) UpdateMachine(vm vmachine.VM) error {
	was, _ := a.machines().Store.Get(vm.ID)
	if err := a.machines().Update(vm); err != nil {
		return err
	}
	return a.handUSB(was.USB, vm.USB)
}

// handUSB gives this computer or its machines the USB devices they should have.
func (a *App) handUSB(before, after []string) error {
	if len(before) == 0 && len(after) == 0 {
		return nil
	}
	if err := a.machines().HandUSB(a.ctxOrBg(), before, after); err != nil {
		return fmt.Errorf("the settings are saved, but %w", err)
	}
	return nil
}

func (a *App) ChooseISO() (string, error) {
	path, err := front.OpenFile(front.Files{Title: "Choose an ISO file", InPlace: true, Filters: []front.Filter{{Name: "Disc image (*.iso)", Pattern: "*.iso"}}})
	if err != nil || path == "" {
		return "", errors.New("cancelled")
	}
	return path, nil
}

func (a *App) InstallQEMU() error {
	var cmd *exec.Cmd
	switch goruntime.GOOS {
	case "darwin":
		brew := ""
		for _, p := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
			if _, err := os.Stat(p); err == nil {
				brew = p
				break
			}
		}
		if brew == "" {
			return errors.New("Homebrew is needed to install QEMU: run the command shown, after installing brew.sh")
		}
		cmd = exec.CommandContext(a.ctxOrBg(), brew, "install", "qemu")
	case "windows":
		cmd = exec.CommandContext(a.ctxOrBg(), "winget", "install", "--id", "SoftwareFreedomConservancy.QEMU", "-e", "--accept-package-agreements", "--accept-source-agreements")
		detach(cmd)
	default:
		return errors.New("run in a terminal: " + vmachine.Detect().Install)
	}
	a.progress("vm", 0, 0, "Installing QEMU…")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New("installing QEMU failed: " + strings.TrimSpace(lastLines(string(out), 3)))
	}
	return nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

type VMKeyfile struct {
	FID     string `json:"fid"`
	Machine string `json:"machine"`
}

func (a *App) VMKeyfiles() []VMKeyfile {
	hidden := map[string]string{}
	for _, m := range a.machines().Store.All() {
		hidden[m.VaultID] = m.Name
	}
	var out []VMKeyfile
	if len(hidden) == 0 {
		return out
	}
	for _, v := range a.vm.List() {
		if name, ok := hidden[v.ID]; ok && v.KeyfileFID != "" {
			out = append(out, VMKeyfile{FID: v.KeyfileFID, Machine: name})
		}
	}
	return out
}

func (a *App) ChooseDriveFolder() (string, error) {
	path, err := front.OpenFolder(front.Files{Title: "Where should the machine's drive be stored?"})
	if err != nil || path == "" {
		return "", errors.New("cancelled")
	}
	return path, nil
}

func (a *App) FreeSpaceGB(folder string) int { return vmachine.FreeGB(folder) }
