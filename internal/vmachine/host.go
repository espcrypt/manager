package vmachine

import (
	"fmt"
	"net"
	"os"
	"runtime"
)

type Host struct {
	OS        string
	Info      Info
	CPUs      int
	MemoryMB  int
	Screen    bool
	PCI       map[string]bool
	Interface func(name string) bool
}

func (i Info) has(arch string) bool {
	for _, a := range i.Arches {
		if a == arch {
			return true
		}
	}
	return false
}

func thisHost(info Info) Host {
	h := Host{OS: runtime.GOOS, Info: info, CPUs: runtime.NumCPU(), MemoryMB: hostMemoryMB(), Screen: true, PCI: map[string]bool{},
		Interface: func(name string) bool { _, err := net.InterfaceByName(name); return err == nil }}
	if h.OS == "linux" {
		h.Screen = os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
	}
	for _, d := range ListPCI() {
		h.PCI[d.Address] = true
	}
	return h
}

func (h Host) fit(vm VM) (VM, []string) {
	var notes []string
	note := func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }
	if h.Info.Installed && !h.Info.has(vm.Arch) {
		note("Needs qemu-system-%s, which is not installed here (%s)", vm.Arch, h.Info.Install)
	} else if h.Info.HostArch != "" && vm.Arch != h.Info.HostArch {
		note("Made for %s; this computer is %s, so it runs emulated and slow", archLabel(vm.Arch), archLabel(h.Info.HostArch))
	}
	if h.CPUs > 0 && vm.CPUs > h.CPUs {
		note("Uses %d of its %d processors here", h.CPUs, vm.CPUs)
		vm.CPUs = h.CPUs
	}
	if h.MemoryMB > 0 {
		if most := max(h.MemoryMB-min(2048, h.MemoryMB/4), 512); vm.MemoryMB > most {
			note("Uses %.1f of its %.1f GB memory here", float64(most)/1024, float64(vm.MemoryMB)/1024)
			vm.MemoryMB = most
		}
	}
	if vm.GPU == "passthrough" {
		var here []string
		for _, a := range vm.PCI {
			if h.PCI[a] {
				here = append(here, a)
			}
		}
		if h.OS != "linux" || len(here) == 0 || len(here) != len(vm.PCI) {
			note("Its graphics card is not in this computer: uses standard graphics")
			vm.GPU, vm.PCI = "std", nil
		}
	}
	if vm.GPU == "virtio-gl" && !h.Info.CanGL {
		note("No 3D graphics in this QEMU: uses fast graphics without 3D")
		vm.GPU = "virtio"
	}
	if vm.GPU != "none" && vm.GPU != "passthrough" && !h.Screen {
		note("No screen here: runs without a window")
		vm.GPU = "none"
	}
	if vm.Network == "bridged" {
		name := vm.Bridge
		if name == "" {
			name = map[string]string{"linux": "br0", "darwin": "en0"}[h.OS]
		}
		if name == "" || !h.Interface(name) {
			note("No bridge to your network here: uses NAT")
			vm.Network, vm.Bridge = "nat", ""
		}
	}
	return vm, notes
}

func (m *Manager) freeSSHPort(vm VM) VM {
	if vm.SSHPort <= 0 {
		return vm
	}
	if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", vm.SSHPort)); err == nil {
		_ = l.Close()
		return vm
	}
	if port, err := freePort(); err == nil {
		vm.SSHPort = port
		_ = m.Store.Save(vm)
	}
	return vm
}
