package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"espcrypt/internal/vmachine"
)

func serverLink(bs []*board) (*link, error) {
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return nil, err
	}
	return servers([]*board{b}), nil
}

func listServerMachines(ctx context.Context, bs []*board) error {
	if len(bs) == 0 {
		return nil
	}
	l, err := serverLink(bs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Machines on servers are not shown:", err)
		return nil
	}
	defer l.CloseAll()
	list, err := l.List()
	if err != nil || len(list) == 0 {
		return err
	}
	for _, s := range list {
		machines, err := l.remote.List(ctx, s.ID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", s.Name, err)
			continue
		}
		for _, m := range machines {
			state := "stopped"
			switch {
			case m.Running:
				state = machineState(m.Status)
			case m.Owner != nil:
				state = ownerText(m.Owner)
			}
			fmt.Printf("%-20s %-8s %-8s %2d CPU  %5d MB  %4d GB  on %s (%s)\n", m.Name, m.OS, state, m.CPUs, m.MemoryMB, m.DiskGB, s.Name, s.Host)
			if m.Error != "" {
				fmt.Println("  " + m.Error)
			}
			if m.Setup {
				fmt.Println("  " + or(m.Stalled, m.SetupText))
			}
			for _, n := range m.Notes {
				fmt.Println("  " + n)
			}
		}
	}
	return nil
}

func vmNewOnServer(ctx context.Context, f *flagSet, bs []*board) error {
	name := strings.Join(f.args, " ")
	if name == "" {
		return errors.New("usage: espcrypt vm new <name> --server <server> --distro ubuntu")
	}
	l, err := serverLink(bs)
	if err != nil {
		return err
	}
	defer l.CloseAll()
	s, err := l.find(f.val["server"])
	if err != nil {
		return err
	}
	req, err := machineRequest(name, f)
	if err != nil {
		return err
	}
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	vm, err := boardKeys{b}.withKey(req, func(r vmachine.Request) (vmachine.VM, error) { return l.remote.Create(ctx, s.ID, r) })
	endReport()
	if err != nil {
		return err
	}
	fmt.Printf("%s is ready on %s; start it with: espcrypt vm start %q\n", vm.Name, s.Name, vm.Name)
	return nil
}

func serverMachineCmd(ctx context.Context, cmd, name string, f *flagSet, bs []*board) error {
	l, err := serverLink(bs)
	if err != nil {
		return err
	}
	defer l.CloseAll()
	m, err := l.remote.Find(ctx, name)
	if err != nil {
		return err
	}
	switch cmd {
	case "start":
		if m.Running {
			return errors.New(m.Name + " runs on this computer already")
		}
		take := f.has("take-over")
		if m.Owner != nil && !m.Owner.Mine && !take {
			return fmt.Errorf("%s is %s. Only when that computer crashed or is off: espcrypt vm start %q --take-over", m.Name, ownerText(m.Owner), m.Name)
		}
		err := l.remote.Start(ctx, m.Server, m.ID, take)
		if errors.Is(err, vmachine.ErrOldLayout) {
			return fmt.Errorf("%s was made by an older espcrypt and needs a safer disk first: espcrypt vm upgrade %q", m.Name, m.Name)
		}
		if err != nil {
			return err
		}
		endReport()
		if f.has("ssh") {
			if err := serverMachineSSH(ctx, l, m, f, bs); err != nil {
				fmt.Fprintln(os.Stderr, "SSH is not set up:", err)
			}
		}
		fmt.Printf("%s runs from %s; it keeps running when this command ends. Stop it with: espcrypt vm stop %q\n", m.Name, m.ServerName, m.Name)
	case "ssh":
		return serverMachineSSH(ctx, l, m, f, bs)
	case "upgrade":
		err := l.remote.Upgrade(ctx, m.Server, m.ID)
		endReport()
		if err != nil {
			return err
		}
		fmt.Println(m.Name, "has a disk now that is encrypted completely")
	case "stop":
		if err := l.remote.Stop(m.ID, f.has("force")); err != nil {
			return err
		}
		return waitStopped(m.Name, func() bool { return vmachine.RunsHere(m.ID) })
	case "delete":
		if err := yes(f, "Delete "+m.Name+" and its disk on "+m.ServerName+" for every computer?"); err != nil {
			return err
		}
		if err := l.remote.Delete(ctx, m.Server, m.ID, f.has("force")); err != nil {
			return err
		}
		if b, err := pick(bs, ""); err == nil && m.SSHKey != "" {
			boardKeys{b}.drop(m.VM)
		}
		fmt.Println(m.Name, "deleted")
	case "portable":
		return errors.New(m.Name + " is on a server: it works on every computer already")
	case "open":
		return errors.New("no such file")
	}
	return nil
}

func serverMachineSSH(ctx context.Context, l *link, m vmachine.ServerMachine, f *flagSet, bs []*board) error {
	b, err := pick(bs, "")
	if err != nil {
		return err
	}
	return machineSSHSetup(ctx, b, m.VM, f, func(ctx context.Context, s vmachine.SSHSetup, show func(string)) (vmachine.VM, error) {
		return l.remote.SetupSSH(ctx, m.Server, m.ID, s, show)
	})
}

func vmMove(ctx context.Context, name string, f *flagSet, bs []*board) error {
	to := f.val["to"]
	if to == "" {
		return errors.New("usage: espcrypt vm move <name> --to <server>|local [--keep]")
	}
	l, err := serverLink(bs)
	if err != nil {
		return err
	}
	defer l.CloseAll()
	var vm vmachine.VM
	if strings.EqualFold(to, "local") || strings.EqualFold(to, "here") {
		m, err := l.remote.Find(ctx, name)
		if err != nil {
			return err
		}
		vm, err = l.remote.MoveToLocal(ctx, m.Server, m.ID, f.val["folder"], f.get("storage", "any"), f.has("keep"))
		endReport()
		if err != nil {
			return err
		}
		fmt.Println(vm.Name, "is on this computer now")
		return nil
	}
	s, err := l.find(to)
	if err != nil {
		return err
	}
	local, err := l.local.Store.Get(name)
	if err != nil {
		return err
	}
	vm, err = l.remote.MoveToServer(ctx, local.ID, s.ID, f.has("keep"))
	endReport()
	if err != nil {
		return err
	}
	fmt.Println(vm.Name, "is on", s.Name, "now")
	return nil
}
