package vmachine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"espcrypt/internal/vault"
)

type VM struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	OS       string   `json:"os"`
	Arch     string   `json:"arch"`
	VaultID  string   `json:"vaultId"`
	DiskGB   int      `json:"diskGb"`
	MemoryMB int      `json:"memoryMb"`
	CPUs     int      `json:"cpus"`
	Network  string   `json:"network"`
	Bridge   string   `json:"bridge"`
	GPU      string   `json:"gpu"`
	PCI      []string `json:"pci"`
	ISO      string   `json:"iso"`
	Distro   string   `json:"distro"`
	Auto     bool     `json:"auto"`
	User     string   `json:"user"`
	Password string   `json:"password,omitempty"`
	Desktop  bool     `json:"desktop"`
	// DesktopSet: somebody really chose Desktop. The form of older versions had it
	// ticked already, so without this it does not count for a new system.
	DesktopSet bool `json:"desktopSet"`
	SSHPort    int  `json:"sshPort"`
	// SSH is how espcrypt set SSH up in the machine (see SSHSetup), and SSHKey
	// the public key that signs in. Empty in machines from before that.
	SSH       string `json:"ssh"`
	SSHKey    string `json:"sshKey"`
	Seeded    bool   `json:"seeded"`
	Created   string `json:"created"`
	LockAfter bool   `json:"lockAfter"`
	Win11     bool   `json:"win11"`
	Bypass    bool   `json:"bypass"`
	Storage   string `json:"storage"`
	Cipher    string `json:"cipher"`
	BootDisc  bool   `json:"bootDisc"`
	// Expert options.
	USB      []string `json:"usb"`      // host USB devices, "vid:pid"
	Forwards []string `json:"forwards"` // NAT port forwards, "tcp:8080:80" (host:guest)
	CPUModel string   `json:"cpuModel"` // QEMU -cpu model; empty = best for this computer
	Threads  int      `json:"threads"`  // threads per core: 1 or 2
	MAC      string   `json:"mac"`      // network card address; empty = QEMU picks
	Extra    string   `json:"extra"`    // extra QEMU arguments, as typed
	// Vaults this machine may use while they are open (see ShareKey). Only this
	// computer decides that, so it is never read from a drive or a server.
	Shares []string `json:"shares"`
	// How the disks on a server are made; 0 for a machine of this computer.
	Layout  int   `json:"layout"`
	Rev     int   `json:"rev"`
	Changed int64 `json:"changed"`
}

type Request struct {
	Name     string   `json:"name"`
	OS       string   `json:"os"`
	Distro   string   `json:"distro"`
	ISO      string   `json:"iso"`
	Auto     bool     `json:"auto"`
	User     string   `json:"user"`
	Password string   `json:"password"`
	SSH      string   `json:"ssh"`
	SSHKey   string   `json:"sshKey"`
	Desktop  bool     `json:"desktop"`
	DiskGB   int      `json:"diskGb"`
	MemoryMB int      `json:"memoryMb"`
	CPUs     int      `json:"cpus"`
	Network  string   `json:"network"`
	Bridge   string   `json:"bridge"`
	GPU      string   `json:"gpu"`
	PCI      []string `json:"pci"`
	Arch     string   `json:"arch"`
	Win11    bool     `json:"win11"`
	Bypass   bool     `json:"bypass"`
	Storage  string   `json:"storage"`
	Cipher   string   `json:"cipher"`
	Folder   string   `json:"folder"`
}

type Store struct {
	mu   sync.Mutex
	path string
}

func NewStore() *Store {
	return &Store{path: filepath.Join(vault.ConfigDir(), "machines.json")}
}

func (s *Store) All() []VM {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Store) load() []VM {
	var list []VM
	if data, err := os.ReadFile(s.path); err == nil {
		_ = json.Unmarshal(data, &list)
	}
	for i, v := range list {
		list[i].Desktop = v.Desktop && (v.Seeded || v.DesktopSet)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created < list[j].Created })
	return list
}

func (s *Store) Get(id string) (VM, error) {
	for _, v := range s.All() {
		if v.ID == id || v.Name == id {
			return v, nil
		}
	}
	return VM{}, errors.New("no such virtual machine")
}

func (s *Store) Save(vm VM) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.load()
	found := false
	for i := range list {
		if list[i].ID == vm.ID {
			list[i], found = vm, true
		}
	}
	if !found {
		list = append(list, vm)
	}
	return s.write(list)
}

func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []VM{}
	for _, v := range s.load() {
		if v.ID != id {
			out = append(out, v)
		}
	}
	return s.write(out)
}

func (s *Store) write(list []VM) error {
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
