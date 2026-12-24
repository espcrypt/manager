package vmachine

import (
	"context"
	"fmt"
	"strconv"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

// USBDevice is a USB device of this computer that can be handed to a machine.
type USBDevice struct {
	ID   string `json:"id"` // vendor:product, lowercase hex
	Name string `json:"name"`
	// Ready is false when this computer still has to allow the machine to
	// use the device: a WinUSB driver on Windows, access rights on Linux.
	Ready  bool   `json:"ready"`
	Driver string `json:"driver,omitempty"`
	// Input is a keyboard or mouse of this computer, and Last is the only one.
	Input bool `json:"input,omitempty"`
	Last  bool `json:"last,omitempty"`
	bus    string
}

const boardUSB = "303a:" // an espvault

// HandUSB follows a change of the USB devices of a machine: the new ones are
// made ready for it, and those that no machine has any more go back to this
// computer.
func (m *Manager) HandUSB(ctx context.Context, before, after []string) error {
	var used []string
	for _, vm := range m.Store.All() {
		used = append(used, vm.USB...)
	}
	var back []string
	for _, id := range before {
		if !slices.Contains(after, id) && !slices.Contains(used, id) {
			back = append(back, id)
		}
	}
	return ShareUSB(ctx, after, back)
}

// readyUSB is for a machine that starts: its devices may be new to this
// computer. Without them it starts too.
func readyUSB(ctx context.Context, vm VM, progress func(string, int64, int64), logf func(string, string, ...any)) {
	if len(vm.USB) == 0 {
		return
	}
	progress("Getting its USB devices ready", 0, 0)
	if err := ShareUSB(ctx, vm.USB, nil); err != nil {
		logf("warn", "[VM] %s starts without a USB device: %v", vm.Name, err)
	}
}

// ListUSB lists the USB devices on this computer, without hubs and without
// the espvault itself (a machine must not take over the board it runs on).
func ListUSB() []USBDevice {
	var out []USBDevice
	switch runtime.GOOS {
	case "linux":
		out = listUSBLinux()
	case "darwin":
		out = listUSBMac()
	case "windows":
		out = listUSBWindows()
	}
	seen := map[string]bool{}
	list := out[:0]
	for _, d := range out {
		if seen[d.ID] || strings.HasPrefix(d.ID, boardUSB) || strings.HasPrefix(d.ID, "1d6b:") {
			continue
		}
		seen[d.ID] = true
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	return list
}

func read(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

func listUSBLinux() []USBDevice {
	dirs, _ := filepath.Glob("/sys/bus/usb/devices/*")
	var out []USBDevice
	for _, d := range dirs {
		v, p := strings.ToLower(read(d+"/idVendor")), strings.ToLower(read(d+"/idProduct"))
		if len(v) != 4 || len(p) != 4 || read(d+"/bDeviceClass") == "09" {
			continue
		}
		name := strings.TrimSpace(read(d+"/manufacturer") + " " + read(d+"/product"))
		if name == "" {
			name = "USB device"
		}
		dev := USBDevice{ID: v + ":" + p, Name: name, Ready: true}
		if bus, num := strings.TrimSpace(read(d+"/busnum")), strings.TrimSpace(read(d+"/devnum")); bus != "" && num != "" {
			if b, err := strconv.Atoi(bus); err == nil {
				if n, err := strconv.Atoi(num); err == nil {
					dev.Ready = usbWritable(fmt.Sprintf("/dev/bus/usb/%03d/%03d", b, n))
				}
			}
		}
		out = append(out, dev)
	}
	return out
}

func listUSBMac() []USBDevice {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "/usr/sbin/system_profiler", "SPUSBDataType", "-json").Output()
	if err != nil {
		return nil
	}
	var doc struct {
		Items []map[string]any `json:"SPUSBDataType"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []USBDevice
	var walk func(items []any)
	hex := regexp.MustCompile(`0x([0-9a-fA-F]{4})`)
	walk = func(items []any) {
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			vs, _ := m["vendor_id"].(string)
			ps, _ := m["product_id"].(string)
			name, _ := m["_name"].(string)
			if v, p := hex.FindStringSubmatch(vs), hex.FindStringSubmatch(ps); v != nil && p != nil && !strings.Contains(strings.ToLower(name), "hub") {
				out = append(out, USBDevice{ID: strings.ToLower(v[1] + ":" + p[1]), Name: name, Ready: true})
			}
			if sub, ok := m["_items"].([]any); ok {
				walk(sub)
			}
		}
	}
	for _, bus := range doc.Items {
		if sub, ok := bus["_items"].([]any); ok {
			walk(sub)
		}
	}
	return out
}
