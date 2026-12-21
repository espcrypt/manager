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
	bus    string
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
		if seen[d.ID] || strings.HasPrefix(d.ID, "303a:") || strings.HasPrefix(d.ID, "1d6b:") {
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

func listUSBWindows() []USBDevice {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	script := `Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}\\[^&]*$' -and $_.Class -notin 'USB' } | ForEach-Object { $_.InstanceId.Substring(8,4) + ':' + $_.InstanceId.Substring(17,4) + '|' + (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_Service -ErrorAction SilentlyContinue).Data + '|' + $_.FriendlyName }`
	cmd := noConsole(exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script))
	raw, err := cmd.Output()
	if err != nil {
		return nil
	}
	var out []USBDevice
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "|", 3)
		if len(parts) != 3 || !usbRe.MatchString(strings.ToLower(parts[0])) {
			continue
		}
		drv := strings.TrimSpace(parts[1])
		switch strings.ToLower(drv) {
		case "winusb", "libusbk", "libusb0":
		default:
			// Not a driver QEMU can use; the device is still listed.
			out = append(out, USBDevice{ID: strings.ToLower(parts[0]), Name: strings.TrimSpace(parts[2]), Driver: drv})
			continue
		}
		out = append(out, USBDevice{ID: strings.ToLower(parts[0]), Name: strings.TrimSpace(parts[2]), Driver: drv, Ready: true})
	}
	return out
}
