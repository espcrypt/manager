package vmachine

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	classKeyboard = windows.GUID{Data1: 0x4d36e96b, Data2: 0xe325, Data3: 0x11ce, Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}
	classMouse    = windows.GUID{Data1: 0x4d36e96f, Data2: 0xe325, Data3: 0x11ce, Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}
	// The name that the maker gave the device; Windows often shows a kind instead.
	ownName = windows.DEVPROPKEY{FmtID: windows.DEVPROPGUID{Data1: 0x540b947e, Data2: 0x8b40, Data3: 0x45bc, Data4: [8]byte{0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2}}, PID: 4}

	usbDriver = []string{"winusb", "libusbk", "libusb0"} // what QEMU can work with
)

// usbNode is a USB device as Windows has it: the whole device, not one of its parts.
type usbNode struct {
	id, path, service, name string
	guids                   []string // under which programs find it
	keyboard, mouse         bool     // it can type, it can point
}

func (n usbNode) ready() bool {
	return slices.Contains(usbDriver, strings.ToLower(n.service)) && (len(n.guids) > 0 || !strings.EqualFold(n.service, "winusb"))
}

// usbOfPath gives vendor:product of USB\VID_1234&PID_5678\serial, and which part
// of the device it is about: nothing for the device itself.
func usbOfPath(path string) (id, part string) {
	p := strings.ToLower(path)
	if len(p) < 23 || p[:8] != `usb\vid_` || p[12:17] != "&pid_" {
		return "", ""
	}
	id = p[8:12] + ":" + p[17:21]
	if !usbRe.MatchString(id) {
		return "", ""
	}
	part, _, _ = strings.Cut(p[21:], `\`)
	return id, part
}

func usbNodes() ([]usbNode, error) {
	set, err := windows.SetupDiGetClassDevsEx(nil, "USB", 0, windows.DIGCF_PRESENT|windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return nil, err
	}
	defer set.Close()
	var out []usbNode
	types, points := map[string]bool{}, map[string]bool{}
	for i := 0; ; i++ {
		dev, err := set.EnumDeviceInfo(i)
		if err != nil {
			break
		}
		path, err := set.DeviceInstanceID(dev)
		id, part := usbOfPath(path)
		if err != nil || id == "" {
			continue
		}
		v, _ := set.DeviceRegistryProperty(dev, windows.SPDRP_COMPATIBLEIDS)
		kinds, _ := v.([]string)
		types[id] = types[id] || slices.Contains(kinds, `USB\Class_03&SubClass_01&Prot_01`)
		points[id] = points[id] || slices.Contains(kinds, `USB\Class_03&SubClass_01&Prot_02`)
		if part != "" {
			continue
		}
		text := func(p windows.SPDRP) string {
			v, _ := set.DeviceRegistryProperty(dev, p)
			s, _ := v.(string)
			return strings.TrimSpace(s)
		}
		n := usbNode{id: id, path: path, service: text(windows.SPDRP_SERVICE)}
		if strings.HasPrefix(strings.ToLower(n.service), "usbhub") {
			continue
		}
		if v, err := windows.SetupDiGetDeviceProperty(set, dev, &ownName); err == nil {
			s, _ := v.(string)
			n.name = strings.TrimSpace(s)
		}
		if len(n.name) < 3 {
			if n.name = text(windows.SPDRP_FRIENDLYNAME); n.name == "" {
				n.name = text(windows.SPDRP_DEVICEDESC)
			}
		}
		n.guids = usbGUIDs(path)
		out = append(out, n)
	}
	for i := range out {
		out[i].keyboard, out[i].mouse = types[out[i].id], points[out[i].id]
	}
	return out, nil
}

func usbGUIDs(path string) []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\`+path+`\Device Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	list, _, _ := k.GetStringsValue("DeviceInterfaceGUIDs")
	if one, _, err := k.GetStringValue("DeviceInterfaceGUID"); err == nil {
		list = append(list, one)
	}
	return slices.DeleteFunc(list, func(s string) bool { return s == "" })
}

// otherInputs counts the keyboards or mice that are not on USB, as in a laptop.
func otherInputs(class windows.GUID) int {
	set, err := windows.SetupDiGetClassDevsEx(&class, "", 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return 0
	}
	defer set.Close()
	n := 0
	for i := 0; ; i++ {
		dev, err := set.EnumDeviceInfo(i)
		if err != nil {
			return n
		}
		if path, err := set.DeviceInstanceID(dev); err == nil && !strings.HasPrefix(strings.ToLower(path), `hid\vid_`) {
			n++
		}
	}
}

func listUSBWindows() []USBDevice {
	nodes, err := usbNodes()
	if err != nil {
		return nil
	}
	keyboards, mice := otherInputs(classKeyboard), otherInputs(classMouse)
	for _, n := range nodes {
		if n.ready() || strings.HasPrefix(n.id, boardUSB) {
			continue
		}
		if n.keyboard {
			keyboards++
		}
		if n.mouse {
			mice++
		}
	}
	var out []USBDevice
	for _, n := range nodes {
		d := USBDevice{ID: n.id, Name: n.name, Driver: n.service, Ready: n.ready()}
		if !d.Ready {
			d.Input = n.keyboard || n.mouse
			d.Last = n.keyboard && keyboards < 2 || n.mouse && mice < 2
		}
		out = append(out, d)
	}
	return out
}

func usbByID(ids []string) (map[string][]usbNode, error) {
	nodes, err := usbNodes()
	if err != nil {
		return nil, fmt.Errorf("Windows did not tell which USB devices there are: %w", err)
	}
	out := map[string][]usbNode{}
	for _, n := range nodes {
		if slices.Contains(ids, n.id) {
			out[n.id] = append(out[n.id], n)
		}
	}
	return out, nil
}
