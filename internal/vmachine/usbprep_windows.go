package vmachine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// A machine can only use a USB device with the WinUSB driver, which is a part
// of Windows. Choosing it takes an administrator, so espcrypt starts itself
// once more for just that, after the question of Windows.

// USBArg makes espcrypt do that instead of what it always does.
const USBArg = "--espcrypt-usb"

const (
	// QEMU finds a device by this; it also tells that espcrypt chose the driver.
	usbGUID = "{5E0C1B0A-6A0E-4C55-9E0B-3D1C6E70C2A7}"

	usbOK      = 0
	usbFailed  = 21
	usbReboot  = 22
	usbUnknown = 23
)

// ShareUSB makes the devices in take ready for machines and gives those in back
// to this computer. It asks for nothing when there is nothing to do.
func ShareUSB(ctx context.Context, take, back []string) error {
	nodes, err := usbByID(slices.Concat(take, back))
	if err != nil {
		return err
	}
	last := map[string]string{}
	for _, d := range ListUSB() {
		if d.Last {
			last[d.ID] = d.Name
		}
	}
	var args []string
	for _, id := range take {
		for _, n := range nodes[id] {
			if n.ready() || slices.Contains(args, "+"+id) {
				continue
			}
			if name, ok := last[id]; ok {
				return fmt.Errorf("%s stays with this computer: it is its only keyboard or mouse", name)
			}
			args = append(args, "+"+id)
		}
	}
	for _, id := range back {
		for _, n := range nodes[id] {
			if n.ready() && !slices.Contains(args, "-"+id) && (slices.Contains(n.guids, usbGUID) || oldDriver(n.path) != "") {
				args = append(args, "-"+id)
			}
		}
	}
	if len(args) == 0 {
		return nil
	}
	code, err := asAdmin(ctx, append([]string{USBArg}, args...))
	if err != nil {
		return err
	}
	switch code {
	case usbOK:
		return nil
	case usbReboot:
		return errors.New("restart this computer once, then the USB device is ready")
	}
	return errors.New("Windows did not change the driver of the USB device")
}

// oldDriver is the driver file that Zadig made, for a device that was set up
// with an earlier espcrypt.
func oldDriver(path string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\`+path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	driver, _, err := k.GetStringValue("Driver")
	if err != nil {
		return ""
	}
	c, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Class\`+driver, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer c.Close()
	inf, _, _ := c.GetStringValue("InfPath")
	by, _, _ := c.GetStringValue("ProviderName")
	if !strings.HasPrefix(strings.ToLower(inf), "oem") || !strings.Contains(strings.ToLower(by), "libwdi") {
		return ""
	}
	return inf
}

// asAdmin runs this program as administrator and waits for it. Windows asks.
func asAdmin(ctx context.Context, args []string) (uint32, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	var info struct { // SHELLEXECUTEINFOW
		Size                    uint32
		Mask                    uint32
		Window                  windows.HWND
		Verb, File, Params, Dir *uint16
		Show                    int32
		Instance                uintptr
		IDList, Class           uintptr
		Key                     uintptr
		HotKey                  uint32
		Monitor                 uintptr
		Process                 windows.Handle
	}
	info.Size = uint32(unsafe.Sizeof(info))
	info.Mask = 0x40 | 0x100 // keep the process, and do not go on without us
	info.Window = windows.GetForegroundWindow()
	info.Verb, _ = windows.UTF16PtrFromString("runas")
	info.File, _ = windows.UTF16PtrFromString(exe)
	info.Params, _ = windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	info.Dir, _ = windows.UTF16PtrFromString(filepath.Dir(exe))
	run := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	if r, _, err := run.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return 0, errors.New("the USB device was not changed: Windows needs your OK for it")
		}
		return 0, fmt.Errorf("Windows did not allow it: %w", err)
	}
	defer windows.CloseHandle(info.Process)
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end) && ctx.Err() == nil; {
		if e, _ := windows.WaitForSingleObject(info.Process, 200); e == windows.WAIT_OBJECT_0 {
			var code uint32
			err := windows.GetExitCodeProcess(info.Process, &code)
			return code, err
		}
	}
	return 0, errors.New("Windows takes very long to change the driver")
}

var installDevice = windows.NewLazySystemDLL("newdev.dll").NewProc("DiInstallDevice")

// RunUSB is espcrypt as administrator. It takes +1234:5678 and -1234:5678, and
// can do nothing else than choose between the driver of Windows for a device
// and WinUSB.
func RunUSB(args []string) int {
	reboot := false
	for _, a := range args {
		if len(a) != 10 || a[0] != '+' && a[0] != '-' || !usbRe.MatchString(a[1:]) || strings.HasPrefix(a[1:], boardUSB) {
			return usbUnknown
		}
	}
	for _, a := range args {
		nodes, err := usbByID([]string{a[1:]})
		if err != nil || len(nodes[a[1:]]) == 0 {
			return usbUnknown
		}
		for _, n := range nodes[a[1:]] {
			again, err := false, error(nil)
			if a[0] == '+' {
				again, err = takeUSB(n.path)
			} else {
				again, err = giveUSB(n.path)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return usbFailed
			}
			reboot = reboot || again
		}
	}
	if reboot {
		return usbReboot
	}
	return usbOK
}

func openDevice(path string) (windows.DevInfo, *windows.DevInfoData, error) {
	set, err := windows.SetupDiGetClassDevsEx(nil, "USB", 0, windows.DIGCF_PRESENT|windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return 0, nil, err
	}
	for i := 0; ; i++ {
		dev, err := set.EnumDeviceInfo(i)
		if err != nil {
			set.Close()
			return 0, nil, errors.New("the USB device is not connected")
		}
		if p, err := set.DeviceInstanceID(dev); err == nil && strings.EqualFold(p, path) {
			return set, dev, nil
		}
	}
}

// winUSB finds the general WinUSB driver of Windows, for any device.
func winUSB(set windows.DevInfo, dev *windows.DevInfoData) (*windows.DrvInfoData, error) {
	params, err := set.DeviceInstallParams(dev)
	if err != nil {
		return nil, err
	}
	root, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return nil, err
	}
	params.Flags |= windows.DI_ENUMSINGLEINF | windows.DI_QUIETINSTALL
	params.FlagsEx |= windows.DI_FLAGSEX_ALLOWEXCLUDEDDRVS
	if err := params.SetDriverPath(filepath.Join(root, "INF", "winusb.inf")); err != nil {
		return nil, err
	}
	if err := set.SetDeviceInstallParams(dev, params); err != nil {
		return nil, err
	}
	if err := set.BuildDriverInfoList(dev, windows.SPDIT_CLASSDRIVER); err != nil {
		return nil, err
	}
	for i := 0; ; i++ {
		drv, err := set.EnumDriverInfo(dev, windows.SPDIT_CLASSDRIVER, i)
		if err != nil {
			return nil, errors.New("Windows has no WinUSB driver here")
		}
		if d, err := set.DriverInfoDetail(dev, drv); err == nil && strings.EqualFold(d.HardwareID(), `USB\MS_COMP_WINUSB`) {
			return drv, nil
		}
	}
}

func install(set windows.DevInfo, dev *windows.DevInfoData, drv *windows.DrvInfoData, flags uint32) (bool, error) {
	var reboot int32
	r, _, err := syscall.SyscallN(installDevice.Addr(), 0, uintptr(set), uintptr(unsafe.Pointer(dev)), uintptr(unsafe.Pointer(drv)), uintptr(flags), uintptr(unsafe.Pointer(&reboot)))
	if r == 0 {
		return false, err
	}
	return reboot != 0, nil
}

// noDriver takes the driver of a device away. Windows only offers the drivers of
// the kind that a device has, and without a driver it has none.
func noDriver(path string) (bool, error) {
	set, dev, err := openDevice(path)
	if err != nil {
		return false, err
	}
	defer set.Close()
	reboot, err := install(set, dev, nil, 0x4) // DIIDFLAG_INSTALLNULLDRIVER
	if err != nil {
		return false, err
	}
	time.Sleep(500 * time.Millisecond) // some devices, as a phone, need a moment
	return reboot, nil
}

func takeUSB(path string) (reboot bool, err error) {
	if reboot, err = noDriver(path); err != nil {
		return false, err
	}
	defer func() {
		if err != nil {
			_, _ = ownDriver(path)
		}
	}()
	set, dev, err := openDevice(path)
	if err != nil {
		return false, err
	}
	defer set.Close()
	drv, err := winUSB(set, dev)
	if err != nil {
		return false, err
	}
	again, err := install(set, dev, drv, 0)
	if err != nil {
		return false, err
	}
	k, err := set.OpenDevRegKey(dev, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DEV, windows.KEY_SET_VALUE)
	if err != nil {
		return false, err
	}
	key := registry.Key(k)
	defer key.Close()
	if err := key.SetStringsValue("DeviceInterfaceGUIDs", []string{usbGUID}); err != nil {
		return false, err
	}
	return reboot || again, restart(set, dev)
}

// giveUSB lets Windows choose the driver again, as if the device were new.
func giveUSB(path string) (bool, error) {
	if inf := oldDriver(path); inf != "" {
		if err := windows.SetupUninstallOEMInf(inf, windows.SUOI_FORCEDELETE); err != nil {
			return false, err
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\`+path+`\Device Parameters`, registry.SET_VALUE); err == nil {
		_ = k.DeleteValue("DeviceInterfaceGUIDs")
		_ = k.Close()
	}
	reboot, err := noDriver(path)
	if err != nil {
		return false, err
	}
	again, err := ownDriver(path)
	return reboot || again, err
}

// ownDriver installs the driver that Windows finds the best for a device.
func ownDriver(path string) (bool, error) {
	set, dev, err := openDevice(path)
	if err != nil {
		return false, err
	}
	defer set.Close()
	reboot, err := install(set, dev, nil, 0)
	if errors.Is(err, windows.ERROR_NO_DRIVER_SELECTED) {
		return false, nil // Windows never had one for it
	}
	return reboot, err
}

func restart(set windows.DevInfo, dev *windows.DevInfoData) error {
	p := windows.PropChangeParams{ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_PROPERTYCHANGE), StateChange: windows.DICS_PROPCHANGE, Scope: windows.DICS_FLAG_GLOBAL}
	if err := set.SetClassInstallParams(dev, &p.ClassInstallHeader, uint32(unsafe.Sizeof(p))); err != nil {
		return err
	}
	return set.CallClassInstaller(windows.DIF_PROPERTYCHANGE, dev)
}
