//go:build linux

package vmachine

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"

	"espcrypt/internal/linuxsys"
)

func usbRule(id string) (path, rule string, ok bool) {
	vid, pid, ok := splitUSB(strings.ToLower(id))
	return fmt.Sprintf("/etc/udev/rules.d/71-espcrypt-usb-%s-%s.rules", vid, pid),
		fmt.Sprintf(`SUBSYSTEM=="usb", ATTR{idVendor}=="%s", ATTR{idProduct}=="%s", TAG+="uaccess", MODE="0660"`+"\n", vid, pid), ok
}

// ShareUSB lets this user open the devices in take, with a udev rule for exactly
// that vendor and product, and takes away the rules of those in back. It asks
// for the administrator only when there is something to do.
func ShareUSB(ctx context.Context, take, back []string) error {
	var script strings.Builder
	devices := ListUSB()
	for _, id := range take {
		path, rule, ok := usbRule(id)
		if ok && slices.ContainsFunc(devices, func(d USBDevice) bool { return d.ID == strings.ToLower(id) && !d.Ready }) {
			fmt.Fprintf(&script, "printf %%s '%s' > %s && ", rule, path)
		}
	}
	for _, id := range back {
		if path, _, ok := usbRule(id); ok {
			if _, err := os.Stat(path); err == nil {
				fmt.Fprintf(&script, "rm -f %s && ", path)
			}
		}
	}
	if script.Len() == 0 {
		return nil
	}
	_, err := linuxsys.Admin(ctx, nil, "sh", "-c", script.String()+"udevadm control --reload-rules && udevadm trigger --subsystem-match=usb && udevadm settle -t 5")
	return err
}
