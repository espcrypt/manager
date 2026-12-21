//go:build linux

package vmachine

import (
	"context"
	"fmt"
	"strings"

	"espcrypt/internal/linuxsys"
)

// PrepareUSB lets this user open a USB device, with a udev rule for exactly
// that vendor and product. It needs administrator rights (once).
func PrepareUSB(ctx context.Context, id string) (string, error) {
	vid, pid, ok := splitUSB(strings.ToLower(id))
	if !ok {
		return "", fmt.Errorf("%q is not a USB device", id)
	}
	rule := fmt.Sprintf("SUBSYSTEM==\"usb\", ATTR{idVendor}==\"%s\", ATTR{idProduct}==\"%s\", TAG+=\"uaccess\", MODE=\"0660\"\n", vid, pid)
	path := fmt.Sprintf("/etc/udev/rules.d/71-espcrypt-usb-%s-%s.rules", vid, pid)
	if _, err := linuxsys.Admin(ctx, nil, "sh", "-c", fmt.Sprintf("printf %%s '%s' > %s && udevadm control --reload-rules && udevadm trigger --subsystem-match=usb", rule, path)); err != nil {
		return "", err
	}
	return "Access allowed. Unplug and plug the device in again if it still does not work.", nil
}
