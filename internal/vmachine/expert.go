package vmachine

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	usbRe = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)
	fwdRe = regexp.MustCompile(`^(tcp|udp):(\d{1,5}):(\d{1,5})$`)
	cpuRe = regexp.MustCompile(`^[A-Za-z0-9_.,=+-]{1,80}$`)
	macRe = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
)

func splitUSB(id string) (vid, pid string, ok bool) {
	if !usbRe.MatchString(id) {
		return "", "", false
	}
	return id[:4], id[5:], true
}

func splitForward(f string) (proto, host, guest string, ok bool) {
	m := fwdRe.FindStringSubmatch(f)
	if m == nil {
		return "", "", "", false
	}
	for _, p := range m[2:] {
		if n, _ := strconv.Atoi(p); n < 1 || n > 65535 {
			return "", "", "", false
		}
	}
	return m[1], m[2], m[3], true
}

// SplitArgs splits extra QEMU arguments the way a shell would: spaces
// separate them, quotes keep a value together.
func SplitArgs(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	has := false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, has = r, true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if has || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if has || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// applyExpert copies the expert options of an edit onto a machine, after
// checking each of them.
func applyExpert(cur *VM, vm VM) error {
	var usb []string
	seen := map[string]bool{}
	for _, id := range vm.USB {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" || seen[id] {
			continue
		}
		if !usbRe.MatchString(id) {
			return fmt.Errorf("%q is not a USB device (use vendor:product, such as 046d:c52b)", id)
		}
		seen[id] = true
		usb = append(usb, id)
	}
	var fwd []string
	for _, f := range vm.Forwards {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" {
			continue
		}
		if _, _, _, ok := splitForward(f); !ok {
			return fmt.Errorf("%q is not a port forward (use tcp:8080:80, host port first)", f)
		}
		fwd = append(fwd, f)
	}
	model := strings.TrimSpace(vm.CPUModel)
	if model != "" && !cpuRe.MatchString(model) {
		return errors.New("the processor model may only contain letters, digits and . , = + - _")
	}
	mac := strings.ToLower(strings.TrimSpace(vm.MAC))
	if mac != "" && !macRe.MatchString(mac) {
		return errors.New("the network address must look like 52:54:00:12:34:56")
	}
	if vm.Threads < 0 || vm.Threads > 2 {
		return errors.New("threads per core can be 1 or 2")
	}
	extra := strings.TrimSpace(vm.Extra)
	if len(extra) > 4000 {
		return errors.New("the extra QEMU arguments are too long")
	}
	cur.USB, cur.Forwards, cur.CPUModel, cur.MAC, cur.Threads, cur.Extra = usb, fwd, model, mac, vm.Threads, extra
	return nil
}

// HostMemoryMB is the memory of this computer, 0 when unknown.
func HostMemoryMB() int { return hostMemoryMB() }
