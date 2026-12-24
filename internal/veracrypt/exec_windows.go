//go:build windows

package veracrypt

import (
	"encoding/binary"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

// HasDrive tells whether this drive letter is a VeraCrypt volume.
func HasDrive(letter string) bool {
	name, err := windows.UTF16PtrFromString(strings.TrimSuffix(letter, ":") + ":")
	if err != nil {
		return false
	}
	buf := make([]uint16, 1024)
	n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
	return err == nil && n > 0 && strings.Contains(strings.ToLower(windows.UTF16ToString(buf)), "veracrypt")
}

const (
	askMounted  = 0x222018 // TC_IOCTL_GET_MOUNTED_VOLUMES of the driver
	mountedPath = 260      // characters for each letter in its answer
)

// drives asks the VeraCrypt driver which file is open at which letter. ok is
// false when it does not say.
func drives() (files map[string]string, ok bool) {
	name, _ := windows.UTF16PtrFromString(`\\.\VeraCrypt`)
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, false
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, 1<<16)
	var n uint32
	if windows.DeviceIoControl(h, askMounted, &buf[0], uint32(len(buf)), &buf[0], uint32(len(buf)), &n, nil) != nil || n < 4+26*mountedPath*2 {
		return nil, false
	}
	files = map[string]string{}
	mask := binary.LittleEndian.Uint32(buf)
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		var u []uint16
		for j := 0; j < mountedPath; j++ {
			c := binary.LittleEndian.Uint16(buf[4+(i*mountedPath+j)*2:])
			if c == 0 {
				break
			}
			u = append(u, c)
		}
		path := strings.TrimPrefix(string(utf16.Decode(u)), `\??\`)
		if rest, unc := strings.CutPrefix(path, `UNC\`); unc {
			path = `\\` + rest
		}
		files[string(rune('A'+i))] = path
	}
	return files, true
}

func sameFile(a, b string) bool {
	if strings.EqualFold(a, b) || len(a) >= mountedPath-8 && len(b) >= len(a) && strings.EqualFold(a, b[:len(a)]) {
		return true
	}
	// The disk of a server vault has more than one name.
	if strings.HasPrefix(a, `\Device\`) && strings.HasPrefix(b, `\Device\`) {
		return true
	}
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}

// DriveOf is the letter where this volume file is open, or empty. letter is
// where it was last: when the driver does not say what is there, that counts.
func DriveOf(path, letter string) string {
	letter = strings.ToUpper(strings.TrimSuffix(letter, ":"))
	files, ok := drives()
	if !ok {
		if letter != "" && HasDrive(letter) {
			return letter
		}
		return ""
	}
	if f, there := files[letter]; there && sameFile(f, path) {
		return letter
	}
	for l, f := range files {
		if strings.EqualFold(f, path) && HasDrive(l) {
			return l
		}
	}
	return ""
}

func listWindows() []MountedVolume {
	vols := []MountedVolume{}
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		if _, err := os.Stat(drive + `\`); err != nil {
			continue
		}
		name, _ := windows.UTF16PtrFromString(drive)
		buf := make([]uint16, 1024)
		n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		dev := windows.UTF16ToString(buf)
		if strings.Contains(strings.ToLower(dev), "veracrypt") {
			vols = append(vols, MountedVolume{Slot: string(c), Target: drive, Device: dev})
		}
	}
	return vols
}

func ownedByMe(os.FileInfo) bool { return true }
