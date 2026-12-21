package vmachine

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const armFlash = 64 << 20

type uefi struct {
	Code     string
	Format   string
	VarsSize int64
}

func fileSize(p string) int64 {
	if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
		return st.Size()
	}
	return -1
}

func x86VarsSize(code int64) int64 {
	switch {
	case code > 2<<20 && code < 4<<20:
		return 4<<20 - code
	case code > 1<<20 && code < 2<<20:
		return 2<<20 - code
	}
	return 0
}

func findUEFI(arch string) (uefi, error) {
	if arch == "aarch64" {
		code := findFirmware("edk2-aarch64-code.fd", "QEMU_EFI-pflash.raw", "AAVMF_CODE.fd", "QEMU_CODE.fd", "aavmf-aarch64-code.bin", "QEMU_EFI.fd")
		if code == "" {
			return uefi{}, errors.New("the UEFI firmware for ARM was not found (it ships with QEMU: edk2-aarch64-code.fd)")
		}
		if fileSize(code) < armFlash {
			padded, err := padFirmware(code)
			if err != nil {
				return uefi{}, err
			}
			code = padded
		}
		return uefi{Code: code, Format: "raw", VarsSize: armFlash}, nil
	}
	if code := findFirmware("edk2-x86_64-code.fd", "OVMF_CODE_4M.fd", "OVMF_CODE.4m.fd", "ovmf-x86_64-4m-code.bin"); code != "" {
		return uefi{Code: code, Format: "raw", VarsSize: x86VarsSize(fileSize(code))}, nil
	}
	if code := findFirmware("OVMF_CODE_4M.qcow2"); code != "" {
		return uefi{Code: code, Format: "qcow2", VarsSize: 540672}, nil
	}
	if code := findFirmware("OVMF_CODE.fd", "ovmf-x86_64-code.bin"); code != "" {
		return uefi{Code: code, Format: "raw", VarsSize: x86VarsSize(fileSize(code))}, nil
	}
	return uefi{}, nil
}

func padFirmware(code string) (string, error) {
	data, err := os.ReadFile(code)
	if err != nil {
		return "", err
	}
	out := filepath.Join(CacheDir(), fmt.Sprintf("uefi-arm-%d.fd", len(data)))
	if have, err := os.ReadFile(out); err == nil && len(have) == armFlash && bytes.Equal(have[:len(data)], data) {
		return out, nil
	}
	return out, os.WriteFile(out, append(data, make([]byte, armFlash-len(data))...), 0o600)
}

func varsFile(mount string, size int64) string {
	path := inDrive(mount, "vars.fd")
	if have := fileSize(path); have < 0 || have == size {
		return path
	}
	return inDrive(mount, fmt.Sprintf("vars-%dk.fd", size>>10))
}

func prepareVars(mount, arch string, fw uefi) string {
	if fw.Code == "" || fw.VarsSize <= 0 {
		return ""
	}
	path := varsFile(mount, fw.VarsSize)
	if fileSize(path) == fw.VarsSize {
		return path
	}
	if err := makeVars(arch, path, fw.VarsSize); err != nil {
		_ = os.Remove(path)
		return ""
	}
	return path
}

func makeVars(arch, path string, size int64) error {
	names := []string{"edk2-i386-vars.fd", "OVMF_VARS_4M.fd", "OVMF_VARS.4m.fd", "ovmf-x86_64-4m-vars.bin", "OVMF_VARS.fd", "ovmf-x86_64-vars.bin"}
	if arch == "aarch64" {
		names = []string{"edk2-aarch64-vars.fd", "edk2-arm-vars.fd", "vars-template-pflash.raw", "AAVMF_VARS.fd", "QEMU_VARS.fd", "aavmf-aarch64-vars.bin"}
	}
	for _, d := range firmwareDirs() {
		for _, n := range names {
			p := filepath.Join(d, n)
			if fileSize(p) != size {
				continue
			}
			if data, err := os.ReadFile(p); err == nil {
				return os.WriteFile(path, data, 0o600)
			}
		}
	}
	if arch == "aarch64" {
		return os.WriteFile(path, make([]byte, size), 0o600)
	}
	zr, err := gzip.NewReader(bytes.NewReader(x86Vars))
	if err != nil {
		return err
	}
	defer zr.Close()
	data, err := io.ReadAll(zr)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return errors.New("no UEFI variable store of this size")
	}
	return os.WriteFile(path, data, 0o600)
}
