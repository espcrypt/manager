//go:build darwin

package vmachine

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"espcrypt/internal/vault"
)

var safeName = regexp.MustCompile(`[^A-Za-z0-9 ._-]+`)

func appIcon() string {
	if p := os.Getenv("ESPCRYPT_VM_ICON"); p != "" {
		return p
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	for _, name := range []string{"iconfile.icns", "vaulticon.icns"} {
		p := filepath.Join(filepath.Dir(exe), "..", "Resources", name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func WindowBinary(binary string, vm VM) string {
	icon := appIcon()
	if icon == "" {
		return binary
	}
	real, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return binary
	}
	name := strings.TrimSpace(safeName.ReplaceAllString(vm.Name, ""))
	if name == "" {
		name = "Virtual machine"
	}
	bundle := filepath.Join(vault.ConfigDir(), "vm-windows", vm.ID+".app")
	exeName := filepath.Base(real)
	target := filepath.Join(bundle, "Contents", "MacOS", exeName)
	stamp := bundle + ".source"
	want := real + "|" + name
	if st, err := os.Stat(real); err == nil {
		want += fmt.Sprintf("|%d|%d", st.Size(), st.ModTime().Unix())
	}
	if have, err := os.ReadFile(stamp); err == nil && string(have) == want {
		if _, err := os.Stat(target); err == nil {
			return target
		}
	}
	_ = os.RemoveAll(bundle)
	if err := os.MkdirAll(filepath.Join(bundle, "Contents", "MacOS"), 0o755); err != nil {
		return binary
	}
	if err := os.MkdirAll(filepath.Join(bundle, "Contents", "Resources"), 0o755); err != nil {
		return binary
	}
	fail := func() string {
		_ = os.RemoveAll(bundle)
		return binary
	}
	if copyFile(real, target, 0o755) != nil || copyFile(icon, filepath.Join(bundle, "Contents", "Resources", "vm.icns"), 0o644) != nil {
		return fail()
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>%s</string>
<key>CFBundleDisplayName</key><string>%s</string>
<key>CFBundleIdentifier</key><string>com.espcrypt.vm.%s</string>
<key>CFBundleExecutable</key><string>%s</string>
<key>CFBundleIconFile</key><string>vm</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
`, name, name, vm.ID, exeName)
	if os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), []byte(plist), 0o644) != nil {
		return fail()
	}
	ent := bundle + ".entitlements"
	if err := os.WriteFile(ent, []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.hypervisor</key><true/></dict></plist>
`), 0o644); err != nil {
		return fail()
	}
	if out, err := exec.Command("codesign", "--force", "--sign", "-", "--entitlements", ent, bundle).CombinedOutput(); err != nil {
		_ = out
		return fail()
	}
	_ = os.WriteFile(stamp, []byte(want), 0o644)
	return target
}

func WindowArgs(binary string, args []string) []string {
	real, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return args
	}
	data := filepath.Join(filepath.Dir(real), "..", "share", "qemu")
	if _, err := os.Stat(data); err != nil {
		return args
	}
	return append([]string{"-L", filepath.Clean(data)}, args...)
}
