package webext

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func manifest(t *testing.T, b Browser, version string) (map[string][]byte, map[string]any) {
	t.Helper()
	out, err := Files(os.DirFS("../../extension"), b, version)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out[Manifest], &m); err != nil {
		t.Fatal(err)
	}
	return out, m
}

func TestFiles(t *testing.T) {
	for _, b := range []Browser{Chrome, Firefox, Safari} {
		out, m := manifest(t, b, "0.0.7")
		if m["version"] != "0.0.7" || m["manifest_version"] != 3.0 {
			t.Fatalf("%s: %v", b, m)
		}
		perms := strings.Contains(string(out[Manifest]), "offscreen")
		bg := m["background"].(map[string]any)
		if (b == Chrome) != perms || (b == Chrome) != (bg["service_worker"] != nil) || (b == Chrome) != (out["usb.html"] != nil) || (b == Chrome) != (m["key"] != nil) {
			t.Errorf("%s has what is of another browser: %s", b, out[Manifest])
		}
		// Every file that another one asks for is there.
		for name, data := range out {
			if !strings.HasSuffix(name, ".js") {
				continue
			}
			dir := name[:strings.LastIndex(name, "/")+1]
			for _, x := range regexp.MustCompile(`(?m)^import .*from '\./([^']+)'`).FindAllStringSubmatch(string(data), -1) {
				if out[dir+x[1]] == nil {
					t.Errorf("%s: %s asks for %s", b, name, dir+x[1])
				}
			}
		}
	}
}

// The mark changes with any file: the extension in the browser looks at it.
func TestMark(t *testing.T) {
	_, a := manifest(t, Chrome, "")
	_, b := manifest(t, Chrome, "")
	if a["version_name"] != b["version_name"] || !regexp.MustCompile(`^\d+\.\d+\.\d+ \([0-9a-f]{8}\)$`).MatchString(a["version_name"].(string)) {
		t.Fatal(a["version_name"], b["version_name"])
	}
}
