package app

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"espcrypt/internal/vault"
	"espcrypt/internal/webext"
)

// How each browser starts this program, and other ways it is started.
func TestNativeOrigin(t *testing.T) {
	chrome := "chrome-extension://" + webext.ChromeID + "/"
	for _, c := range []struct {
		want string
		args []string
	}{
		{chrome, []string{chrome, "--parent-window=0"}},
		{webext.Origin(webext.Firefox), []string{`C:\Users\me\AppData\Roaming\espcrypt\com.espcrypt.manager.firefox.json`, webext.FirefoxID}},
		{"", nil},
		{"", []string{BackgroundArg}},
		{"", []string{`C:\Vaults\a.hc32`}},
		{"", []string{webext.FirefoxID}},
	} {
		if got := nativeOrigin(c.args); got != c.want || isNativeHostLaunch(c.args) != (c.want != "") {
			t.Errorf("%q: %q", c.args, got)
		}
	}
}

func TestNativeManifest(t *testing.T) {
	for b, want := range map[webext.Browser]struct {
		key string
		n   int
	}{webext.Chrome: {"allowed_origins", 2}, webext.Firefox: {"allowed_extensions", 1}} {
		raw, err := nativeManifest(b)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil || len(m[want.key].([]any)) != want.n || m["path"] == "" || len(m) != 5 {
			t.Errorf("%s: %v %s", b, err, raw)
		}
	}
}

// What one browser may, another one still has to ask for.
func TestApprovalIsOfOneBrowser(t *testing.T) {
	chrome, firefox := webext.Origin(webext.Chrome), webext.Origin(webext.Firefox)
	defer revokeBridge()
	bridgeState.approvedUntil = map[string]time.Time{chrome: time.Now().Add(time.Minute)}
	if !bridgeApproved(chrome) || bridgeApproved(firefox) || bridgeApproved("") {
		t.Fatal(bridgeState.approvedUntil)
	}
	revokeBridge()
	if bridgeApproved(chrome) {
		t.Fatal("still allowed")
	}
}

// The way of a question: a browser starts this program, which asks the app.
// The test starts itself as that program, with a folder of its own.
func TestNativeHost(t *testing.T) {
	if os.Getenv("ESPCRYPT_TEST_HOST") != "" {
		args := os.Args[len(os.Args)-2:]
		if isNativeHostLaunch(args) {
			runNativeHost(args)
		}
		os.Exit(0)
	}
	base := t.TempDir()
	env := append(os.Environ(), "ESPCRYPT_TEST_HOST=1", "APPDATA="+base, "XDG_CONFIG_HOME="+base, "HOME="+base)
	folder := exec.Command(os.Args[0], "-test.run=TestConfigFolder$", "-test.v")
	folder.Env = append(env, "ESPCRYPT_TEST_FOLDER="+base+"/folder")
	if out, err := folder.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	dir, err := os.ReadFile(base + "/folder")
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	bridgeState.token = "secret"
	defer func() { bridgeState.token = "" }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go (&App{}).serveBridge(c)
		}
	}()
	raw, _ := json.Marshal(bridgeFile{Port: ln.Addr().(*net.TCPAddr).Port, Token: "secret"})
	if err := os.WriteFile(string(dir)+"/bridge.json", raw, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name  string
		args  []string
		state string // "" when the app does not know the extension
	}{
		{"chrome", []string{webext.Origin(webext.Chrome), "--parent-window=0"}, "offline"},
		{"firefox", []string{base + "/com.espcrypt.manager.json", webext.FirefoxID}, "offline"},
		{"another", []string{"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/", "--parent-window=0"}, ""},
	} {
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=TestNativeHost$", "--"}, c.args...)...)
		cmd.Env = env
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		body := []byte(`{"rid":7,"op":"state","params":{}}`)
		_, _ = in.Write(append(binary.LittleEndian.AppendUint32(nil, uint32(len(body))), body...))
		var n [4]byte
		if _, err := io.ReadFull(out, n[:]); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		answer := make([]byte, binary.LittleEndian.Uint32(n[:]))
		_, _ = io.ReadFull(out, answer)
		in.Close()
		_ = cmd.Wait()
		var reply struct {
			RID    int
			OK     bool
			Result struct{ State string }
		}
		if err := json.Unmarshal(answer, &reply); err != nil || reply.RID != 7 || reply.OK != (c.state != "") || reply.Result.State != c.state {
			t.Errorf("%s: %s", c.name, answer)
		}
	}
}

// TestConfigFolder only tells TestNativeHost which folder the app uses here.
func TestConfigFolder(t *testing.T) {
	if file := os.Getenv("ESPCRYPT_TEST_FOLDER"); file != "" {
		dir := vault.ConfigDir()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(dir), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
