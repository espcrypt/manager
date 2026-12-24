package app

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	goruntime "runtime"
	"strconv"
	"strings"
	"time"

	"espcrypt/internal/vault"
	"espcrypt/internal/webext"
)

const nativeHostName = "com.espcrypt.manager"

func isNativeHostLaunch(args []string) bool { return nativeOrigin(args) != "" }

// nativeOrigin tells which extension a browser started this program for.
// Chrome gives the address of it, Firefox its own manifest and the ID.
func nativeOrigin(args []string) string {
	for i, arg := range args {
		if strings.HasPrefix(arg, "chrome-extension://") {
			return arg
		}
		if i > 0 && arg == webext.FirefoxID && strings.HasSuffix(args[i-1], ".json") {
			return webext.Origin(webext.Firefox)
		}
	}
	return ""
}

// nativeManifest is what a browser reads to find this program.
func nativeManifest(b webext.Browser) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	m := map[string]any{"name": nativeHostName, "description": "espcrypt", "path": exe, "type": "stdio"}
	if b == webext.Firefox {
		m["allowed_extensions"] = []string{webext.FirefoxID}
	} else {
		m["allowed_origins"] = []string{webext.Origin(b), webext.StoreOrigin}
	}
	return json.MarshalIndent(m, "", "  ")
}

type bridgeFile struct {
	Port  int    `json:"port"`
	Token string `json:"token"`
}

func readBridgeFile() (bridgeFile, error) {
	var f bridgeFile
	raw, err := os.ReadFile(bridgeFilePath())
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(raw, &f)
}

func dialApp() (net.Conn, bridgeFile, error) {
	var lastErr error
	launched := false
	for i := 0; i < 40; i++ {
		if f, err := readBridgeFile(); err == nil {
			if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.Port)), time.Second); err == nil {
				return c, f, nil
			} else {
				lastErr = err
			}
		} else {
			lastErr = err
		}
		if !launched {
			launched = true
			startAppForBridge()
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil, bridgeFile{}, lastErr
}

func startAppForBridge() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	var cmd *exec.Cmd
	if goruntime.GOOS == "darwin" {
		if i := strings.Index(exe, ".app/"); i > 0 {
			cmd = exec.Command("open", "-g", exe[:i+4], "--args", BackgroundArg)
		}
	}
	if cmd == nil {
		cmd = exec.Command(exe, BackgroundArg)
	}
	outlive(cmd)
	if cmd.Start() != nil {
		// Not every browser lets go of what this program starts.
		cmd = exec.Command(cmd.Path, cmd.Args[1:]...)
		_ = cmd.Start()
	}
}

func bridgeFilePath() string {
	return vault.ConfigDir() + string(os.PathSeparator) + "bridge.json"
}

// maxNative is the longest message a browser takes from a program.
const maxNative = 1 << 20

func runNativeHost(args []string) {
	origin := nativeOrigin(args)
	stdout := bufio.NewWriter(os.Stdout)
	var fail func(rid json.RawMessage, text string)
	send := func(rid json.RawMessage, raw []byte) {
		if len(raw) > maxNative {
			fail(rid, "This is too much for the browser at once; use the espcrypt app")
			return
		}
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(raw)))
		_, _ = stdout.Write(n[:])
		_, _ = stdout.Write(raw)
		_ = stdout.Flush()
	}
	fail = func(rid json.RawMessage, text string) {
		raw, _ := json.Marshal(map[string]any{"rid": rid, "ok": false, "error": text})
		send(rid, raw)
	}
	var conn net.Conn
	var file bridgeFile
	var lines *bufio.Reader
	connect := func() error {
		var err error
		conn, file, err = dialApp()
		if err != nil {
			return err
		}
		lines = bufio.NewReader(conn)
		return nil
	}
	stdin := bufio.NewReader(os.Stdin)
	for {
		var n [4]byte
		if _, err := io.ReadFull(stdin, n[:]); err != nil {
			return
		}
		size := binary.LittleEndian.Uint32(n[:])
		if size == 0 || size > maxNative {
			return
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(stdin, body); err != nil {
			return
		}
		var probe struct {
			RID json.RawMessage `json:"rid"`
			Op  string          `json:"op"`
		}
		_ = json.Unmarshal(body, &probe)
		var line []byte
		// The app can have been started again since the last question. One that
		// changes nothing is asked again then.
		tries := 1
		if conn != nil && (probe.Op == "hello" || probe.Op == "state" || probe.Op == "list") {
			tries = 2
		}
		problem := ""
		for ; tries > 0 && line == nil; tries-- {
			if conn == nil {
				if err := connect(); err != nil {
					problem = "The espcrypt app is not running and could not be started"
					break
				}
			}
			wrapped, _ := json.Marshal(map[string]any{"token": file.Token, "origin": origin, "req": json.RawMessage(body)})
			_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
			_, err := conn.Write(append(wrapped, '\n'))
			if err == nil {
				line, err = lines.ReadBytes('\n')
			}
			if err != nil {
				conn.Close()
				conn, line = nil, nil
				problem = "The espcrypt app closed the connection"
			}
		}
		if line == nil {
			fail(probe.RID, problem)
			continue
		}
		send(probe.RID, line)
	}
}
