package main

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
)

const (
	extensionID    = "ahgbihcioafplcliaofcgbcdeaglopof"
	nativeHostName = "com.espcrypt.manager"
)

func isNativeHostLaunch(args []string) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "chrome-extension://") || strings.HasPrefix(arg, "moz-extension://") {
			return true
		}
	}
	return false
}

func nativeOrigin(args []string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, "chrome-extension://") || strings.HasPrefix(arg, "moz-extension://") {
			return arg
		}
	}
	return ""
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
			cmd = exec.Command("open", "-g", exe[:i+4], "--args", backgroundArg)
		}
	}
	if cmd == nil {
		cmd = exec.Command(exe, backgroundArg)
	}
	_ = cmd.Start()
}

func bridgeFilePath() string {
	return vault.ConfigDir() + string(os.PathSeparator) + "bridge.json"
}

func runNativeHost(args []string) {
	origin := nativeOrigin(args)
	stdout := bufio.NewWriter(os.Stdout)
	send := func(raw []byte) {
		var n [4]byte
		binary.LittleEndian.PutUint32(n[:], uint32(len(raw)))
		_, _ = stdout.Write(n[:])
		_, _ = stdout.Write(raw)
		_ = stdout.Flush()
	}
	fail := func(rid json.RawMessage, text string) {
		raw, _ := json.Marshal(map[string]any{"rid": rid, "ok": false, "error": text})
		send(raw)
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
		lines = bufio.NewReaderSize(conn, 1<<20)
		return nil
	}
	stdin := bufio.NewReader(os.Stdin)
	for {
		var n [4]byte
		if _, err := io.ReadFull(stdin, n[:]); err != nil {
			return
		}
		size := binary.LittleEndian.Uint32(n[:])
		if size == 0 || size > 1<<20 {
			return
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(stdin, body); err != nil {
			return
		}
		var probe struct {
			RID json.RawMessage `json:"rid"`
		}
		_ = json.Unmarshal(body, &probe)
		if conn == nil {
			if err := connect(); err != nil {
				fail(probe.RID, "The ESP Crypt app is not running and could not be started")
				continue
			}
		}
		wrapped, _ := json.Marshal(map[string]any{"token": file.Token, "origin": origin, "req": json.RawMessage(body)})
		_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
		if _, err := conn.Write(append(wrapped, '\n')); err != nil {
			conn.Close()
			conn = nil
			fail(probe.RID, "The ESP Crypt app closed the connection")
			continue
		}
		line, err := lines.ReadBytes('\n')
		if err != nil {
			conn.Close()
			conn = nil
			fail(probe.RID, "The ESP Crypt app closed the connection")
			continue
		}
		send(line)
	}
}
