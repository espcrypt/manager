package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeHostForwardsAndFrames(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", home)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.MkdirAll(filepath.Dir(bridgeFilePath()), 0o755); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(bridgeFile{Port: ln.Addr().(*net.TCPAddr).Port, Token: "secret-token"})
	if err := os.WriteFile(bridgeFilePath(), info, 0o600); err != nil {
		t.Fatal(err)
	}
	got := make(chan bridgeEnvelope, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadBytes('\n')
		var env bridgeEnvelope
		_ = json.Unmarshal(line, &env)
		got <- env
		_, _ = c.Write([]byte(`{"rid":7,"ok":true,"result":"pong"}` + "\n"))
	}()

	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW
	defer func() { os.Stdin, os.Stdout = oldIn, oldOut }()
	done := make(chan struct{})
	go func() { runNativeHost([]string{"chrome-extension://abc/"}); close(done) }()

	body := []byte(`{"rid":7,"op":"hello","params":{}}`)
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(body)))
	_, _ = inW.Write(append(n[:], body...))

	select {
	case env := <-got:
		if env.Token != "secret-token" || env.Origin != "chrome-extension://abc/" || string(env.Req) != string(body) {
			t.Fatalf("app received %+v", env)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the app received nothing")
	}
	if _, err := io.ReadFull(outR, n[:]); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, binary.LittleEndian.Uint32(n[:]))
	if _, err := io.ReadFull(outR, reply); err != nil {
		t.Fatal(err)
	}
	var out struct {
		RID    int    `json:"rid"`
		OK     bool   `json:"ok"`
		Result string `json:"result"`
	}
	_ = json.Unmarshal(reply, &out)
	if out.RID != 7 || !out.OK || out.Result != "pong" {
		t.Fatalf("browser received %s", reply)
	}
	inW.Close()
	<-done
}
