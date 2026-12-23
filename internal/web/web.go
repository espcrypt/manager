package web

import (
	"embed"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"espcrypt/internal/vault"
)

//go:embed page
var own embed.FS

const DefaultPort = 7773

// Address reads what follows --web: nothing, a port, or an address and a port.
func Address(s string) (*net.TCPAddr, error) {
	s = strings.TrimSpace(s)
	host, port := "127.0.0.1", strconv.Itoa(DefaultPort)
	if s != "" {
		if _, err := strconv.Atoi(s); err == nil {
			port = s
		} else if host, port, err = net.SplitHostPort(s); err != nil || host == "" {
			return nil, fmt.Errorf("%q is not an address: give a port (3000), or an address with a port (0.0.0.0:3000 for the whole network, [::]:3000 with IPv6)", s)
		}
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("%q is not an IP address", host)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("%q is not a port: give a number from 1 to 65535", port)
	}
	return &net.TCPAddr{IP: ip, Port: n}, nil
}

// onlyOne makes sure there is one espcrypt --web for this user: two would
// fight over the boards and the settings. The port in the file is held by the
// one that runs, so a crash leaves nothing locked.
func onlyOne() (func(), error) {
	file := filepath.Join(vault.ConfigDir(), "web.lock")
	if b, err := os.ReadFile(file); err == nil {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strings.TrimSpace(string(b)), time.Second); err == nil {
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			hello := make([]byte, len(greeting))
			_, _ = c.Read(hello)
			c.Close()
			if string(hello) == greeting {
				return nil, errors.New("espcrypt --web already runs on this computer; stop that one first (Ctrl+C in its terminal)")
			}
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(vault.ConfigDir(), 0o700); err != nil {
		l.Close()
		return nil, err
	}
	if err := os.WriteFile(file, []byte(strconv.Itoa(l.Addr().(*net.TCPAddr).Port)), 0o600); err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(greeting))
			c.Close()
		}
	}()
	return func() { l.Close(); _ = os.Remove(file) }, nil
}

const greeting = "espcrypt-web"
