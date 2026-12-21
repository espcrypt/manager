package server

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/testboard"
)

type lab struct {
	host, user, password string
	port                 int
}

func testServer(t *testing.T) lab {
	t.Helper()
	at := os.Getenv("SERVER_E2E")
	if at == "" {
		t.Skip("set SERVER_E2E=host:port, SERVER_USER and SERVER_PASSWORD to run against a throwaway Linux server")
	}
	host, port, err := net.SplitHostPort(at)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	return lab{host: host, port: n, user: os.Getenv("SERVER_USER"), password: os.Getenv("SERVER_PASSWORD")}
}

func pcWith(t *testing.T, name string, board *testboard.Board) *Manager {
	t.Helper()
	m := NewManager(func() []Board { return []Board{board} }, func() (Board, error) { return board, nil })
	m.PC = name
	m.Log = func(level, format string, args ...any) { t.Logf(name+" "+level+" "+format, args...) }
	t.Cleanup(m.CloseAll)
	return m
}

func (l lab) request(t *testing.T, folder string) SetupRequest {
	t.Helper()
	line, err := ProbeHostKey(context.Background(), Target{Host: l.host, Port: l.port, User: l.user})
	if err != nil {
		t.Fatal(err)
	}
	return SetupRequest{Name: "Test server", Host: l.host, Port: l.port, User: l.user, Password: l.password, Folder: folder, HostKey: line, Method: "password"}
}

func setUp(t *testing.T, m *Manager, req SetupRequest) (*Setup, error) {
	t.Helper()
	s, err := m.NewSetup(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Run(context.Background())
	for _, st := range s.State().Steps {
		t.Logf("%-12s %-8s %s %s", st.ID, st.State, st.Detail, st.Error)
	}
	return s, err
}

func TestWizard(t *testing.T) {
	l := testServer(t)
	board := testboard.New("ESP32-S3 AABBCCDDEEFF")
	m := pcWith(t, "first-pc", board)
	folder := "wizard-" + newID()

	wrong := l.request(t, folder)
	wrong.Password = "not the password"
	s, err := setUp(t, m, wrong)
	if err == nil || s.State().Steps[1].Need != "password" {
		t.Fatalf("a wrong password was not reported: %v", err)
	}
	if err := s.Retry(context.Background(), SetupRequest{Password: l.password, Folder: folder}); err != nil {
		t.Fatalf("retry: %v", err)
	}
	for _, st := range s.State().Steps {
		t.Logf("%-12s %-8s %s %s", st.ID, st.State, st.Detail, st.Error)
	}
	id := s.State().ServerID
	if board.Objects() != 1 || board.Keys() != 1 {
		t.Fatalf("%d objects and %d keys on the board", board.Objects(), board.Keys())
	}
	if s.req.Password != "" {
		t.Fatal("the password is still in memory")
	}

	again, err := setUp(t, m, l.request(t, folder))
	if err != nil {
		t.Fatal(err)
	}
	if again.State().ServerID != id || board.Objects() != 1 || board.Keys() != 1 {
		t.Fatalf("running it again made something new: %s, %d objects, %d keys", again.State().ServerID, board.Objects(), board.Keys())
	}
	noPassword := l.request(t, "")
	noPassword.Password = ""
	if _, err := setUp(t, m, noPassword); err != nil {
		t.Fatalf("again without a password: %v", err)
	}

	second := pcWith(t, "second-pc", board)
	list, err := second.List()
	if err != nil || len(list) != 1 || list[0].Name != "Test server" {
		t.Fatalf("the server did not appear on the second computer: %+v %v", list, err)
	}
	if v, err := second.Check(context.Background(), id); err != nil || !v.Connected || v.Free == 0 {
		t.Fatalf("%+v %v", v, err)
	}

	stranger := pcWith(t, "stranger", testboard.New("ESP32-S3 112233445566"))
	bad, err := setUp(t, stranger, l.request(t, folder))
	if err == nil || bad.State().Steps[2].Need != "folder" {
		t.Fatalf("another espvault could claim the folder: %v", err)
	}
	bad.Close(context.Background())

	changed := l.request(t, folder)
	changed.HostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
	if s, err := setUp(t, m, changed); err == nil || s.State().Steps[0].Need != "fingerprint" {
		t.Fatalf("another host key was accepted: %v", err)
	}

	r, conn, err := m.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Remove(context.Background(), id, RemoveOptions{ServerKey: true, BoardKey: true, Data: true}); err != nil {
		t.Fatal(err)
	}
	if board.Objects() != 0 || board.Keys() != 0 {
		t.Fatal("the board still has the server")
	}
	_ = conn
	check := l.request(t, folder)
	client, err := dial(context.Background(), Target{Host: l.host, Port: l.port, User: l.user, HostKey: check.HostKey}, mustAuth(t, m, check))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	out, err := runOn(context.Background(), client, "cat ~/.ssh/authorized_keys; ls -la ~/"+folder+" 2>&1; ls -la ~/.ssh", nil)
	if err != nil && exitCode(err) < 0 {
		t.Fatal(err)
	}
	if strings.Contains(out, strings.Fields(r.Key)[1]) || strings.Contains(out, "server.json") {
		t.Fatalf("something stayed on the server:\n%s", out)
	}
}

func TestSpeed(t *testing.T) {
	l := testServer(t)
	for _, line := range []struct {
		name  string
		delay time.Duration
		rate  int
	}{{"this Mac, no network", 0, 0}, {"1 Gbit, 0.5 ms", 250 * time.Microsecond, 117e6}, {"Wi-Fi 300 Mbit, 4 ms", 2 * time.Millisecond, 37e6}, {"VPN 100 Mbit, 20 ms", 10 * time.Millisecond, 12e6}} {
		wire, err := testboard.NewWire(net.JoinHostPort(l.host, strconv.Itoa(l.port)))
		if err != nil {
			t.Fatal(err)
		}
		board := testboard.New("ESP32-S3 AABBCCDDEEFF")
		m := pcWith(t, "pc", board)
		via := l
		via.host, via.port = "127.0.0.1", wire.Port()
		s, err := m.NewSetup(via.request(t, "speed-"+newID()), nil)
		if err != nil {
			t.Fatal(err)
		}
		wire.Slow(line.delay, line.rate)
		if err := s.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Logf("%-22s %+v", line.name, *s.State().Speed)
		wire.Slow(0, 0)
		if err := m.Remove(context.Background(), s.State().ServerID, RemoveOptions{ServerKey: true, BoardKey: true, Data: true}); err != nil {
			t.Fatal(err)
		}
		wire.Close()
	}
}

func mustAuth(t *testing.T, m *Manager, req SetupRequest) []ssh.AuthMethod {
	t.Helper()
	s, err := m.NewSetup(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.firstAuth()
	if err != nil {
		t.Fatal(err)
	}
	return a
}
