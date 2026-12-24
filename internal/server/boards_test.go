package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/testboard"
)

type stuckBoard struct {
	*testboard.Board
	asked chan struct{}
}

func (b stuckBoard) wait() {
	select {
	case b.asked <- struct{}{}:
	default:
	}
	time.Sleep(3 * time.Second)
}

func (b stuckBoard) PinVerified() bool { b.wait(); return true }

func (b stuckBoard) ListDataObjects() ([]*espcrypt.DataObject, error) {
	b.wait()
	return nil, errors.New("no answer")
}

func serverOn(t *testing.T, m *Manager, b Board, name string) Record {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key, err := b.NewSSHKey("Server "+name, espcrypt.AlgEd25519, 0)
	if err != nil {
		t.Fatal(err)
	}
	own, err := ssh.NewPublicKey(key.Public)
	if err != nil {
		t.Fatal(err)
	}
	r := Record{ID: newID(), Name: name, Host: "192.0.2.1", Port: 22, User: "root", Folder: "/srv/espcrypt", HostKey: keyLine(host), Key: keyLine(own),
		Secret: base64.StdEncoding.EncodeToString(make([]byte, secretSize)), board: b}
	if err := m.Records.save(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEveryBoardHasItsOwnServers(t *testing.T) {
	s3, c3 := testboard.New("ESP32-S3 AABBCCDDEEFF"), testboard.New("ESP32-C3 112233445566")
	chosen := Board(s3)
	m := NewManager(func() []Board { return []Board{s3, c3} }, func() (Board, error) { return chosen, nil })
	m.Records.Chosen = func() (Board, error) { return chosen, nil }
	home, away := serverOn(t, m, s3, "Home"), serverOn(t, m, c3, "Away")

	for _, c := range []struct {
		board       Board
		mine, other Record
	}{{s3, home, away}, {c3, away, home}} {
		chosen = c.board
		list, err := m.List()
		if err != nil || len(list) != 1 || list[0].ID != c.mine.ID || list[0].Board != c.board.Serial() {
			t.Fatalf("%s shows %+v (%v)", c.board.Serial(), list, err)
		}
		if err := m.Records.Mine(c.mine.ID); err != nil {
			t.Fatalf("%s refuses its own server: %v", c.board.Serial(), err)
		}
		if err := m.Records.Mine(c.other.ID); !errors.Is(err, ErrOther) {
			t.Fatalf("%s takes the server of the other espvault: %v", c.board.Serial(), err)
		}
	}
}

func TestOpenServerStaysWithItsBoard(t *testing.T) {
	s3, c3 := testboard.New("ESP32-S3 AABBCCDDEEFF"), testboard.New("ESP32-C3 112233445566")
	chosen := Board(s3)
	m := NewManager(func() []Board { return []Board{s3, c3} }, func() (Board, error) { return chosen, nil })
	m.Records.Chosen = func() (Board, error) { return chosen, nil }
	home, away := serverOn(t, m, s3, "Home"), serverOn(t, m, c3, "Away")
	if _, _, err := m.Open(home.ID); err != nil {
		t.Fatal(err)
	}
	chosen = c3
	r, _, err := m.Open(home.ID)
	if err != nil || r.serial != s3.Serial() {
		t.Fatalf("an open server lost its espvault: %q %v", r.serial, err)
	}
	if _, _, err := m.Open(away.ID); err != nil {
		t.Fatal(err)
	}
	m.CloseFor(c3.Serial())
	m.mu.Lock()
	_, kept := m.known[home.ID]
	_, left := m.known[away.ID]
	m.mu.Unlock()
	if !kept || left {
		t.Fatalf("closing one espvault touched the other: kept %v, left %v", kept, left)
	}
	m.CloseFor(s3.Serial())
	if _, _, err := m.Open(home.ID); !errors.Is(err, ErrNoServer) {
		t.Fatalf("a closed server opened with another espvault: %v", err)
	}
}

func TestStuckBoardDoesNotHoldTheOther(t *testing.T) {
	s3 := testboard.New("ESP32-S3 AABBCCDDEEFF")
	c3 := stuckBoard{testboard.New("ESP32-C3 112233445566"), make(chan struct{}, 1)}
	m := NewManager(func() []Board { return []Board{c3, s3} }, func() (Board, error) { return s3, nil })
	m.Records.Chosen = func() (Board, error) { return s3, nil }
	home := serverOn(t, m, s3, "Home")
	began := time.Now()
	if _, err := m.List(); err != nil {
		t.Fatal(err)
	}
	_, conn, err := m.Open(home.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.auth(); err != nil {
		t.Fatal(err)
	}
	m.CloseFor(s3.Serial())
	if took := time.Since(began); took > time.Second {
		t.Fatalf("it took %v", took)
	}
	select {
	case <-c3.asked:
		t.Fatal("the other espvault was asked too")
	default:
	}
}

func TestBusyVaultGivesUp(t *testing.T) {
	before, closing := busyWait, closeWait
	busyWait, closeWait = 50*time.Millisecond, 50*time.Millisecond
	defer func() { busyWait, closeWait = before, closing }()
	d := &Drives{}
	free := d.one("aabbcc", "112233")
	if _, err := d.oneSoon(t.Context(), "aabbcc", "112233"); !errors.Is(err, errBusyVault) {
		t.Fatal(err)
	}
	free()
	again, err := d.oneSoon(t.Context(), "aabbcc", "112233")
	if err != nil {
		t.Fatal(err)
	}
	again()
	key := liveKey("aabbcc", "112233")
	liveMu.Lock()
	liveClosing[key] = make(chan struct{})
	liveMu.Unlock()
	defer func() {
		liveMu.Lock()
		delete(liveClosing, key)
		liveMu.Unlock()
	}()
	if err := settled(t.Context(), "aabbcc", "112233"); !errors.Is(err, errClosingVault) {
		t.Fatal(err)
	}
}

func TestBackupFindsItsServerOnAnyBoard(t *testing.T) {
	s3, c3 := testboard.New("ESP32-S3 AABBCCDDEEFF"), testboard.New("ESP32-C3 112233445566")
	m := NewManager(func() []Board { return []Board{s3, c3} }, func() (Board, error) { return c3, nil })
	m.Records.Chosen = func() (Board, error) { return c3, nil }
	home := serverOn(t, m, s3, "Home")
	if err := m.Meet(home.ID); err != nil {
		t.Fatal(err)
	}
	if r, _, err := m.Open(home.ID); err != nil || r.serial != s3.Serial() {
		t.Fatalf("%q %v", r.serial, err)
	}
	if err := m.Records.Mine(home.ID); !errors.Is(err, ErrOther) {
		t.Fatalf("it became a server of the chosen espvault: %v", err)
	}
	if list, err := m.List(); err != nil || len(list) != 0 {
		t.Fatalf("it shows: %+v %v", list, err)
	}
	if err := m.Meet("ffffff"); !errors.Is(err, ErrNoServer) {
		t.Fatal(err)
	}
}
