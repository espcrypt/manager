package server

import (
	"context"
	"testing"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/testboard"
)

func TestChosenKey(t *testing.T) {
	b := testboard.New("ESP32-S3 AABBCCDDEEFF")
	k, err := b.NewSSHKey("Laptop", espcrypt.AlgEd25519, 0)
	if err != nil {
		t.Fatal(err)
	}
	byName, err := chosenKey(b, "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Record{Key: byName, board: b}).signer(); err != nil {
		t.Fatalf("the key found by its name does not sign: %v", err)
	}
	if again, err := chosenKey(b, byName); err != nil || again != byName {
		t.Fatalf("%q %v", again, err)
	}
	if _, err := chosenKey(b, "Other"); err == nil {
		t.Fatal("a missing key was accepted")
	}
	_ = k
}

func TestRetrySwitchesToPassword(t *testing.T) {
	b := testboard.New("ESP32-S3 AABBCCDDEEFF")
	m := NewManager(func() []Board { return []Board{b} }, func() (Board, error) { return b, nil })
	s, err := m.NewSetup(SetupRequest{Host: "127.0.0.1", Port: 1, User: "root", Method: "board", UseKey: "Laptop",
		HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = s.Retry(ctx, SetupRequest{Method: "password", Password: "secret"})
	if s.req.Method != "password" || s.req.UseKey != "" {
		t.Fatalf("method %q, key %q", s.req.Method, s.req.UseKey)
	}
}
