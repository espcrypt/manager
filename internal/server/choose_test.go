package server

import (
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
