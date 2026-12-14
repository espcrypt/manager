package quickunlock

import "testing"

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	folder = func() string { return dir }
	a, err := file("90da7246d98c")
	b, errB := file(" 90DA7246D98C ")
	if err != nil || errB != nil || a != b {
		t.Fatalf("same board gives different files: %q %q", a, b)
	}
	if c, _ := file("AABBCC"); c == a {
		t.Fatal("different boards share a file")
	}
	if _, err := file(""); err == nil {
		t.Fatal("empty board accepted")
	}
	if Saved("90DA7246D98C") {
		t.Fatal("nothing was saved")
	}
	if _, err := Open("90DA7246D98C", "test"); err == nil {
		t.Fatal("opened without a saved passphrase")
	}
}
