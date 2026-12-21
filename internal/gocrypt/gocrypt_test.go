package gocrypt

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func testCrypt(t testing.TB) *Crypt {
	t.Helper()
	conf, err := Create([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(conf, []byte("other")); err != ErrPassword {
		t.Fatalf("a wrong key opened the vault: %v", err)
	}
	c, err := Open(conf, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestContent(t *testing.T) {
	c := testCrypt(t)
	for _, size := range []int{0, 1, 15, 4095, 4096, 4097, 8192, 32 * 4096, 32*4096 + 1, 1<<20 + 77} {
		plain := Random(size)
		stored, err := io.ReadAll(c.Encrypter(bytes.NewReader(plain)))
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(stored)) != CipherSize(int64(size)) || PlainSize(int64(len(stored))) != int64(size) {
			t.Fatalf("%d bytes became %d, expected %d", size, len(stored), CipherSize(int64(size)))
		}
		back, err := io.ReadAll(c.Reader(iotest.HalfReader(bytes.NewReader(stored))))
		if err != nil || !bytes.Equal(back, plain) {
			t.Fatalf("%d bytes did not come back: %v", size, err)
		}
		if size == 0 {
			continue
		}
		for _, at := range []int{0, 5, HeaderSize, HeaderSize + 20, len(stored) - 1} {
			bad := bytes.Clone(stored)
			bad[at] ^= 1
			if _, err := io.ReadAll(c.Reader(bytes.NewReader(bad))); err == nil {
				t.Fatalf("a change at %d of %d was not noticed", at, size)
			}
		}
		if size > 8192 {
			swapped := bytes.Clone(stored)
			copy(swapped[HeaderSize:], stored[HeaderSize+CipherBlock:HeaderSize+2*CipherBlock])
			if _, err := io.ReadAll(c.Reader(bytes.NewReader(swapped))); err == nil {
				t.Fatal("moved blocks were not noticed")
			}
		}
	}
}

func TestSparse(t *testing.T) {
	c := testCrypt(t)
	stored, _ := io.ReadAll(c.Encrypter(bytes.NewReader(Random(8192))))
	clear(stored[HeaderSize : HeaderSize+CipherBlock])
	back, err := io.ReadAll(c.Reader(bytes.NewReader(stored)))
	if err != nil || !allZero(back[:4096]) || allZero(back[4096:]) {
		t.Fatalf("a hole was not read as zeros: %v", err)
	}
}

func TestNames(t *testing.T) {
	c := testCrypt(t)
	iv := Random(IVSize)
	for _, name := range []string{"a", "exactly16bytes!!", "Verslag é 漢字.docx", strings.Repeat("x", 255), strings.Repeat("y", 176)} {
		e, err := c.EncryptName(name, iv)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := c.DecryptName(e, iv); err != nil || back != name {
			t.Fatalf("%q came back as %q: %v", name, back, err)
		}
		stored, long := Stored(e)
		if len(stored) > 255 || long != (len(name) > 175) {
			t.Fatalf("%d byte name is stored as %d bytes, long %v", len(name), len(stored), long)
		}
		if back, err := c.DecryptName(e, Random(IVSize)); err == nil && back == name {
			t.Fatal("the folder does not matter for the name")
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", strings.Repeat("z", 256)} {
		if _, err := c.EncryptName(bad, iv); err == nil {
			t.Fatalf("%q was accepted", bad)
		}
	}
}

func BenchmarkContent(b *testing.B) {
	c := testCrypt(b)
	plain := Random(8 << 20)
	b.SetBytes(int64(len(plain)))
	for range b.N {
		_, _ = io.Copy(io.Discard, c.Reader(c.Encrypter(bytes.NewReader(plain))))
	}
}
