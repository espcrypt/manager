package veracrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/xts"
)

// The first and the last 128 KB of a vault hold its header: the real key of the
// data, encrypted with the password and the keyfile. Changing those means
// writing only the header again; the data stays as it is.

const (
	headerSize = 512
	saltSize   = 64
	headerRoom = 128 << 10
)

// ErrHeader: the secret is wrong, or the vault uses a cipher or hash that is
// not done here (only VeraCrypt itself does those).
var ErrHeader = errors.New("the vault does not open with this password and keyfile")

// Disk is a vault file, here or on a server.
type Disk interface {
	io.ReaderAt
	io.WriterAt
	Flush() error
}

// Secret is what opens a vault.
type Secret struct {
	Password string
	Keyfiles [][]byte
	PIM      int
}

type Header struct {
	plain []byte
	hash  string
}

var headerHashes = []string{"sha512", "sha256", "blake2s"}

func newHash(name string) func() hash.Hash {
	switch name {
	case "sha512":
		return sha512.New
	case "sha256":
		return sha256.New
	case "blake2s":
		return func() hash.Hash { h, _ := blake2s.New256(nil); return h }
	}
	return nil
}

// mix adds the keyfiles to the password the way VeraCrypt does.
func (s Secret) mix() []byte {
	password := []byte(s.Password)
	if len(s.Keyfiles) == 0 {
		return password
	}
	pool := make([]byte, 64)
	if len(password) > 64 {
		pool = make([]byte, 128)
	}
	for _, k := range s.Keyfiles {
		crc, at := uint32(0xffffffff), 0
		for _, b := range k[:min(len(k), 1<<20)] {
			crc = crc32.IEEETable[byte(crc)^b] ^ crc>>8
			for shift := 24; shift >= 0; shift -= 8 {
				pool[at] += byte(crc >> shift)
				at = (at + 1) % len(pool)
			}
		}
	}
	for i := range password {
		pool[i] += password[i]
	}
	clear(password)
	return pool
}

func (s Secret) cipher(name string, salt []byte) (*xts.Cipher, error) {
	rounds := 500000
	if s.PIM > 0 {
		rounds = 15000 + s.PIM*1000
	}
	secret := s.mix()
	defer clear(secret)
	key, err := pbkdf2.Key(newHash(name), string(secret), salt, rounds, 64)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return xts.NewCipher(aes.NewCipher, key)
}

func headerPlaces(size int64) []int64 { return []int64{0, size - headerRoom} }

func readHeader(disk io.ReaderAt, at, size int64, s Secret, name string) (*Header, error) {
	raw := make([]byte, headerSize)
	if _, err := disk.ReadAt(raw, at); err != nil {
		return nil, err
	}
	c, err := s.cipher(name, raw[:saltSize])
	if err != nil {
		return nil, err
	}
	h := raw[saltSize:]
	c.Decrypt(h, h, 0)
	u32 := func(at int) uint32 { return binary.BigEndian.Uint32(h[at-saltSize:]) }
	u64 := func(at int) uint64 { return binary.BigEndian.Uint64(h[at-saltSize:]) }
	if string(h[:4]) != "VERA" || u32(72) != crc32.ChecksumIEEE(h[256-saltSize:]) || u32(252) != crc32.ChecksumIEEE(h[:252-saltSize]) {
		return nil, ErrHeader
	}
	// Only a plain vault: no hidden one, and exactly as large as this file.
	if u64(92) != 0 || u64(108) != headerRoom || u64(100) != uint64(size-2*headerRoom) {
		return nil, ErrHeader
	}
	return &Header{plain: h, hash: name}, nil
}

// OpenHeader reads the header, or its copy at the end when the first one does
// not open. hash is the hash of the vault when that is known.
func OpenHeader(disk io.ReaderAt, size int64, s Secret, hash string) (*Header, error) {
	if size < 4*headerRoom {
		return nil, ErrHeader
	}
	names := headerHashes
	if hash != "" {
		if newHash(hash) == nil {
			return nil, ErrHeader
		}
		names = []string{hash}
	}
	for _, at := range headerPlaces(size) {
		for _, name := range names {
			h, err := readHeader(disk, at, size, s, name)
			if err == nil {
				return h, nil
			}
			if !errors.Is(err, ErrHeader) {
				return nil, err
			}
		}
	}
	return nil, ErrHeader
}

// Write makes s what opens the vault. The copy at the end goes first and each
// one is read back, so there is a good header at every moment.
func (h *Header) Write(disk Disk, size int64, s Secret) error {
	places := headerPlaces(size)
	for i := len(places) - 1; i >= 0; i-- {
		raw := make([]byte, headerSize)
		if _, err := rand.Read(raw[:saltSize]); err != nil {
			return err
		}
		c, err := s.cipher(h.hash, raw[:saltSize])
		if err != nil {
			return err
		}
		c.Encrypt(raw[saltSize:], h.plain, 0)
		if _, err := disk.WriteAt(raw, places[i]); err != nil {
			return err
		}
		if err := disk.Flush(); err != nil {
			return err
		}
		back, err := readHeader(disk, places[i], size, s, h.hash)
		if err != nil {
			return fmt.Errorf("the new header could not be read back: %w", err)
		}
		same := bytes.Equal(back.plain, h.plain)
		back.Clear()
		if !same {
			return errors.New("the new header is not what was written")
		}
	}
	return nil
}

func (h *Header) Clear() { clear(h.plain) }
