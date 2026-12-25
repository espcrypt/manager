// Package espsign signs ESP32 firmware for secure boot v2 (RSA-3072), in the
// same form as espsecure.py: the image, filled up to a whole sector, and then a
// sector with the signature.
package espsign

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"math/big"
)

const (
	sector    = 4096
	blockSize = 1216
	keyBytes  = 384
	partTable = 0x8000
	MaxSize   = 64 << 20
)

var (
	ErrNotFirmware = errors.New("this is not ESP32 firmware (an app or bootloader image, .bin)")
	ErrKey         = errors.New("secure boot needs an RSA key of 3072 bits")
	ErrNotSigned   = errors.New("not signed")
)

// Signer signs a SHA-256 digest with RSA-PSS and a salt of 32 bytes.
type Signer func(digest []byte) ([]byte, error)

type Result struct {
	// Replaced: there was a signature already.
	Replaced bool
	// Whole: a full flash image, of which the app was signed.
	Whole bool
}

// part is where the image to sign is in a file.
type part struct {
	from, to int // to is after the padding to a whole sector
	whole    bool
	signed   bool
}

// Is tells firmware from other programs by how it starts.
func Is(b []byte) bool {
	return len(b) > 0 && b[0] == 0xE9 || len(b) > partTable+32 && b[partTable] == 0xAA && b[partTable+1] == 0x50
}

// Suitable: secure boot v2 takes this key.
func Suitable(pub any) bool {
	k, ok := pub.(*rsa.PublicKey)
	return ok && k.N.BitLen() == keyBytes*8
}

func find(b []byte) (part, error) {
	var p part
	if len(b) > partTable+32 && b[partTable] == 0xAA && b[partTable+1] == 0x50 {
		p.whole = true
		for off := partTable; off+32 <= len(b) && b[off] == 0xAA && b[off+1] == 0x50; off += 32 {
			// The first app in the partition table is what the chip starts.
			if b[off+2] == 0 {
				p.from = int(binary.LittleEndian.Uint32(b[off+4:]))
				break
			}
		}
		if p.from == 0 || p.from >= len(b) {
			return p, errors.New("there is no app in this flash image")
		}
	}
	size, err := imageSize(b[p.from:])
	if err != nil {
		return p, err
	}
	p.to = p.from + (size+sector-1)/sector*sector
	for _, c := range b[min(p.from+size, len(b)):min(p.to, len(b))] {
		if c != 0xFF && c != 0 {
			return p, errors.New("there is something unknown after the firmware in this file")
		}
	}
	if len(b) <= p.to {
		return p, nil
	}
	rest := b[p.to:]
	if len(rest) >= sector && rest[0] == 0xE7 {
		p.signed = true
		rest = rest[sector:]
	}
	if len(bytes.TrimRight(rest, "\xff")) > 0 {
		return p, errors.New("there is something unknown after the firmware in this file")
	}
	return p, nil
}

// imageSize reads the segments of an image to know where it ends.
func imageSize(b []byte) (int, error) {
	if len(b) < 32 || b[0] != 0xE9 || b[1] == 0 || b[1] > 16 {
		return 0, ErrNotFirmware
	}
	off := 24
	for range int(b[1]) {
		if off+8 > len(b) {
			return 0, ErrNotFirmware
		}
		n := int(binary.LittleEndian.Uint32(b[off+4:]))
		if n > len(b) {
			return 0, errors.New("this firmware file is not whole")
		}
		off += 8 + n
	}
	off = off/16*16 + 16 // the checksum is the last byte of a line of 16
	if b[23] == 1 {
		off += 32
		if off <= len(b) {
			if sum := sha256.Sum256(b[:off-32]); !bytes.Equal(sum[:], b[off-32:off]) {
				return 0, errors.New("this firmware file is damaged")
			}
		}
	}
	if off > len(b) {
		return 0, errors.New("this firmware file is not whole")
	}
	return off, nil
}

// Sign gives the firmware with a signature of this key, in place of any other.
func Sign(b []byte, pub *rsa.PublicKey, sign Signer) ([]byte, Result, error) {
	if !Suitable(pub) {
		return nil, Result{}, ErrKey
	}
	p, err := find(b)
	if err != nil {
		return nil, Result{}, err
	}
	out := bytes.Clone(b[:min(p.to, len(b))])
	for len(out) < p.to {
		out = append(out, 0xFF)
	}
	digest := sha256.Sum256(out[p.from:])
	signature, err := sign(digest[:])
	if err != nil {
		return nil, Result{}, err
	}
	if len(signature) != keyBytes {
		return nil, Result{}, errors.New("the signature has the wrong size")
	}
	s := bytes.Repeat([]byte{0xFF}, sector)
	block := append(s[:0:0], 0xE7, 0x02, 0, 0)
	block = append(block, digest[:]...)
	block = append(block, keyPart(pub)...)
	block = append(block, little(new(big.Int).SetBytes(signature), keyBytes)...)
	block = binary.LittleEndian.AppendUint32(block, crc32.ChecksumIEEE(block))
	copy(s, append(block, make([]byte, blockSize-len(block))...))
	out = append(out, s...)
	if _, err := Check(out); err != nil {
		return nil, Result{}, fmt.Errorf("the signature is not right: %w", err)
	}
	return out, Result{Replaced: p.signed, Whole: p.whole}, nil
}

// Check gives the key that firmware is signed with, or why it is not good.
func Check(b []byte) (*rsa.PublicKey, error) {
	p, err := find(b)
	if err != nil {
		return nil, err
	}
	if !p.signed {
		return nil, ErrNotSigned
	}
	s := b[p.to:]
	if s[1] != 0x02 {
		return nil, errors.New("signed in a way that is not known here")
	}
	if binary.LittleEndian.Uint32(s[1196:]) != crc32.ChecksumIEEE(s[:1196]) {
		return nil, errors.New("the signature is damaged")
	}
	digest := sha256.Sum256(b[p.from:p.to])
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(swapped(s[36:420])), E: int(binary.LittleEndian.Uint32(s[420:]))}
	if !Suitable(pub) || !bytes.Equal(keyPart(pub), s[36:812]) {
		return nil, errors.New("the signature is damaged")
	}
	if !bytes.Equal(digest[:], s[4:36]) || rsa.VerifyPSS(pub, crypto.SHA256, digest[:], swapped(s[812:1196]), &rsa.PSSOptions{SaltLength: 32}) != nil {
		return pub, errors.New("the firmware was changed after it was signed")
	}
	return pub, nil
}

// KeyDigest is what the chip keeps of a key (SECURE_BOOT_DIGEST).
func KeyDigest(pub *rsa.PublicKey) string {
	sum := sha256.Sum256(keyPart(pub))
	return hex.EncodeToString(sum[:])
}

// keyPart is the public key with the two numbers that spare the chip some work.
func keyPart(pub *rsa.PublicKey) []byte {
	word := new(big.Int).Lsh(big.NewInt(1), 32)
	inverse := new(big.Int).ModInverse(new(big.Int).Mod(pub.N, word), word)
	if inverse == nil {
		return nil
	}
	r := new(big.Int).Lsh(big.NewInt(1), keyBytes*8*2)
	out := little(pub.N, keyBytes)
	out = binary.LittleEndian.AppendUint32(out, uint32(pub.E))
	out = append(out, little(r.Mod(r, pub.N), keyBytes)...)
	return binary.LittleEndian.AppendUint32(out, uint32(word.Sub(word, inverse).Uint64()))
}

func little(n *big.Int, size int) []byte { return swapped(n.FillBytes(make([]byte, size))) }

func swapped(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}
