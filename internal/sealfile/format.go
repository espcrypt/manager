// Package sealfile encrypts loose files and folders with a key on the espvault,
// without a vault around them. The app and the command line share it.
//
// A file is: "espfile1", the id of the key (8 bytes), a salt (32), the length of
// the sealed description (4), that description, and the contents in pieces of
// 64 KiB. Every file has its own keys, made from the key on the espvault and the
// salt. Everything is AES-256-GCM: each piece has its number and whether it is
// the last one in its nonce, so pieces cannot be changed, swapped or left out.
package sealfile

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"espcrypt/internal/vault"
)

const (
	Ext   = ".ef32"
	App   = vault.FilesApp
	Label = "Encrypted files"

	magic      = "espfile1"
	idSize     = 8
	saltSize   = 32
	headerSize = len(magic) + idSize + saltSize + 4
	chunkSize  = 64 << 10
	maxAbout   = 64 << 10
	keySize    = 32
)

var (
	ErrNotOurs = errors.New("this is not a file that espcrypt encrypted, or it is damaged")
	ErrDamaged = errors.New("this file is damaged or was changed: nothing was decrypted")
	ErrOther   = errors.New("this file was encrypted with another espvault")
)

// Key opens every file that was encrypted with one espvault.
type Key struct {
	raw []byte
	ID  string
	// prefix is what goes before a file for somebody else, see send.go.
	prefix []byte
}

// About is what a file says about itself, encrypted.
type About struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
	Folder   bool   `json:"folder,omitempty"`
}

func newKey(raw []byte) (Key, error) {
	if len(raw) != keySize {
		return Key{}, errors.New("the key for files on your espvault is damaged")
	}
	id, err := hkdf.Key(sha256.New, raw, nil, "espcrypt file v1|id", idSize)
	return Key{raw: raw, ID: hex.EncodeToString(id)}, err
}

// Keys reads the keys for files of an espvault: one, or more when two
// computers made the first one at the same time.
func Keys(store vault.KeyStore) ([]Key, error) {
	list, err := store.ListDataObjects()
	if err != nil {
		return nil, err
	}
	var out []Key
	for _, o := range list {
		if o.App != App {
			continue
		}
		raw, err := store.ReadDataObject(o.ID)
		if err != nil {
			return nil, err
		}
		if k, err := newKey(raw); err == nil {
			out = append(out, k)
		}
	}
	return out, nil
}

// KeyToEncrypt is the key for new files. The first time it is made on the
// espvault, and from then on it is in its backups.
func KeyToEncrypt(store vault.KeyStore) (Key, error) {
	keys, err := Keys(store)
	if err != nil {
		return Key{}, err
	}
	if len(keys) > 0 {
		return keys[0], nil
	}
	raw, err := store.NewKeyfileBytes(keySize)
	if err != nil {
		return Key{}, err
	}
	own := make([]byte, keySize)
	if _, err := rand.Read(own); err != nil {
		return Key{}, err
	}
	// Two sources: a weak one alone would not matter.
	mixed, err := hkdf.Key(sha256.New, append(bytes.Clone(raw), own...), nil, "espcrypt file v1|new", keySize)
	if err != nil {
		return Key{}, err
	}
	if _, err := store.CreateDataObject(Label, App, true, mixed); err != nil {
		return Key{}, err
	}
	// What the espvault really has is what counts.
	if keys, err = Keys(store); err != nil {
		return Key{}, err
	}
	for _, k := range keys {
		if bytes.Equal(k.raw, mixed) {
			return keys[0], nil
		}
	}
	return Key{}, errors.New("your espvault did not keep the key for files")
}

func (k Key) derive(salt []byte, purpose string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, k.raw, salt, "espcrypt file v1|"+purpose, keySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonce(n uint64, last bool) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[3:11], n)
	if last {
		b[11] = 1
	}
	return b
}

type sealer struct {
	to     io.Writer
	aead   cipher.AEAD
	header []byte
	buf    []byte
	out    []byte
	n      uint64
}

// seal writes the start of a file and returns where its contents go. Without
// Close it is not a whole file.
func (k Key) seal(to io.Writer, about About) (io.WriteCloser, error) {
	text, err := json.Marshal(about)
	if err != nil {
		return nil, err
	}
	if len(text) > maxAbout {
		return nil, errors.New("the name is too long")
	}
	header := make([]byte, 0, headerSize)
	header = append(header, magic...)
	id, err := hex.DecodeString(k.ID)
	if err != nil || len(id) != idSize {
		return nil, errors.New("no key")
	}
	header = append(header, id...)
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	header = append(header, salt...)
	header = binary.BigEndian.AppendUint32(header, uint32(len(text)+16))
	head, err := k.derive(salt, "about")
	if err != nil {
		return nil, err
	}
	body, err := k.derive(salt, "contents")
	if err != nil {
		return nil, err
	}
	if _, err := to.Write(k.prefix); err != nil {
		return nil, err
	}
	if _, err := to.Write(head.Seal(bytes.Clone(header), nonce(0, true), text, header)); err != nil {
		return nil, err
	}
	return &sealer{to: to, aead: body, header: header, buf: make([]byte, 0, chunkSize), out: make([]byte, 0, chunkSize+16)}, nil
}

func (s *sealer) flush(last bool) error {
	s.out = s.aead.Seal(s.out[:0], nonce(s.n, last), s.buf, s.header)
	s.n++
	s.buf = s.buf[:0]
	_, err := s.to.Write(s.out)
	return err
}

func (s *sealer) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if len(s.buf) == chunkSize { // only now it is sure that more follows
			if err := s.flush(false); err != nil {
				return 0, err
			}
		}
		n := min(chunkSize-len(s.buf), len(p))
		s.buf = append(s.buf, p[:n]...)
		p = p[n:]
	}
	return total, nil
}

func (s *sealer) Close() error { return s.flush(true) }

type opener struct {
	from   *bufio.Reader
	aead   cipher.AEAD
	header []byte
	sealed []byte
	plain  []byte
	n      uint64
	last   bool
}

type header struct {
	prefix []byte
	ID     string
	salt   []byte
	raw    []byte
	about  int
}

func readHeader(r io.Reader) (header, error) {
	raw := make([]byte, headerSize)
	if _, err := io.ReadFull(r, raw[:len(magic)]); err != nil {
		return header{}, ErrNotOurs
	}
	var prefix []byte
	if string(raw[:len(magic)]) == sendMagic {
		prefix = append([]byte(sendMagic), make([]byte, prefixSize-len(sendMagic))...)
		if _, err := io.ReadFull(r, prefix[len(sendMagic):]); err != nil {
			return header{}, ErrNotOurs
		}
		if _, err := io.ReadFull(r, raw[:len(magic)]); err != nil {
			return header{}, ErrNotOurs
		}
	}
	if _, err := io.ReadFull(r, raw[len(magic):]); err != nil || string(raw[:len(magic)]) != magic {
		return header{}, ErrNotOurs
	}
	h := header{prefix: prefix, raw: raw, ID: hex.EncodeToString(raw[len(magic) : len(magic)+idSize]), salt: raw[len(magic)+idSize : headerSize-4],
		about: int(binary.BigEndian.Uint32(raw[headerSize-4:]))}
	if h.about < 16 || h.about > maxAbout+16 {
		return header{}, ErrNotOurs
	}
	return h, nil
}

// KeyID tells which key a file needs, without that key.
func KeyID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h, err := readHeader(f)
	return h.ID, err
}

// KeyFor picks the key that a file needs.
func KeyFor(path string, keys []Key) (Key, error) {
	id, err := KeyID(path)
	if err != nil {
		return Key{}, err
	}
	for _, k := range keys {
		if k.ID == id {
			return k, nil
		}
	}
	return Key{}, ErrOther
}

// open reads a file; the reader gives only what was checked, and an error
// instead of the end when a part is missing.
func (k Key) open(from io.Reader) (About, io.Reader, error) {
	h, err := readHeader(from)
	if err != nil {
		return About{}, nil, err
	}
	if h.ID != k.ID {
		return About{}, nil, ErrOther
	}
	sealed := make([]byte, h.about)
	if _, err := io.ReadFull(from, sealed); err != nil {
		return About{}, nil, ErrDamaged
	}
	head, err := k.derive(h.salt, "about")
	if err != nil {
		return About{}, nil, err
	}
	text, err := head.Open(nil, nonce(0, true), sealed, h.raw)
	if err != nil {
		return About{}, nil, ErrDamaged
	}
	var about About
	if err := json.Unmarshal(text, &about); err != nil {
		return About{}, nil, ErrDamaged
	}
	body, err := k.derive(h.salt, "contents")
	if err != nil {
		return About{}, nil, err
	}
	return about, &opener{from: bufio.NewReaderSize(from, 2*chunkSize), aead: body, header: h.raw, sealed: make([]byte, chunkSize+16)}, nil
}

func (o *opener) Read(p []byte) (int, error) {
	for len(o.plain) == 0 {
		if o.last {
			return 0, io.EOF
		}
		n, err := io.ReadFull(o.from, o.sealed)
		switch {
		case err == nil:
			if _, err := o.from.Peek(1); errors.Is(err, io.EOF) {
				o.last = true
			} else if err != nil {
				return 0, err
			}
		case errors.Is(err, io.ErrUnexpectedEOF) && n >= 16:
			o.last = true
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return 0, ErrDamaged
		default:
			return 0, err
		}
		plain, err := o.aead.Open(o.sealed[:0], nonce(o.n, o.last), o.sealed[:n], o.header)
		if err != nil {
			return 0, ErrDamaged
		}
		o.n++
		o.plain = plain
	}
	n := copy(p, o.plain)
	o.plain = o.plain[n:]
	return n, nil
}

// Read tells what is in a file.
func (k Key) Read(path string) (About, error) {
	f, err := os.Open(path)
	if err != nil {
		return About{}, err
	}
	defer f.Close()
	about, _, err := k.open(f)
	return about, err
}

func (k Key) String() string { return fmt.Sprintf("key %s", k.ID) }
