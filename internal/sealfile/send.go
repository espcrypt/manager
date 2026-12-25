package sealfile

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// A file for somebody else starts with "espsend1", the id of the receive code
// (16 bytes) and a public key that was made for this file alone (32). What
// follows is a file as in format.go. Its key comes from that public key and the
// one in the receive code (X25519). Only the espvault that made the code has
// the other half of that, and it never gives it out.

const (
	sendMagic  = "espsend1"
	sendIDSize = 16
	prefixSize = len(sendMagic) + sendIDSize + 32

	codeMark = "ESPCODE-"
	textMark = "ESPTEXT-"
	maxText  = 256 << 10
)

var (
	// ErrSent: a file that was shared with somebody else.
	ErrSent = errors.New("this file was shared with another espvault; only that one can open it")
	ErrCode = errors.New("this is not a whole receive code; ask for it again and copy all of it")
	ErrText = errors.New("this is not a whole message; copy all of it, from ESPTEXT to the last dot")
)

// Code is what somebody who wants to receive something gives away. It cannot
// open anything.
type Code struct {
	id     []byte
	public []byte
}

func NewCode(id, public []byte) (Code, error) {
	if len(id) != sendIDSize || len(public) != 32 {
		return Code{}, errors.New("your espvault gave a wrong receive code")
	}
	return Code{id: bytes.Clone(id), public: bytes.Clone(public)}, nil
}

func (c Code) ID() string { return hex.EncodeToString(c.id) }

func (c Code) String() string {
	raw := append(append([]byte{1}, c.id...), c.public...)
	sum := sha256.Sum256(raw)
	return codeMark + base64.RawURLEncoding.EncodeToString(append(raw, sum[:4]...))
}

// Check is a number that both sides can compare over the phone. It is slow to
// compute, so nobody can look for another code with the same number.
func (c Code) Check() string {
	sum, err := pbkdf2.Key(sha256.New, string(c.id)+string(c.public), []byte("espcrypt send v1|check"), 600_000, 8)
	if err != nil {
		return ""
	}
	n := fmt.Sprintf("%012d", binary.BigEndian.Uint64(sum)%1_000_000_000_000)
	return n[:4] + " " + n[4:8] + " " + n[8:]
}

// Chat programs break long lines and put their own words around them.
func joined(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '\u200b' || r == '\ufeff' {
			return -1
		}
		return r
	}, text)
}

var (
	codeForm = regexp.MustCompile(codeMark + `([A-Za-z0-9_-]{71})`)
	textForm = regexp.MustCompile(textMark + `([A-Za-z0-9_-]+)\.`)
)

func ReadCode(text string) (Code, error) {
	text = joined(text)
	m := codeForm.FindStringSubmatch(text)
	if m == nil {
		if strings.Contains(text, textMark) {
			return Code{}, errors.New("this is a message for you, not a receive code; open it under Receive")
		}
		return Code{}, ErrCode
	}
	raw, err := base64.RawURLEncoding.DecodeString(m[1])
	if err != nil || len(raw) != 1+sendIDSize+32+4 {
		return Code{}, ErrCode
	}
	sum := sha256.Sum256(raw[:len(raw)-4])
	if !bytes.Equal(sum[:4], raw[len(raw)-4:]) {
		return Code{}, ErrCode
	}
	if raw[0] != 1 {
		return Code{}, errors.New("this receive code is from a newer espcrypt; update the app first")
	}
	return NewCode(raw[1:1+sendIDSize], raw[1+sendIDSize:len(raw)-4])
}

// Key is for one file to the owner of the code. Who makes it can use it only
// until it is forgotten.
func (c Code) Key() (Key, error) {
	to, err := ecdh.X25519().NewPublicKey(c.public)
	if err != nil {
		return Key{}, ErrCode
	}
	own, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, err
	}
	shared, err := own.ECDH(to)
	if err != nil {
		return Key{}, ErrCode
	}
	sender := own.PublicKey().Bytes()
	raw, err := hkdf.Key(sha256.New, shared, append(bytes.Clone(sender), c.public...), "espcrypt send v1|file", keySize)
	if err != nil {
		return Key{}, err
	}
	k, err := newKey(raw)
	k.prefix = append(append([]byte(sendMagic), c.id...), sender...)
	return k, err
}

// Receiver is an espvault that can open what was sent to it.
type Receiver interface {
	ReceiveKey(id, sender []byte) ([]byte, error)
}

// SentTo gives the id of the receive code that a file was made with, or ""
// for a file of an espvault itself.
func SentTo(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h, err := readHeader(f)
	if err != nil {
		return "", err
	}
	return h.sentTo(), nil
}

func (h header) sentTo() string {
	if h.prefix == nil {
		return ""
	}
	return hex.EncodeToString(h.prefix[len(sendMagic) : len(sendMagic)+sendIDSize])
}

// ReceivedKey asks an espvault for the key of a file that was sent to it.
func ReceivedKey(r Receiver, path string) (Key, error) {
	f, err := os.Open(path)
	if err != nil {
		return Key{}, err
	}
	defer f.Close()
	h, err := readHeader(f)
	if err != nil {
		return Key{}, err
	}
	return h.receive(r)
}

func (h header) receive(r Receiver) (Key, error) {
	if h.prefix == nil {
		return Key{}, ErrOther
	}
	id := h.prefix[len(sendMagic) : len(sendMagic)+sendIDSize]
	raw, err := r.ReceiveKey(id, h.prefix[len(sendMagic)+sendIDSize:])
	if err != nil {
		return Key{}, err
	}
	k, err := newKey(raw)
	if err != nil {
		return Key{}, err
	}
	if k.ID != h.ID {
		return Key{}, ErrSent
	}
	k.prefix = h.prefix
	return k, nil
}

// SealText encrypts a message as text that fits in a chat or mail.
func (c Code) SealText(text string) (string, error) {
	if strings.TrimSpace(text) == "" {
		return "", errors.New("type a message first")
	}
	if len(text) > maxText {
		return "", errors.New("this message is too long; send it as a file")
	}
	k, err := c.Key()
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	w, err := k.seal(&out, About{Name: "message.txt", Size: int64(len(text)), Modified: time.Now().Unix()})
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(w, text); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return textMark + base64.RawURLEncoding.EncodeToString(out.Bytes()) + ".", nil
}

// Message is a text that was sent, not opened yet.
type Message struct{ raw []byte }

func ReadMessage(text string) (Message, error) {
	text = joined(text)
	m := textForm.FindStringSubmatch(text)
	if m == nil {
		if strings.Contains(text, codeMark) {
			return Message{}, errors.New("this is a receive code, not a message; use it under Send")
		}
		return Message{}, ErrText
	}
	raw, err := base64.RawURLEncoding.DecodeString(m[1])
	if err != nil {
		return Message{}, ErrText
	}
	if _, err := readHeader(bytes.NewReader(raw)); err != nil {
		return Message{}, ErrText
	}
	return Message{raw}, nil
}

func (m Message) SentTo() string {
	h, _ := readHeader(bytes.NewReader(m.raw))
	return h.sentTo()
}

func (m Message) Key(r Receiver) (Key, error) {
	h, err := readHeader(bytes.NewReader(m.raw))
	if err != nil {
		return Key{}, err
	}
	return h.receive(r)
}

func (m Message) Open(k Key) (string, error) {
	_, body, err := k.open(bytes.NewReader(m.raw))
	if err != nil {
		return "", err
	}
	text, err := io.ReadAll(io.LimitReader(body, maxText+1))
	if err != nil {
		return "", err
	}
	if len(text) > maxText || !utf8.Valid(text) {
		return "", ErrDamaged
	}
	return string(text), nil
}
