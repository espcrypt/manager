package gocrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/rfjakob/eme"
	"golang.org/x/crypto/scrypt"
)

const (
	ConfigName = "gocryptfs.conf"
	DirIVName  = "gocryptfs.diriv"
	longPrefix = "gocryptfs.longname."
	longSuffix = ".name"

	HeaderSize  = 18
	BlockSize   = 4096
	overhead    = 32
	CipherBlock = BlockSize + overhead
	IVSize      = 16
	keySize     = 32
	version     = 2
	nameMax     = 255
)

var (
	ErrPassword = errors.New("the key on your espvault does not open this vault")
	ErrDamaged  = errors.New("this file is damaged or was changed by someone without the key")
	ErrName     = errors.New("this name cannot be used")
	flags       = []string{"HKDF", "GCMIV128", "DirIV", "EMENames", "LongNames", "Raw64"}
)

type config struct {
	Creator      string
	EncryptedKey []byte
	ScryptObject struct {
		Salt   []byte
		N      int
		R      int
		P      int
		KeyLen int
	}
	Version      uint16
	FeatureFlags []string
}

type Crypt struct {
	content cipher.AEAD
	names   *eme.EMECipher
}

func derive(key []byte, info string) ([]byte, error) {
	return hkdf.Key(sha256.New, key, nil, info, keySize)
}

func contentCipher(key []byte) (cipher.AEAD, error) {
	k, err := derive(key, "AES-GCM file content encryption")
	if err != nil {
		return nil, err
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(block, IVSize)
}

func aad(block uint64, file []byte) []byte {
	b := make([]byte, 8, 8+len(file))
	binary.BigEndian.PutUint64(b, block)
	return append(b, file...)
}

func Random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func Create(password []byte) ([]byte, error) {
	var c config
	c.Creator, c.Version, c.FeatureFlags = "espcrypt", version, flags
	c.ScryptObject.Salt = Random(32)
	c.ScryptObject.N, c.ScryptObject.R, c.ScryptObject.P, c.ScryptObject.KeyLen = 1<<16, 8, 1, keySize
	wrap, err := scrypt.Key(password, c.ScryptObject.Salt, c.ScryptObject.N, c.ScryptObject.R, c.ScryptObject.P, keySize)
	if err != nil {
		return nil, err
	}
	defer clear(wrap)
	g, err := contentCipher(wrap)
	if err != nil {
		return nil, err
	}
	master := Random(keySize)
	defer clear(master)
	nonce := Random(IVSize)
	c.EncryptedKey = g.Seal(nonce, nonce, master, aad(0, nil))
	out, err := json.MarshalIndent(c, "", "\t")
	return append(out, '\n'), err
}

func Open(conf, password []byte) (*Crypt, error) {
	var c config
	if err := json.Unmarshal(conf, &c); err != nil {
		return nil, fmt.Errorf("the settings of this vault are damaged: %w", err)
	}
	if c.Version != version {
		return nil, fmt.Errorf("this vault uses format version %d, which is not supported", c.Version)
	}
	for _, f := range flags {
		if !slices.Contains(c.FeatureFlags, f) {
			return nil, fmt.Errorf("this vault misses the feature %s and cannot be opened", f)
		}
	}
	for _, f := range c.FeatureFlags {
		if !slices.Contains(flags, f) {
			return nil, fmt.Errorf("this vault uses the feature %s, which is not supported", f)
		}
	}
	s := c.ScryptObject
	if s.N < 1<<10 || s.N > 1<<20 || s.R < 8 || s.R > 64 || s.P < 1 || s.P > 8 || s.KeyLen != keySize || len(s.Salt) < 32 || len(c.EncryptedKey) != IVSize+keySize+16 {
		return nil, errors.New("the settings of this vault are damaged")
	}
	wrap, err := scrypt.Key(password, s.Salt, s.N, s.R, s.P, keySize)
	if err != nil {
		return nil, err
	}
	defer clear(wrap)
	g, err := contentCipher(wrap)
	if err != nil {
		return nil, err
	}
	master, err := g.Open(nil, c.EncryptedKey[:IVSize], c.EncryptedKey[IVSize:], aad(0, nil))
	if err != nil {
		return nil, ErrPassword
	}
	defer clear(master)
	return New(master)
}

func New(master []byte) (*Crypt, error) {
	content, err := contentCipher(master)
	if err != nil {
		return nil, err
	}
	k, err := derive(master, "EME filename encryption")
	if err != nil {
		return nil, err
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return &Crypt{content: content, names: eme.New(block)}, nil
}

func ValidName(name string) error {
	switch {
	case name == "" || name == "." || name == "..":
		return ErrName
	case strings.ContainsAny(name, "/\x00"):
		return fmt.Errorf("%w: a name cannot contain a slash", ErrName)
	case len(name) > nameMax:
		return fmt.Errorf("%w: it is too long", ErrName)
	}
	return nil
}

func (c *Crypt) EncryptName(name string, iv []byte) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	pad := 16 - len(name)%16
	b := make([]byte, len(name)+pad)
	copy(b, name)
	for i := len(name); i < len(b); i++ {
		b[i] = byte(pad)
	}
	return base64.RawURLEncoding.EncodeToString(c.names.Encrypt(iv, b)), nil
}

func (c *Crypt) DecryptName(name string, iv []byte) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(name)
	if err != nil || len(b) == 0 || len(b)%16 != 0 || len(b) > 2048 {
		return "", ErrDamaged
	}
	b = c.names.Decrypt(iv, b)
	pad := int(b[len(b)-1])
	if pad == 0 || pad > 16 {
		return "", ErrDamaged
	}
	for _, v := range b[len(b)-pad:] {
		if int(v) != pad {
			return "", ErrDamaged
		}
	}
	plain := string(b[:len(b)-pad])
	if ValidName(plain) != nil {
		return "", ErrDamaged
	}
	return plain, nil
}

func Stored(cipherName string) (name string, long bool) {
	if len(cipherName) <= nameMax {
		return cipherName, false
	}
	sum := sha256.Sum256([]byte(cipherName))
	return longPrefix + base64.RawURLEncoding.EncodeToString(sum[:]), true
}

func NameFile(stored string) string { return stored + longSuffix }

type Kind int

const (
	Normal Kind = iota
	Long
	Internal
)

func KindOf(stored string) Kind {
	switch {
	case stored == ConfigName || stored == DirIVName:
		return Internal
	case strings.HasPrefix(stored, longPrefix) && strings.HasSuffix(stored, longSuffix):
		return Internal
	case strings.HasPrefix(stored, longPrefix):
		return Long
	case strings.HasPrefix(stored, "gocryptfs."):
		return Internal
	}
	return Normal
}

func CipherSize(plain int64) int64 {
	if plain <= 0 {
		return 0
	}
	blocks := (plain + BlockSize - 1) / BlockSize
	return HeaderSize + plain + blocks*overhead
}

func PlainSize(stored int64) int64 {
	if stored <= HeaderSize {
		return 0
	}
	body := stored - HeaderSize
	blocks := (body + CipherBlock - 1) / CipherBlock
	return max(body-blocks*overhead, 0)
}
