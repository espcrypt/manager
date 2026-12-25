package server

import (
	"bytes"
	"crypto"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/vault"
)

const (
	App           = vault.ServerApp
	recordVersion = 1
	secretSize    = 32
	maxLabel      = 64
	DefaultFolder = "espcrypt"
)

type Record struct {
	Version int    `json:"v"`
	Rev     int    `json:"rev"`
	ID      string `json:"id"`
	Name    string `json:"-"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Folder  string `json:"folder"`
	HostKey string `json:"hostKey"`
	Key     string `json:"key"`
	Secret  string `json:"secret"`
	// Outside is a second address, for when this computer is not in the network
	// of the server. Host is then the one inside.
	Outside     string `json:"outside,omitempty"`
	OutsidePort int    `json:"outsidePort,omitempty"`

	object int
	board  Board
	serial string
}

type Board interface {
	vault.KeyStore
	ListSSHKeys() ([]espcrypt.SSHKey, error)
	NewSSHKey(label, alg string, bits int) (espcrypt.SSHKey, error)
	Signer(k espcrypt.SSHKey) crypto.Signer
}

var (
	ErrLocked    = errors.New(vault.ErrVaultLocked + ": unlock your espvault with its passphrase")
	ErrNoBoard   = errors.New(vault.ErrDeviceMissing + ": connect your espvault to use your servers")
	ErrNoServer  = errors.New("this server is not on your espvault")
	ErrOther     = errors.New("this server belongs to another espvault; choose that espvault first")
	idExpression = regexp.MustCompile(`^[0-9a-f]{6,32}$`)
)

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (r Record) Board() Board { return r.board }

func (r Record) Address() string {
	if r.Port == 22 || r.Port == 0 {
		return r.Host
	}
	return fmt.Sprintf("%s:%d", r.Host, r.Port)
}

func (r Record) Path(parts ...string) string {
	return path.Join(append([]string{r.Folder}, parts...)...)
}

func (r Record) Derive(purpose, id string) []byte {
	secret, err := base64.StdEncoding.DecodeString(r.Secret)
	if err != nil || len(secret) != secretSize {
		return nil
	}
	key, err := hkdf.Key(sha256.New, secret, nil, "espcrypt server v1|"+purpose+"|"+id, 32)
	if err != nil {
		return nil
	}
	return key
}

func (r Record) mark() string { return hex.EncodeToString(r.Derive("mark", r.ID)[:16]) }

func (r Record) hostKey() (ssh.PublicKey, error) { return parseKey(r.HostKey) }

func parseKey(line string) (ssh.PublicKey, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, errors.New("the saved key of this server is damaged")
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, errors.New("the saved key of this server is damaged")
	}
	return ssh.ParsePublicKey(raw)
}

func keyLine(k ssh.PublicKey) string {
	return k.Type() + " " + base64.StdEncoding.EncodeToString(k.Marshal())
}

func Fingerprint(line string) string {
	k, err := parseKey(line)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

func (r Record) validate() error {
	if !idExpression.MatchString(r.ID) || r.Host == "" || r.User == "" || !path.IsAbs(r.Folder) || r.Port < 1 || r.Port > 65535 ||
		r.Outside != "" && (r.OutsidePort < 1 || r.OutsidePort > 65535) {
		return errors.New("the server record on your espvault is damaged")
	}
	if r.Derive("mark", r.ID) == nil {
		return errors.New("the server record on your espvault is damaged")
	}
	_, err := r.hostKey()
	return err
}

func (r Record) sshKey() (espcrypt.SSHKey, error) {
	if r.board == nil {
		return espcrypt.SSHKey{}, ErrNoBoard
	}
	want, err := parseKey(r.Key)
	if err != nil {
		return espcrypt.SSHKey{}, err
	}
	keys, err := r.board.ListSSHKeys()
	if err != nil {
		return espcrypt.SSHKey{}, err
	}
	for _, k := range keys {
		pub, err := ssh.NewPublicKey(k.Public)
		if err == nil && bytes.Equal(pub.Marshal(), want.Marshal()) {
			return k, nil
		}
	}
	return espcrypt.SSHKey{}, fmt.Errorf("the SSH key of %s is no longer on your espvault; add the server again to make a new one", r.Name)
}

func (r Record) signer() (ssh.Signer, error) {
	k, err := r.sshKey()
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromSigner(r.board.Signer(k))
}

type Records struct {
	Boards func() []Board
	Chosen func() (Board, error)

	mu    sync.Mutex
	cache map[string]cachedRecords
}

type cachedRecords struct {
	rev  uint32
	hash string
	list []Record
}

type statusBoard interface {
	CachedStatus(maxAge time.Duration) (espcrypt.DeviceStatus, error)
}

func (s *Records) unlocked() ([]Board, error) {
	if s.Chosen != nil {
		b, err := s.Chosen()
		if err != nil {
			return nil, err
		}
		if !b.PinVerified() {
			return nil, ErrLocked
		}
		return []Board{b}, nil
	}
	all := s.Boards()
	if len(all) == 0 {
		return nil, ErrNoBoard
	}
	var out []Board
	for _, b := range all {
		if b.PinVerified() {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return nil, ErrLocked
	}
	return out, nil
}

func (s *Records) Forget() {
	s.mu.Lock()
	s.cache = nil
	s.mu.Unlock()
}

func (s *Records) List() ([]Record, error) {
	boards, err := s.unlocked()
	if err != nil {
		if s.Chosen == nil {
			s.Forget()
		}
		return nil, err
	}
	best := map[string]Record{}
	var failed error
	for _, b := range boards {
		list, err := s.onBoard(b)
		if err != nil {
			failed = err
			continue
		}
		for _, r := range list {
			if have, ok := best[r.ID]; !ok || r.Rev > have.Rev {
				best[r.ID] = r
			}
		}
	}
	if len(best) == 0 && failed != nil {
		return nil, failed
	}
	out := make([]Record, 0, len(best))
	for _, r := range best {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) || (out[i].Name == out[j].Name && out[i].ID < out[j].ID)
	})
	return out, nil
}

func (s *Records) onBoard(b Board) ([]Record, error) {
	var st espcrypt.DeviceStatus
	known := false
	serial := b.Serial()
	if sb, ok := b.(statusBoard); ok {
		if got, err := sb.CachedStatus(3 * time.Second); err == nil && got.ContainerHash != "" {
			st, known = got, true
		}
	}
	if known {
		s.mu.Lock()
		have, ok := s.cache[serial]
		s.mu.Unlock()
		if ok && have.rev == st.Rev && have.hash == st.ContainerHash {
			out := append([]Record(nil), have.list...)
			for i := range out {
				out[i].board = b
			}
			return out, nil
		}
	}
	objects, err := b.ListDataObjects()
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, o := range objects {
		if o == nil || o.App != App {
			continue
		}
		data, err := vault.Peek(b, o.ID)
		if err != nil {
			return nil, err
		}
		var r Record
		if json.Unmarshal(data, &r) != nil || r.Version > recordVersion {
			continue
		}
		r.Name, r.object, r.board, r.serial = o.Label, o.ID, b, serial
		if r.validate() == nil {
			out = append(out, r)
		}
	}
	if known {
		s.mu.Lock()
		if s.cache == nil {
			s.cache = map[string]cachedRecords{}
		}
		s.cache[serial] = cachedRecords{rev: st.Rev, hash: st.ContainerHash, list: append([]Record(nil), out...)}
		s.mu.Unlock()
	}
	return out, nil
}

func pick(list []Record, id string) (Record, bool) {
	for _, r := range list {
		if r.ID == id {
			return r, true
		}
	}
	for _, r := range list {
		if strings.EqualFold(r.Name, id) {
			return r, true
		}
	}
	return Record{}, false
}

func (s *Records) Get(id string) (Record, error) {
	list, err := s.List()
	if err != nil {
		return Record{}, err
	}
	if r, ok := pick(list, id); ok {
		return r, nil
	}
	return Record{}, ErrNoServer
}

func (s *Records) at(serial, id string) (Record, error) {
	for _, b := range s.Boards() {
		if b.Serial() != serial {
			continue
		}
		if !b.PinVerified() {
			return Record{}, ErrLocked
		}
		list, err := s.onBoard(b)
		if err != nil {
			return Record{}, err
		}
		for _, r := range list {
			if r.ID == id {
				return r, nil
			}
		}
		return Record{}, ErrNoServer
	}
	return Record{}, ErrNoBoard
}

func (s *Records) anywhere(id string) (Record, error) {
	var failed error = ErrNoServer
	for _, b := range s.Boards() {
		if !b.PinVerified() {
			continue
		}
		list, err := s.onBoard(b)
		if err != nil {
			failed = err
			continue
		}
		for _, r := range list {
			if r.ID == id {
				return r, nil
			}
		}
	}
	return Record{}, failed
}

func (s *Records) Mine(id string) error {
	if s.Chosen == nil {
		return nil
	}
	_, err := s.Get(id)
	if errors.Is(err, ErrNoServer) {
		return ErrOther
	}
	return err
}

// title is the name with the address behind it.
func (r *Record) title() string {
	if r.Name == r.Host {
		return r.Name
	}
	return r.Name + " (" + r.Host + ")"
}

func cleanLabel(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, name))
	for len(name) > maxLabel {
		runes := []rune(name)
		name = string(runes[:len(runes)-1])
	}
	return name
}

func (s *Records) save(r *Record) error {
	if r.board == nil {
		return ErrNoBoard
	}
	r.Version, r.Name = recordVersion, cleanLabel(r.Name)
	r.Rev++
	if r.Name == "" {
		r.Name = r.Host
	}
	if err := r.validate(); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	defer wipe(data)
	defer s.Forget()
	old := r.object
	r.serial = r.board.Serial()
	id, err := r.board.CreateDataObject(r.Name, App, true, data)
	if err != nil {
		return fmt.Errorf("saving the server on your espvault failed: %w", err)
	}
	r.object = id
	if old != 0 && old != id {
		if err := r.board.DeleteDataObject(old); err != nil {
			return fmt.Errorf("the old copy of this server stays on your espvault: %w", err)
		}
	}
	return nil
}

func (s *Records) Rename(id, name string) error {
	r, err := s.Get(id)
	if err != nil {
		return err
	}
	if name = cleanLabel(name); name == "" {
		return errors.New("give the server a name")
	}
	defer s.Forget()
	return r.board.RenameDataObject(r.object, name)
}

func (s *Records) remove(r Record, sshKey bool) error {
	defer s.Forget()
	if sshKey {
		if k, err := r.sshKey(); err == nil {
			if err := r.board.DeleteDataObject(k.ID); err != nil {
				return err
			}
			objects, err := r.board.ListDataObjects()
			if err == nil {
				for _, o := range objects {
					if o != nil && o.App == App && o.Label == r.Name {
						r.object = o.ID
					}
				}
			}
		}
	}
	return r.board.DeleteDataObject(r.object)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
