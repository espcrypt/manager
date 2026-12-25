package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
)

type SetupRequest struct {
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	Folder        string `json:"folder"`
	HostKey       string `json:"hostKey"`
	Method        string `json:"method"`
	Password      string `json:"password"`
	KeyPath       string `json:"keyPath"`
	KeyPassphrase string `json:"keyPassphrase"`
	SudoPassword  string `json:"sudoPassword"`
	UseKey        string `json:"useKey"`
	Outside       string `json:"outside"`
	OutsidePort   int    `json:"outsidePort"`
}

type Step struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	Error  string `json:"error"`
	Need   string `json:"need"`
}

type SetupState struct {
	Steps    []Step `json:"steps"`
	Running  bool   `json:"running"`
	Done     bool   `json:"done"`
	Failed   bool   `json:"failed"`
	ServerID string `json:"serverId"`
	Speed    *Speed `json:"speed"`
}

type Speed struct {
	Upload    float64 `json:"upload"`
	Download  float64 `json:"download"`
	DiskWrite float64 `json:"diskWrite"`
	DiskRead  float64 `json:"diskRead"`
	Latency   float64 `json:"latency"`
}

type system struct {
	id, like, name string
	root, sudo     bool
	sudoAsks       bool
	manager        string
	home           string
}

type Setup struct {
	m        *Manager
	req      SetupRequest
	OnChange func(SetupState)

	mu     sync.Mutex
	state  SetupState
	cancel context.CancelFunc

	first    *ssh.Client
	keyed    *Conn
	sys      system
	record   Record
	existing bool
	newKey   bool
	sudoOK   bool
}

type needError struct {
	need string
	err  error
}

func (e *needError) Error() string { return e.err.Error() }
func (e *needError) Unwrap() error { return e.err }

func need(what, format string, args ...any) error {
	return &needError{need: what, err: fmt.Errorf(format, args...)}
}

var (
	hostExpression   = regexp.MustCompile(`^[A-Za-z0-9.:_%-]+$`)
	userExpression   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@\\-]*\$?$`)
	folderExpression = regexp.MustCompile(`^[A-Za-z0-9._/@+ ~-]+$`)
)

type setupStep struct {
	id, title string
	run       func(ctx context.Context) (string, error)
}

func (s *Setup) plan() []setupStep {
	return []setupStep{
		{"reach", "Reach the server and check its host key", s.reach},
		{"login", "Sign in", s.login},
		{"system", "Look at the system", s.lookAt},
		{"key", "Make an SSH key on your espvault", s.makeKey},
		{"install-key", "Put the key on the server", s.installKey},
		{"key-login", "Sign in with only that key", s.keyLogin},
		{"packages", "Install what is missing", s.packages},
		{"folder", "Make the storage folder", s.folder},
		{"save", "Save the server on your espvault", s.save},
		{"test", "Test files and disks", s.test},
	}
}

func CleanRequest(r *SetupRequest) error {
	r.User, r.Name, r.Folder = strings.TrimSpace(r.User), cleanLabel(r.Name), strings.TrimSpace(r.Folder)
	if strings.TrimSpace(r.Host) == "" {
		r.Host, r.Port, r.Outside, r.OutsidePort = r.Outside, r.OutsidePort, "", 0
	}
	address := Address{r.Host, r.Port}
	user, err := address.clean()
	if err != nil {
		return err
	}
	if r.User == "" {
		r.User = user
	}
	outside := Address{}
	if strings.TrimSpace(r.Outside) != "" {
		outside = Address{r.Outside, r.OutsidePort}
		if _, err := outside.clean(); err != nil {
			return err
		}
	}
	if outside.same(address) {
		outside = Address{}
	}
	r.Host, r.Port, r.Outside, r.OutsidePort = address.Host, address.Port, outside.Host, outside.Port
	if !userExpression.MatchString(r.User) {
		return errors.New("type the user name on the server")
	}
	if r.Folder != "" && (!folderExpression.MatchString(r.Folder) || strings.Contains(r.Folder, "..")) {
		return errors.New("use only letters, numbers, spaces and . _ - / in the folder name")
	}
	if r.Name == "" {
		r.Name = r.Host
	}
	return nil
}

func (m *Manager) NewSetup(req SetupRequest, changed func(SetupState)) (*Setup, error) {
	if err := CleanRequest(&req); err != nil {
		return nil, err
	}
	if req.HostKey == "" {
		return nil, errors.New("check the fingerprint of the server first")
	}
	s := &Setup{m: m, req: req, OnChange: changed}
	for _, st := range s.plan() {
		s.state.Steps = append(s.state.Steps, Step{ID: st.id, Title: st.title, State: "waiting"})
	}
	return s, nil
}

func (s *Setup) State() SetupState {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.state
	out.Steps = append([]Step(nil), s.state.Steps...)
	return out
}

func (s *Setup) change(fn func(*SetupState)) {
	s.mu.Lock()
	fn(&s.state)
	s.mu.Unlock()
	if s.OnChange != nil {
		s.OnChange(s.State())
	}
}

func (s *Setup) detail(text string) {
	s.change(func(st *SetupState) {
		for i := range st.Steps {
			if st.Steps[i].State == "running" {
				st.Steps[i].Detail = text
			}
		}
	})
}

func (s *Setup) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	if s.state.Running || s.state.Done {
		s.mu.Unlock()
		return errors.New("the wizard is busy already")
	}
	s.state.Running, s.state.Failed, s.cancel = true, false, cancel
	s.mu.Unlock()
	for i, step := range s.plan() {
		if s.State().Steps[i].State == "done" {
			continue
		}
		s.change(func(st *SetupState) {
			st.Steps[i].State, st.Steps[i].Error, st.Steps[i].Need, st.Steps[i].Detail = "running", "", "", ""
		})
		detail, err := step.run(ctx)
		if err != nil {
			var ne *needError
			what := ""
			if errors.As(err, &ne) {
				what = ne.need
			}
			s.m.logf("error", "[Server] %s: %s failed: %v", s.req.Host, step.title, err)
			s.change(func(st *SetupState) {
				st.Steps[i].State, st.Steps[i].Error, st.Steps[i].Need = "failed", err.Error(), what
				st.Running, st.Failed = false, true
			})
			return err
		}
		s.change(func(st *SetupState) { st.Steps[i].State, st.Steps[i].Detail = "done", detail })
	}
	s.forgetSecrets()
	s.closeFirst()
	s.change(func(st *SetupState) { st.Running, st.Done, st.ServerID = false, true, s.record.ID })
	s.m.logf("info", "[Server] %s is ready (%s)", s.record.Name, s.record.Address())
	s.m.changed()
	return nil
}

func (s *Setup) Retry(ctx context.Context, req SetupRequest) error {
	s.mu.Lock()
	if s.state.Running {
		s.mu.Unlock()
		return errors.New("the wizard is busy already")
	}
	if req.Password != "" {
		s.req.Password = req.Password
	}
	if req.SudoPassword != "" {
		s.req.SudoPassword = req.SudoPassword
	}
	if req.KeyPassphrase != "" {
		s.req.KeyPassphrase = req.KeyPassphrase
	}
	if req.Method != "" {
		s.req.Method, s.req.KeyPath = req.Method, req.KeyPath
		if req.Method != "board" {
			s.req.UseKey = ""
		} else if req.UseKey != "" {
			s.req.UseKey = req.UseKey
		}
	}
	from := ""
	if f := strings.TrimSpace(req.Folder); f != s.req.Folder {
		if f != "" && (!folderExpression.MatchString(f) || strings.Contains(f, "..")) {
			s.mu.Unlock()
			return errors.New("use only letters, numbers, spaces and . _ - / in the folder name")
		}
		s.req.Folder, from = f, "system"
	}
	reset := false
	for i := range s.state.Steps {
		st := &s.state.Steps[i]
		reset = reset || st.ID == from
		if reset || st.State == "failed" {
			st.State, st.Error, st.Need = "waiting", "", ""
		}
	}
	s.mu.Unlock()
	return s.Run(ctx)
}

func (s *Setup) forgetSecrets() {
	s.mu.Lock()
	s.req.Password, s.req.SudoPassword, s.req.KeyPassphrase = "", "", ""
	s.mu.Unlock()
}

func (s *Setup) closeFirst() {
	if s.first != nil {
		_ = s.first.Close()
		s.first = nil
	}
	if s.keyed != nil {
		s.keyed.Close()
		s.keyed = nil
	}
}

func (s *Setup) Close(ctx context.Context) {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	for range 100 {
		if !s.State().Running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !s.State().Done && s.newKey && !s.existing && s.record.object == 0 {
		if k, err := s.record.sshKey(); err == nil {
			if s.first != nil {
				_ = removeKey(ctx, s.first, s.record.Key)
			}
			if err := s.record.board.DeleteDataObject(k.ID); err == nil {
				s.m.logf("info", "[Server] The unused SSH key of %s was taken off your espvault", s.req.Host)
			}
		}
	}
	s.forgetSecrets()
	s.closeFirst()
}

func (s *Setup) target() Target { return s.req.target() }

func (r SetupRequest) target() Target {
	return Target{Host: r.Host, Port: r.Port, Outside: r.Outside, OutsidePort: r.OutsidePort, User: r.User, HostKey: r.HostKey}
}

func (s *Setup) reach(ctx context.Context) (string, error) {
	line, _, err := Probe(ctx, s.req)
	if err != nil {
		return "", err
	}
	if line != s.req.HostKey {
		return "", need("fingerprint", "the server now shows another host key (%s) than the one you approved. Do not go on if you did not expect this", Fingerprint(line))
	}
	return Fingerprint(line), nil
}

func (s *Setup) firstAuth() ([]ssh.AuthMethod, error) {
	switch s.req.Method {
	case "", "password":
		if s.req.Password == "" {
			return nil, need("password", "type the password of %s on this server", s.req.User)
		}
		pw := s.req.Password
		return []ssh.AuthMethod{ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, questions []string, echo []bool) ([]string, error) {
			out := make([]string, len(questions))
			for i := range questions {
				if !echo[i] {
					out[i] = pw
				}
			}
			return out, nil
		})}, nil
	case "keyfile":
		data, err := os.ReadFile(s.req.KeyPath)
		if err != nil {
			return nil, need("password", "the key file could not be read: %v", err)
		}
		defer wipe(data)
		var signer ssh.Signer
		if s.req.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(s.req.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(data)
		}
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, need("passphrase", "this key file has a passphrase; type it")
		}
		if err != nil {
			return nil, need("passphrase", "the key file does not open: %v", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	case "board":
		if s.req.UseKey == "" {
			return nil, need("password", "choose the SSH key on your espvault")
		}
		board, err := s.m.active()
		if err != nil {
			return nil, err
		}
		line, err := chosenKey(board, s.req.UseKey)
		if err != nil {
			return nil, err
		}
		s.req.UseKey = line
		signer, err := Record{Name: s.req.Host, Key: line, board: board}.signer()
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return nil, errors.New("choose how to sign in")
}

func (s *Setup) known() (Record, bool) {
	list, err := s.m.Records.List()
	if err != nil {
		return Record{}, false
	}
	for _, r := range list {
		if r.HostKey == s.req.HostKey && r.User == s.req.User {
			return r, true
		}
	}
	for _, r := range list {
		if r.User == s.req.User && slices.ContainsFunc(s.target().routes(), func(t Target) bool { return r.has(t.at()) }) {
			return r, true
		}
	}
	return Record{}, false
}

func (s *Setup) login(ctx context.Context) (string, error) {
	if s.first != nil {
		_ = s.first.Close()
		s.first = nil
	}
	if r, ok := s.known(); ok && s.req.Password == "" && s.req.KeyPath == "" {
		if signer, err := r.signer(); err == nil {
			if client, err := dial(ctx, s.target(), []ssh.AuthMethod{ssh.PublicKeys(signer)}); err == nil {
				s.first = client
				watch(client, func() {})
				return "with the key that is on your espvault already", nil
			}
		}
	}
	auth, err := s.firstAuth()
	if err != nil {
		return "", err
	}
	client, err := dial(ctx, s.target(), auth)
	if errors.Is(err, ErrAuth) {
		if s.req.Method == "" || s.req.Method == "password" {
			return "", need("password", "the server refused this user name or password. Some servers do not let %s sign in with a password: use an existing key then", s.req.User)
		}
		return "", need("password", "the server refused this key for %s", s.req.User)
	}
	if err != nil {
		return "", err
	}
	s.first = client
	watch(client, func() {})
	return "as " + s.req.User, nil
}

func (s *Setup) run(ctx context.Context, command string) (string, error) {
	client, err := s.shell(ctx)
	if err != nil {
		return "", err
	}
	return runOn(ctx, client, "sh -c "+Quote(command), nil)
}

func (s *Setup) shell(ctx context.Context) (*ssh.Client, error) {
	if s.keyed != nil {
		return s.keyed.Client(ctx)
	}
	if s.first == nil {
		return nil, errors.New("sign in first")
	}
	return s.first, nil
}

const lookScript = `. /etc/os-release 2>/dev/null
echo "kernel $(uname -s)"
echo "id $ID"
echo "like $ID_LIKE"
echo "name $PRETTY_NAME"
echo "uid $(id -u)"
echo "home $HOME"
PATH=$PATH:/usr/sbin:/sbin:/usr/local/bin
for m in apt-get dnf yum pacman apk zypper; do command -v $m >/dev/null 2>&1 && { echo "manager $m"; break; }; done
if command -v sudo >/dev/null 2>&1; then if sudo -n true >/dev/null 2>&1; then echo "sudo free"; else echo "sudo asks"; fi; fi`

func (s *Setup) lookAt(ctx context.Context) (string, error) {
	out, err := s.run(ctx, lookScript)
	if err != nil {
		return "", fmt.Errorf("the server does not run commands for %s: %w", s.req.User, err)
	}
	sys := system{}
	kernel := ""
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		switch k {
		case "kernel":
			kernel = v
		case "id":
			sys.id = v
		case "like":
			sys.like = v
		case "name":
			sys.name = v
		case "uid":
			sys.root = v == "0"
		case "home":
			sys.home = v
		case "manager":
			sys.manager = v
		case "sudo":
			sys.sudo, sys.sudoAsks = true, v == "asks"
		}
	}
	if kernel != "Linux" {
		return "", fmt.Errorf("this is %s; espcrypt needs a Linux server", kernel)
	}
	if !path.IsAbs(sys.home) {
		return "", errors.New("this user has no home folder on the server")
	}
	s.sys = sys
	folder := s.req.Folder
	switch {
	case folder == "" || folder == "~":
		folder = path.Join(sys.home, DefaultFolder)
	case strings.HasPrefix(folder, "~/"):
		folder = path.Join(sys.home, folder[2:])
	case !path.IsAbs(folder):
		folder = path.Join(sys.home, folder)
	}
	folder = path.Clean(folder)
	if folder == "/" || folder == sys.home || strings.HasPrefix(folder, "/tmp/") || folder == "/tmp" {
		folder = path.Join(folder, DefaultFolder)
	}
	if err := s.claim(ctx, folder); err != nil {
		return "", err
	}
	who := "administrator"
	switch {
	case sys.root:
	case sys.sudoAsks:
		who = "sudo with a password"
	case sys.sudo:
		who = "sudo"
	default:
		who = "no sudo"
	}
	name := sys.name
	if name == "" {
		name = "Linux"
	}
	return name + " · " + who, nil
}

type marker struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	ID      string `json:"id"`
	Mark    string `json:"mark"`
}

func markerPath(folder string) string { return path.Join(folder, ".espcrypt", "server.json") }

func (s *Setup) readMarker(ctx context.Context, folder string) (*marker, error) {
	out, err := s.run(ctx, "cat "+Quote(markerPath(folder))+" 2>/dev/null || true")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(out) == "" {
		return nil, nil
	}
	var m marker
	if json.Unmarshal([]byte(out), &m) != nil || m.Format != "espcrypt-server" {
		return nil, fmt.Errorf("the file %s is damaged", markerPath(folder))
	}
	return &m, nil
}

func (s *Setup) claim(ctx context.Context, folder string) error {
	list, err := s.m.Records.List()
	if err != nil {
		return err
	}
	mark, err := s.readMarker(ctx, folder)
	if err != nil {
		return err
	}
	keep := s.record
	pick := func(r Record) {
		s.record, s.existing = r, true
		s.record.User, s.record.HostKey, s.record.Name = s.req.User, s.req.HostKey, s.req.Name
		if s.req.Outside == "" {
			s.record.meet(Address{s.req.Host, s.req.Port})
		} else {
			s.record.Host, s.record.Port, s.record.Outside, s.record.OutsidePort = s.req.Host, s.req.Port, s.req.Outside, s.req.OutsidePort
		}
		s.record.Folder = folder
	}
	if mark != nil {
		for _, r := range list {
			if r.ID == mark.ID {
				if r.mark() != mark.Mark {
					return need("folder", "the folder %s belongs to another key than the one on your espvault. Choose another folder", folder)
				}
				pick(r)
				return nil
			}
		}
		return need("folder", "the folder %s was made with another espvault, and only that one opens what is in it. Connect that espvault, or choose another folder", folder)
	}
	if r, ok := s.known(); ok {
		if r.Folder != folder {
			old, err := s.readMarker(ctx, r.Folder)
			if err != nil {
				return err
			}
			if old != nil && old.ID == r.ID {
				if s.req.Folder == "" {
					pick(r)
					s.record.Folder = r.Folder
					return nil
				}
				return need("folder", "this server is on your espvault already, with the folder %s. Leave the folder empty to use that one", r.Folder)
			}
		}
		pick(r)
		return nil
	}
	if keep.ID != "" && !s.existing {
		s.record.Folder = folder
		return nil
	}
	board, err := s.m.active()
	if err != nil {
		return err
	}
	secret := make([]byte, secretSize)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	if extra, err := board.NewKeyfileBytes(secretSize); err == nil {
		for i := range min(len(extra), len(secret)) {
			secret[i] ^= extra[i]
		}
		wipe(extra)
	}
	s.record = Record{ID: newID(), Name: s.req.Name, Host: s.req.Host, Port: s.req.Port, Outside: s.req.Outside, OutsidePort: s.req.OutsidePort, User: s.req.User, Folder: folder, HostKey: s.req.HostKey,
		Secret: base64.StdEncoding.EncodeToString(secret), board: board}
	wipe(secret)
	s.existing = false
	return nil
}

func (s *Setup) makeKey(ctx context.Context) (string, error) {
	if s.record.Key != "" {
		if _, err := s.record.sshKey(); err == nil {
			return "uses the key that is there already", nil
		}
		s.record.Key = ""
	}
	if s.req.UseKey != "" {
		line, err := chosenKey(s.record.board, s.req.UseKey)
		if err != nil {
			return "", err
		}
		s.record.Key = line
		if _, err := s.record.sshKey(); err != nil {
			s.record.Key = ""
			return "", err
		}
		return "uses the SSH key you chose", nil
	}
	s.detail("Your espvault makes the key; its private part never leaves it")
	label := cleanLabel(s.record.title())
	k, err := s.record.board.NewSSHKey(label, espcrypt.AlgEd25519, 0)
	if err != nil && strings.Contains(err.Error(), "only ECDSA P-256") {
		k, err = s.record.board.NewSSHKey(label, espcrypt.AlgP256, 0)
	}
	if err != nil {
		return "", fmt.Errorf("your espvault could not make the key: %w", err)
	}
	pub, err := ssh.NewPublicKey(k.Public)
	if err != nil {
		return "", err
	}
	s.record.Key, s.newKey = keyLine(pub), true
	return k.Type() + " · " + ssh.FingerprintSHA256(pub), nil
}

const addKeyScript = `umask 077
K=$HOME/.ssh/authorized_keys
mkdir -p "$HOME/.ssh" || exit 1
[ -L "$K" ] && K=$(readlink -f "$K")
[ -e "$K" ] || : > "$K"
if grep -qF -- "$1" "$K"; then echo already; else
  if [ -s "$K" ] && [ "$(tail -c 1 "$K" | od -An -tx1 | tr -d ' ')" != 0a ]; then echo >> "$K"; fi
  echo "$1 $2" >> "$K" || exit 1
fi
chmod go-w "$HOME" "$HOME/.ssh" "$K" 2>/dev/null
command -v restorecon >/dev/null 2>&1 && restorecon -R "$HOME/.ssh" >/dev/null 2>&1
grep -qF -- "$1" "$K"`

const dropKeyScript = `K=$HOME/.ssh/authorized_keys
[ -L "$K" ] && K=$(readlink -f "$K")
[ -f "$K" ] || exit 0
cp -p "$K" "$K.espcrypt" || exit 1
grep -vF -- "$1" "$K" > "$K.espcrypt"
[ $? -le 1 ] || exit 1
mv -f "$K.espcrypt" "$K"`

func withArgs(script string, args ...string) string {
	out := "sh -c " + Quote(script) + " sh"
	for _, a := range args {
		out += " " + Quote(a)
	}
	return out
}

func removeKey(ctx context.Context, client *ssh.Client, line string) error {
	_, err := runOn(ctx, client, withArgs(dropKeyScript, line), nil)
	return err
}

func (s *Setup) installKey(ctx context.Context) (string, error) {
	client, err := s.shell(ctx)
	if err != nil {
		return "", err
	}
	comment := strings.ReplaceAll(cleanComment(s.record.Name), " ", "-") + "@espcrypt"
	if _, err := runOn(ctx, client, withArgs(addKeyScript, s.record.Key, comment), nil); err != nil {
		return "", fmt.Errorf("the key could not be added to ~/.ssh/authorized_keys: %w", err)
	}
	return "in ~/.ssh/authorized_keys", nil
}

func cleanComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return -1
	}, s)
}

func (s *Setup) keyLogin(ctx context.Context) (string, error) {
	conn := newConn(s.target(), s.record.Folder, s.record.keyAuth)
	if _, err := conn.Client(ctx); err != nil {
		conn.Close()
		if errors.Is(err, ErrAuth) {
			return "", errors.New("the server does not accept the new key. Its SSH settings (sshd_config) may turn off PubkeyAuthentication or use another AuthorizedKeysFile")
		}
		return "", err
	}
	if s.first != nil {
		_ = s.first.Close()
		s.first = nil
	}
	if s.keyed != nil {
		s.keyed.Close()
	}
	s.keyed = conn
	return "the password is no longer needed for signing in", nil
}

func (r Record) keyAuth() ([]ssh.AuthMethod, error) {
	signer, err := r.signer()
	if err != nil {
		return nil, err
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
}

func (s *Setup) asRoot(ctx context.Context, script string) (string, error) {
	client, err := s.shell(ctx)
	if err != nil {
		return "", err
	}
	script = "PATH=$PATH:/usr/sbin:/sbin; export PATH LC_ALL=C; " + script
	if s.sys.root {
		return runOn(ctx, client, "sh -c "+Quote(script), nil)
	}
	if !s.sys.sudo {
		return "", need("root", "%s may not install programs on this server: there is no sudo. Sign in as root, or install these yourself: qemu-nbd (package qemu-utils or qemu-img), flock (util-linux) and an SFTP server", s.req.User)
	}
	if !s.sys.sudoAsks {
		return runOn(ctx, client, "sudo -n sh -c "+Quote(script), nil)
	}
	password := s.req.SudoPassword
	if password == "" {
		password = s.req.Password
	}
	if password == "" {
		return "", need("sudo", "sudo on this server asks for a password; type it")
	}
	in := func() io.Reader { return strings.NewReader(password + "\n") }
	if !s.sudoOK {
		if _, err := runOn(ctx, client, "sudo -k -S -p '' true", in()); err != nil {
			s.req.SudoPassword = ""
			return "", need("sudo", "sudo on this server did not accept the password, or %s may not use sudo", s.req.User)
		}
		s.sudoOK = true
	}
	return runOn(ctx, client, "sudo -S -p '' sh -c "+Quote(script), in())
}

type tools struct{ nbd, flock, sftp bool }

func (s *Setup) missing(ctx context.Context) (tools, error) {
	var t tools
	out, err := s.run(ctx, `PATH=$PATH:/usr/local/bin:/usr/sbin:/sbin; for t in qemu-nbd flock; do command -v $t >/dev/null 2>&1 && echo "$t"; done; true`)
	if err != nil {
		return t, err
	}
	t.nbd, t.flock = !strings.Contains(out, "qemu-nbd"), !strings.Contains(out, "flock")
	if _, err := s.keyed.SFTP(ctx); err != nil {
		if s.keyed.Connected() {
			t.sftp = true
		} else {
			return t, err
		}
	}
	return t, nil
}

var packageNames = map[string]map[string][]string{
	"apt-get": {"nbd": {"qemu-utils"}, "flock": {"util-linux"}, "sftp": {"openssh-sftp-server"}},
	"dnf":     {"nbd": {"qemu-img"}, "flock": {"util-linux"}, "sftp": {"openssh-server"}},
	"yum":     {"nbd": {"qemu-img"}, "flock": {"util-linux"}, "sftp": {"openssh-server"}},
	"pacman":  {"nbd": {"qemu-img", "qemu-base"}, "flock": {"util-linux"}, "sftp": {"openssh"}},
	"apk":     {"nbd": {"qemu-img"}, "flock": {"flock", "util-linux"}, "sftp": {"openssh-sftp-server"}},
	"zypper":  {"nbd": {"qemu-img", "qemu-tools"}, "flock": {"util-linux"}, "sftp": {"openssh-server", "openssh"}},
}

func installScript(manager, names string) string {
	switch manager {
	case "apt-get":
		return "export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update -q; apt-get -o DPkg::Lock::Timeout=300 install -y -q --no-install-recommends " + names
	case "dnf", "yum":
		return manager + " install -y " + names
	case "pacman":
		return "pacman -S --noconfirm --needed " + names + " || pacman -Sy --noconfirm --needed " + names
	case "apk":
		return "apk add " + names + " || { apk update; apk add " + names + "; }"
	case "zypper":
		return "zypper --non-interactive install --no-recommends " + names
	}
	return ""
}

func (s *Setup) packages(ctx context.Context) (string, error) {
	t, err := s.missing(ctx)
	if err != nil {
		return "", err
	}
	if !t.nbd && !t.flock && !t.sftp {
		return "everything is there already", nil
	}
	var done []string
	for _, want := range []struct {
		on        bool
		key, name string
		gone      func(tools) bool
	}{{t.nbd, "nbd", "qemu-nbd", func(t tools) bool { return t.nbd }}, {t.flock, "flock", "flock", func(t tools) bool { return t.flock }}, {t.sftp, "sftp", "the SFTP server", func(t tools) bool { return t.sftp }}} {
		if !want.on {
			continue
		}
		options := packageNames[s.sys.manager][want.key]
		if len(options) == 0 {
			return "", fmt.Errorf("espcrypt does not know how to install programs on %s. Install %s yourself and try again", s.sys.name, want.name)
		}
		var last error
		ok := false
		for _, names := range options {
			s.detail("Installing " + names + " with " + strings.TrimSuffix(s.sys.manager, "-get"))
			_, err := s.asRoot(ctx, installScript(s.sys.manager, names))
			var ne *needError
			if errors.As(err, &ne) || ctx.Err() != nil {
				return "", err
			}
			now, merr := s.missing(ctx)
			if merr != nil {
				return "", merr
			}
			if ok = !want.gone(now); ok {
				done = append(done, names)
				break
			}
			last = err
		}
		if !ok && want.key == "sftp" {
			s.detail("Turning on SFTP in the SSH server")
			_, last = s.asRoot(ctx, enableSFTP)
			s.keyed.Drop()
			time.Sleep(time.Second)
			if now, err := s.missing(ctx); err == nil && !now.sftp {
				ok, done = true, append(done, "SFTP in sshd_config")
			}
		}
		if !ok {
			if last == nil {
				last = errors.New("the package is installed, but the program is still missing")
			}
			return "", fmt.Errorf("installing %s failed: %w", want.name, last)
		}
	}
	return "installed " + strings.Join(done, ", "), nil
}

var errNoForward = errors.New("the SSH server does not forward the disk connection")

func allowForwarding(user string) string {
	return `U=` + Quote(user) + `
C=/etc/ssh/sshd_config
D=/etc/ssh/sshd_config.d
F=$D/espcrypt.conf
grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' "$C" || exit 1
mkdir -p "$D"
printf 'Match User %s\n\tAllowTcpForwarding local\n\tAllowStreamLocalForwarding local\n\tDisableForwarding no\n' "$U" > "$F.new" && mv -f "$F.new" "$F" && chmod 644 "$F"
if ! sshd -t; then rm -f "$F"; exit 1; fi
sshd -T -C "user=$U,host=espcrypt,addr=127.0.0.1" | grep -Eiq '^(allowtcpforwarding (no|remote)|allowstreamlocalforwarding (no|remote)|disableforwarding yes)' && { rm -f "$F"; exit 1; }
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload
echo changed`
}

const enableSFTP = `C=/etc/ssh/sshd_config
[ -f "$C" ] || exit 1
grep -Eiq '^[[:space:]]*Subsystem[[:space:]]+sftp' "$C" /etc/ssh/sshd_config.d/*.conf 2>/dev/null && exit 1
cp -p "$C" "$C.espcrypt" && { echo 'Subsystem sftp internal-sftp'; cat "$C.espcrypt"; } > "$C"
if ! sshd -t; then mv -f "$C.espcrypt" "$C"; exit 1; fi
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload`

func (s *Setup) folder(ctx context.Context) (string, error) {
	folder := s.record.Folder
	mark, err := s.readMarker(ctx, folder)
	if err != nil {
		return "", err
	}
	if mark == nil {
		out, err := s.run(ctx, "[ -d "+Quote(folder)+" ] && [ -n \"$(ls -A "+Quote(folder)+" 2>/dev/null | grep -vx "+backupDir+")\" ] && [ ! -d "+Quote(path.Join(folder, ".espcrypt"))+" ] && echo full; true")
		if err != nil {
			return "", err
		}
		if strings.Contains(out, "full") {
			folder = path.Join(folder, DefaultFolder)
			if other, err := s.readMarker(ctx, folder); err != nil {
				return "", err
			} else if other != nil && other.ID != s.record.ID {
				return "", need("folder", "the folder %s was made with another espvault. Choose another folder", folder)
			}
		}
	}
	try := "mkdir -p " + Quote(folder) + " && chmod 700 " + Quote(folder) + " && [ -w " + Quote(folder) + " ]"
	if _, err := s.run(ctx, try); err != nil {
		if s.sys.root {
			return "", fmt.Errorf("the folder %s could not be made: %w", folder, err)
		}
		s.detail("Making the folder with sudo")
		if _, err := s.asRoot(ctx, "mkdir -p "+Quote(folder)+" && chown "+Quote(s.req.User)+" "+Quote(folder)+" && chmod 700 "+Quote(folder)); err != nil {
			return "", fmt.Errorf("the folder %s could not be made: %w", folder, err)
		}
		if _, err := s.run(ctx, "[ -w "+Quote(folder)+" ]"); err != nil {
			return "", need("folder", "%s may not write in %s. Choose another folder", s.req.User, folder)
		}
	}
	s.record.Folder = folder
	s.keyed.folder = folder
	if err := s.keyed.installHelper(ctx); err != nil {
		return "", err
	}
	free := ""
	if out, err := s.keyed.Helper(ctx, "check"); err != nil {
		return "", err
	} else if b, _ := parseFree(out); b > 0 {
		free = fmt.Sprintf(" · %d GB free", b>>30)
	}
	return folder + free, nil
}

func (s *Setup) save(ctx context.Context) (string, error) {
	r := s.record
	same := false
	if list, err := s.m.Records.List(); err == nil {
		for _, have := range list {
			if have.ID == r.ID && have.Host == r.Host && have.Port == r.Port && have.Outside == r.Outside && have.OutsidePort == r.OutsidePort && have.User == r.User && have.Folder == r.Folder && have.HostKey == r.HostKey && have.Key == r.Key && have.Name == r.Name {
				same = true
			}
		}
	}
	if !same {
		if err := s.m.Records.save(&s.record); err != nil {
			return "", err
		}
		s.m.forget(s.record.ID)
	}
	files, err := s.keyed.SFTP(ctx)
	if err != nil {
		return "", err
	}
	data, _ := json.Marshal(marker{Format: "espcrypt-server", Version: 1, ID: s.record.ID, Mark: s.record.mark()})
	if err := writeFile(files, s.record.Path(".espcrypt", "tmp", randomToken(8)), markerPath(s.record.Folder), data, 0o600); err != nil {
		return "", err
	}
	if same {
		return "it was there already", nil
	}
	return "address, key, host key and folder", nil
}

func (s *Setup) test(ctx context.Context) (string, error) {
	speed, err := s.m.measure(ctx, s.record, s.keyed, s.detail)
	if errors.Is(err, errNoForward) {
		s.detail("Allowing the disk connection for " + s.req.User + " in the SSH server")
		out, ferr := s.asRoot(ctx, allowForwarding(s.req.User))
		var ne *needError
		if errors.As(ferr, &ne) {
			return "", ferr
		}
		if ferr != nil || !strings.Contains(out, "changed") {
			return "", err
		}
		s.keyed.Drop()
		time.Sleep(time.Second)
		speed, err = s.m.measure(ctx, s.record, s.keyed, s.detail)
	}
	if err != nil {
		return "", err
	}
	s.change(func(st *SetupState) { st.Speed = &speed })
	return fmt.Sprintf("files %.0f MB/s up, %.0f MB/s down · disks %.0f MB/s, answer in %.1f ms", speed.Upload, speed.Download, speed.DiskRead, speed.Latency), nil
}

const (
	speedFile  = 64 << 20
	speedLimit = 6 * time.Second
)

func rate(bytes int64, since time.Time) float64 {
	return float64(bytes) / 1e6 / max(time.Since(since).Seconds(), 1e-6)
}

type untilReader struct {
	r    io.Reader
	till time.Time
}

func (u untilReader) Read(p []byte) (int, error) {
	if time.Now().After(u.till) {
		return 0, io.EOF
	}
	return u.r.Read(p)
}

func (m *Manager) measure(ctx context.Context, r Record, conn *Conn, say func(string)) (Speed, error) {
	var sp Speed
	files, err := conn.SFTP(ctx)
	if err != nil {
		return sp, err
	}
	say("Writing and reading a test file")
	name := r.Path(".espcrypt", "tmp", randomToken(8))
	defer func() { _ = files.Remove(name) }()
	f, err := files.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return sp, fmt.Errorf("a test file could not be written: %w", err)
	}
	block := make([]byte, 1<<20)
	_, _ = rand.Read(block)
	start := time.Now()
	n, err := f.ReadFromWithConcurrency(untilReader{r: io.LimitReader(&repeat{block: block}, speedFile), till: start.Add(speedLimit)}, 64)
	if err != nil {
		f.Close()
		return sp, fmt.Errorf("a test file could not be written: %w", err)
	}
	sp.Upload = rate(n, start)
	start = time.Now()
	check := &same{want: block}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return sp, err
	}
	got, err := f.WriteTo(check)
	f.Close()
	if err != nil || got != n || check.wrong {
		return sp, fmt.Errorf("the test file did not come back the same (%d of %d bytes, %v)", got, n, err)
	}
	sp.Download = rate(n, start)
	say("Opening a test disk through SSH")
	id := newID()
	if err := m.MakeImage(ctx, conn, Machines, id, "disk", speedFile); err != nil {
		return sp, err
	}
	session := NewSession()
	defer func() { _, _ = conn.Helper(context.WithoutCancel(ctx), "drop", Machines, id, session) }()
	lease, err := m.Acquire(ctx, r, conn, Machines, id, session, "", false)
	if err != nil {
		return sp, err
	}
	disks, err := lease.Serve(ctx)
	if err != nil {
		return sp, err
	}
	if len(disks) != 1 {
		return sp, errors.New("the server did not open the test disk")
	}
	pipe, err := conn.Dial(ctx, disks[0].Socket)
	if err != nil {
		return sp, fmt.Errorf("%w (%v). In /etc/ssh/sshd_config, AllowTcpForwarding and AllowStreamLocalForwarding must be yes or local and DisableForwarding must be no; then restart the SSH server", errNoForward, err)
	}
	disk, err := openNBD(pipe, session)
	if err != nil {
		_ = pipe.Close()
		return sp, err
	}
	defer disk.Close()
	probe := make([]byte, 4096)
	_, _ = rand.Read(probe)
	if _, err := disk.WriteAt(probe, 1<<20); err != nil {
		return sp, err
	}
	if err := disk.Flush(); err != nil {
		return sp, err
	}
	back := make([]byte, 4096)
	start = time.Now()
	rounds := 0
	for ; rounds < 200 && time.Since(start) < 2*time.Second; rounds++ {
		if _, err := disk.ReadAt(back, 1<<20); err != nil {
			return sp, err
		}
	}
	sp.Latency = time.Since(start).Seconds() * 1000 / float64(rounds)
	if !bytes.Equal(probe, back) {
		return sp, errors.New("the test disk did not give back what was written")
	}
	count := 256
	if sp.Upload < 20 {
		count = 32
	}
	start = time.Now()
	if err := disk.stream(nbdWrite, 256<<10, count, 16); err != nil {
		return sp, err
	}
	if err := disk.Flush(); err != nil {
		return sp, err
	}
	sp.DiskWrite = rate(int64(count)*256<<10, start)
	start = time.Now()
	if err := disk.stream(nbdRead, 256<<10, count, 16); err != nil {
		return sp, err
	}
	sp.DiskRead = rate(int64(count)*256<<10, start)
	return sp, nil
}

type repeat struct {
	block []byte
	at    int
}

func (r *repeat) Read(p []byte) (int, error) {
	n := copy(p, r.block[r.at:])
	r.at = (r.at + n) % len(r.block)
	return n, nil
}

type same struct {
	want  []byte
	at    int
	wrong bool
}

func (s *same) Write(p []byte) (int, error) {
	for i := 0; i < len(p); {
		n := min(len(p)-i, len(s.want)-s.at)
		if !bytes.Equal(p[i:i+n], s.want[s.at:s.at+n]) {
			s.wrong = true
		}
		i += n
		s.at = (s.at + n) % len(s.want)
	}
	return len(p), nil
}

func chosenKey(b Board, want string) (string, error) {
	if _, err := parseKey(want); err == nil {
		return want, nil
	}
	keys, err := b.ListSSHKeys()
	if err != nil {
		return "", err
	}
	for _, k := range keys {
		if k.Label == want {
			pub, err := ssh.NewPublicKey(k.Public)
			if err != nil {
				return "", err
			}
			return keyLine(pub), nil
		}
	}
	return "", need("password", "the SSH key %q is not on your espvault; choose another one", want)
}
