package vmachine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/server"
)

// How SSH is set up inside a Linux machine.
const (
	SSHOff      = "off"
	SSHPassword = "password"
	SSHOpen     = "open" // no password at all, only from this computer
	SSHKeyOnly  = "key"
)

//go:embed ssh.sh
var sshSetupScript string

var (
	publicKeyRe = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]{40,}$`)
	guestUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}\$?$`)
	resultRe    = regexp.MustCompile(`(?m)^espcrypt-(ok|error): (.{1,300})$`)
)

type SSHSetup struct {
	Mode     string `json:"mode"`
	User     string `json:"user"`     // empty: the first normal user
	Password string `json:"password"` // only for SSHPassword; empty keeps the one it has
	Key      string `json:"key"`      // the public key, only for SSHKeyOnly
	// Signers can sign in for the setup itself and prove that the key works.
	Signers []ssh.Signer `json:"-"`
}

// SSHResult tells that SSH works, or which command to run in the machine first.
type SSHResult struct {
	Done    bool   `json:"done"`
	User    string `json:"user"`
	Command string `json:"command"`
}

// KeyPrefix starts the name of a key that was made for a machine.
const KeyPrefix = "VM "

// KeyName is what the key for a machine is called on the espvault.
func KeyName(machine string) string {
	name := KeyPrefix + strings.TrimSpace(machine)
	if r := []rune(name); len(r) > 40 {
		name = string(r[:40])
	}
	return name
}

// PublicKey is an authorized_keys line without its comment.
func PublicKey(line string) string {
	f := strings.Fields(line)
	if len(f) < 2 || len(f[1]) > 1400 || !publicKeyRe.MatchString(f[0]+" "+f[1]) {
		return ""
	}
	return f[0] + " " + f[1]
}

func (s *SSHSetup) clean() error {
	s.User = strings.TrimSpace(s.User)
	if s.User != "" && !guestUserRe.MatchString(s.User) {
		return errors.New("this is not a user name of a Linux system")
	}
	switch s.Mode {
	case SSHKeyOnly:
		if s.Key = PublicKey(s.Key); s.Key == "" {
			return errors.New("the SSH key is not valid")
		}
	case SSHPassword:
		if strings.ContainsAny(s.Password, "\r\n\x00") {
			return errors.New("this password has characters that cannot be used")
		}
	case SSHOff, SSHOpen:
	default:
		return errors.New("choose how to sign in with SSH")
	}
	return nil
}

func (r *Request) cleanSSH() error {
	if r.SSH == "" {
		r.SSH = SSHPassword
	}
	if r.User == "" || !guestUserRe.MatchString(r.User) {
		return errors.New("choose a user name of small letters and digits for the new system")
	}
	if r.SSH == SSHOpen {
		r.Password = ""
	} else if r.Password == "" {
		return errors.New("choose a password for the new system")
	}
	s := SSHSetup{Mode: r.SSH, User: r.User, Key: r.SSHKey}
	err := s.clean()
	if r.SSHKey = ""; s.Mode == SSHKeyOnly {
		r.SSHKey = s.Key
	}
	return err
}

// sshScript sets SSH up when it runs as root in a machine. With report it also
// sends its answer to that address.
func sshScript(s SSHSetup, report string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	asked := ""
	if s.User != "" {
		asked = "1"
	}
	pw := ""
	if s.Mode == SSHPassword && s.Password != "" {
		pw = base64.StdEncoding.EncodeToString([]byte(s.Password))
	}
	for _, v := range [][2]string{{"MODE", s.Mode}, {"U", s.User}, {"ASKED", asked}, {"KEY", s.Key}, {"PW", pw}} {
		b.WriteString(v[0] + "=" + shellQuote(v[1]) + "\n")
	}
	body := strings.ReplaceAll(sshSetupScript, "\r\n", "\n")
	if report == "" {
		return b.String() + body
	}
	b.WriteString("main() {\n" + body + "}\n")
	b.WriteString("echo 'espcrypt is setting up SSH...'\nOUT=$( (main) 2>/dev/null)\necho \"$OUT\"\n")
	b.WriteString("curl -fsS --data-binary \"$OUT\" " + shellQuote(report) + " >/dev/null 2>&1 || wget -qO- --post-data=\"$OUT\" " + shellQuote(report) + " >/dev/null 2>&1\n")
	return b.String()
}

func scriptResult(out string) (string, error) {
	m := resultRe.FindStringSubmatch(strings.ReplaceAll(out, "\r", ""))
	switch {
	case m == nil:
		return "", errors.New("the machine did not finish setting up SSH")
	case m[1] == "error":
		return "", errors.New(controlRe.ReplaceAllString(m[2], " "))
	}
	if user := strings.TrimSpace(m[2]); guestUserRe.MatchString(user) {
		return user, nil
	}
	return "", errors.New("the machine gave a strange answer")
}

// ---- three ways into a machine ----

var errNoWayIn = errors.New("no way into the machine")

// throughAgent uses the guest agent, when the machine has one that allows it.
func throughAgent(ctx context.Context, path, script string) (string, error) {
	if path == "" {
		return "", errNoWayIn
	}
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return "", errNoWayIn
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	// The machine is not trusted: its answers are limited in size.
	in := bufio.NewReaderSize(c, 1<<20)
	ask := func(command string, arguments, into any, wait time.Duration) error {
		q := map[string]any{"execute": command}
		if arguments != nil {
			q["arguments"] = arguments
		}
		line, _ := json.Marshal(q)
		_ = c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write(append(line, '\n')); err != nil {
			return err
		}
		data, err := in.ReadSlice('\n')
		if err != nil {
			return err
		}
		var a struct {
			Return json.RawMessage `json:"return"`
			Error  json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal(bytes.TrimLeft(data, "\xff"), &a); err != nil {
			return err
		}
		if a.Error != nil || a.Return == nil {
			return errNoWayIn
		}
		return json.Unmarshal(a.Return, into)
	}
	// Skip what an earlier conversation left behind.
	var number [4]byte
	_, _ = rand.Read(number[:])
	id := int64(number[0])<<16 | int64(number[1])<<8 | int64(number[2])
	var got int64
	err = ask("guest-sync", map[string]any{"id": id}, &got, 3*time.Second)
	for i := 0; err == nil && got != id; i++ {
		data, rerr := in.ReadSlice('\n')
		if rerr != nil || i > 20 {
			return "", errNoWayIn
		}
		var a struct {
			Return json.Number `json:"return"`
		}
		_ = json.Unmarshal(data, &a)
		got, _ = a.Return.Int64()
	}
	if err != nil {
		return "", errNoWayIn
	}
	var run struct {
		PID int `json:"pid"`
	}
	if ask("guest-exec", map[string]any{"path": "/bin/sh", "input-data": base64.StdEncoding.EncodeToString([]byte(script)), "capture-output": true}, &run, 10*time.Second) != nil {
		return "", errNoWayIn
	}
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(700 * time.Millisecond):
		}
		var st struct {
			Exited bool   `json:"exited"`
			Out    string `json:"out-data"`
		}
		if err := ask("guest-exec-status", map[string]any{"pid": run.PID}, &st, 20*time.Second); err != nil {
			return "", errors.New("the machine stopped answering while SSH was set up")
		}
		if st.Exited {
			out, _ := base64.StdEncoding.DecodeString(st.Out)
			return string(out), nil
		}
	}
}

func signIn(ctx context.Context, port int, user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	// The other end is a port of this computer that leads into the machine.
	conn, chans, reqs, err := ssh.NewClientConn(c, "machine", &ssh.ClientConfig{User: user, Auth: auth, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return ssh.NewClient(conn, chans, reqs), nil
}

func throughSSH(ctx context.Context, vm VM, signers []ssh.Signer, script string) (string, error) {
	if vm.SSHPort == 0 || vm.User == "" {
		return "", errNoWayIn
	}
	var auth []ssh.AuthMethod
	if len(signers) > 0 && vm.SSH == SSHKeyOnly {
		auth = append(auth, ssh.PublicKeys(signers...))
	}
	if vm.Password != "" && vm.SSH != SSHKeyOnly && vm.SSH != SSHOpen {
		auth = append(auth, ssh.Password(vm.Password))
	}
	c, err := signIn(ctx, vm.SSHPort, vm.User, auth...)
	if err != nil {
		return "", errNoWayIn
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	run := func(command, input string) (string, error) {
		s, err := c.NewSession()
		if err != nil {
			return "", err
		}
		defer s.Close()
		s.Stdin = strings.NewReader(input)
		out, err := s.Output(command)
		return string(out), err
	}
	if _, err := run("sudo -n true", ""); err == nil {
		out, _ := run("sudo -n sh", script)
		return out, nil
	}
	if vm.Password != "" {
		if _, err := run("sudo -S -p '' true", vm.Password+"\n"); err == nil {
			out, _ := run("sudo -S -p '' sh", vm.Password+"\n"+script)
			return out, nil
		}
	}
	return "", errNoWayIn
}

// byHand offers the script to the machine for as long as ctx lives. The command
// has an address that cannot be guessed; only its first answer counts.
func byHand(ctx context.Context, s SSHSetup) (command string, answer <-chan string, err error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	key := make([]byte, 10)
	if _, err := rand.Read(key); err != nil {
		_ = l.Close()
		return "", nil, err
	}
	path := "/" + hex.EncodeToString(key)
	base := fmt.Sprintf("http://10.0.2.2:%d%s", l.Addr().(*net.TCPAddr).Port, path)
	got := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, sshScript(s, base)) })
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, q *http.Request) {
		data, _ := io.ReadAll(io.LimitReader(q.Body, 4096))
		select {
		case got <- string(data):
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(l) }()
	context.AfterFunc(ctx, func() { _ = srv.Close() })
	return fmt.Sprintf("(curl -fsS %s || wget -qO- %s) | sudo sh", base, base), got, nil
}

// prove signs in the way the user will.
func (s SSHSetup) prove(ctx context.Context, port int, user string) error {
	var auth []ssh.AuthMethod
	switch s.Mode {
	case SSHKeyOnly:
		if len(s.Signers) == 0 {
			return nil
		}
		auth = append(auth, ssh.PublicKeys(s.Signers...))
	case SSHPassword:
		if s.Password == "" {
			return nil
		}
		auth = append(auth, ssh.Password(s.Password))
	}
	var err error
	for i := 0; i < 8; i++ {
		var c *ssh.Client
		if c, err = signIn(ctx, port, user, auth...); err == nil {
			_ = c.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("SSH is set up, but signing in does not work yet: %w", err)
}

// setupSSH sets SSH up in a running machine. When espcrypt cannot get into it,
// it calls show with a command for the user to run there, and waits.
func setupSSH(ctx context.Context, vm VM, agent string, s SSHSetup, show func(string)) (VM, error) {
	if err := s.clean(); err != nil {
		return vm, err
	}
	if vm.OS != "linux" {
		return vm, errors.New("this works for Linux machines")
	}
	if vm.Network != "nat" || vm.SSHPort == 0 {
		return vm, errors.New("SSH from this computer needs the network “Internet only (NAT)”; choose that under Edit")
	}
	if s.User == "" && vm.User != "" {
		s.User = vm.User
	}
	script := sshScript(s, "")
	out, err := throughAgent(ctx, agent, script)
	if errors.Is(err, errNoWayIn) {
		out, err = throughSSH(ctx, vm, s.Signers, script)
	}
	if errors.Is(err, errNoWayIn) {
		var command string
		var answer <-chan string
		if command, answer, err = byHand(ctx, s); err != nil {
			return vm, err
		}
		show(command)
		select {
		case out = <-answer:
		case <-ctx.Done():
			return vm, ctx.Err()
		}
	}
	if err != nil {
		return vm, err
	}
	user, err := scriptResult(out)
	if err != nil {
		return vm, err
	}
	if s.Mode != SSHOff {
		if err := s.prove(ctx, vm.SSHPort, user); err != nil {
			return vm, err
		}
	}
	vm.SSH, vm.SSHKey, vm.User = s.Mode, s.Key, user
	switch {
	case s.Mode == SSHOpen:
		vm.Password = ""
	case s.Password != "":
		vm.Password = s.Password
	}
	return vm, nil
}

// SetupSSH sets SSH up in a machine of this computer that is running.
func (m *Manager) SetupSSH(ctx context.Context, id string, s SSHSetup, show func(string)) (VM, error) {
	vm, err := m.Store.Get(id)
	if err != nil {
		return vm, err
	}
	m.mu.Lock()
	p := m.running[vm.ID]
	m.mu.Unlock()
	if p == nil {
		return vm, errors.New("start the machine first")
	}
	if p.setup {
		return vm, errors.New("the machine is still being set up; try again when it is ready")
	}
	done, err := setupSSH(ctx, vm, p.sockets.agent, s, show)
	if err != nil {
		return vm, err
	}
	// Keep what changed in the meantime.
	if vm, err = m.Store.Get(id); err != nil {
		return vm, err
	}
	vm.SSH, vm.SSHKey, vm.User, vm.Password = done.SSH, done.SSHKey, done.User, done.Password
	err = m.commit(&vm)
	m.changed()
	return vm, err
}

// SetupSSH sets SSH up in a machine on a server that runs on this computer.
func (r *Remote) SetupSSH(ctx context.Context, serverID, id string, s SSHSetup, show func(string)) (VM, error) {
	rec, conn, err := r.Servers.Open(serverID)
	if err != nil {
		return VM{}, err
	}
	run, ok := findRun(id)
	if !ok {
		return VM{}, errors.New("start the machine on this computer first")
	}
	if st, up := run.Status(); !up || st.State != runRunning {
		return VM{}, errors.New("the machine is not ready yet; try again in a moment")
	}
	f, err := r.read(ctx, rec, conn, id)
	if err != nil {
		return VM{}, err
	}
	done, err := setupSSH(ctx, f.here(id), run.Agent, s, show)
	if err != nil {
		return done, err
	}
	if f, err = r.read(ctx, rec, conn, id); err != nil {
		return done, err
	}
	vm := f.here(id)
	vm.SSH, vm.SSHKey, vm.User, vm.Password = done.SSH, done.SSHKey, done.User, done.Password
	vm.Rev, vm.Changed = vm.Rev+1, time.Now().UnixMilli()
	err = r.Servers.WriteConfig(ctx, rec, conn, server.Machines, id, run.Session, driveOf(vm))
	r.changed()
	return vm, err
}

// SSHCommand signs in to a machine, or is empty when SSH is not set up in it.
// agent is where ssh finds the keys of the espvault, when it has to be told.
func SSHCommand(vm VM, agent string) string {
	usable := vm.SSH == SSHPassword || vm.SSH == SSHOpen || vm.SSH == SSHKeyOnly || vm.SSH == "" && vm.Auto
	if vm.OS != "linux" || vm.Network != "nat" || vm.SSHPort == 0 || !usable {
		return ""
	}
	user := vm.User
	if user == "" {
		user = "user"
	}
	out := fmt.Sprintf("ssh -p %d", vm.SSHPort)
	if vm.SSH == SSHKeyOnly && agent != "" {
		out += ` -o IdentityAgent="` + agent + `"`
	}
	// Ports are used again by other machines; the name keeps their host keys apart.
	return out + " -o HostKeyAlias=espcrypt-" + vm.ID + " " + user + "@127.0.0.1"
}
