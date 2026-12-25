package server

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

//go:embed server.sh
var helperRaw []byte

// helperScript runs under sh on the server, so it must have LF line endings even
// when the source was checked out with CRLF (git autocrlf on Windows).
var helperScript = bytes.ReplaceAll(helperRaw, []byte{'\r', '\n'}, []byte{'\n'})

const (
	helperName       = "server-2.sh"
	dialTimeout      = 12 * time.Second
	handshakeTimeout = 45 * time.Second
	keepAlive        = 10 * time.Second
	keepAliveWait    = 15 * time.Second
)

var (
	ErrHostKey   = errors.New("SERVER_KEY_CHANGED: this server shows another host key than the one you approved. Someone may be in between, or the server was installed again")
	ErrAuth      = errors.New("the server refused the sign-in")
	ErrOffline   = errors.New("the server does not answer")
	ErrClosed    = errors.New("the connection to the server is closed")
	errNoHelper  = errors.New("the helper is missing on the server")
	protectedDir = []string{".espcrypt", "machines", "containers", "vaults"}
)

type Target struct {
	Host    string
	Port    int
	User    string
	HostKey string
	// Outside is a second address of the same server, or empty.
	Outside     string
	OutsidePort int
	// NoAES: the processor of the server has no instructions for AES.
	NoAES bool
	// chosen hears which of the two was used.
	chosen func(outside bool)
	dial   func(ctx context.Context, address string) (net.Conn, error)
}

func (t Target) connect(ctx context.Context) (net.Conn, error) {
	if t.dial != nil {
		return t.dial(ctx, t.address())
	}
	return netDial(ctx, t.address())
}

func (t Target) address() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

func netDial(ctx context.Context, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: dialTimeout, KeepAlive: 15 * time.Second}
	return d.DialContext(ctx, "tcp", address)
}

func explain(t Target, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrHostKey) || errors.Is(err, context.Canceled) {
		return err
	}
	msg := err.Error()
	var dns *net.DNSError
	var op *net.OpError
	switch {
	case strings.Contains(msg, ErrHostKey.Error()):
		return ErrHostKey
	case errors.As(err, &dns):
		return fmt.Errorf("%w: the name %q was not found", ErrOffline, t.Host)
	case strings.Contains(msg, "unable to authenticate"), strings.Contains(msg, "unexpected message type 51 (expected 60)"):
		return fmt.Errorf("%w for %s", ErrAuth, t.User)
	case strings.Contains(msg, "no common algorithm"):
		return fmt.Errorf("the server and espcrypt have no safe encryption in common: %w", err)
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded), strings.Contains(msg, "timeout"), strings.Contains(msg, "timed out"):
		return fmt.Errorf("%w at %s (timed out). Check the address, that the server is on, and your VPN if you use one", ErrOffline, t.address())
	case strings.Contains(msg, "refused"):
		return fmt.Errorf("%w: nothing listens on port %d of %s. Is the SSH server on?", ErrOffline, t.Port, t.Host)
	case errors.As(err, &op), errors.Is(err, io.EOF), strings.Contains(msg, "EOF"), strings.Contains(msg, "reset by peer"), strings.Contains(msg, "unreachable"), strings.Contains(msg, "no route"):
		return fmt.Errorf("%w at %s: %v", ErrOffline, t.address(), err)
	}
	return err
}

func hostAlgorithms(k ssh.PublicKey) []string {
	if k.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{k.Type()}
}

func hasty(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "handshake failed") && (strings.Contains(msg, "EOF") || strings.Contains(msg, "reset by peer") || strings.Contains(msg, "broken pipe") || strings.Contains(msg, "forcibly closed"))
}

func patiently[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	for wait := 300 * time.Millisecond; ; wait *= 2 {
		v, err := fn()
		if !hasty(err) || wait > 2*time.Second {
			return v, err
		}
		select {
		case <-ctx.Done():
			return v, err
		case <-time.After(wait):
		}
	}
}

func ProbeHostKey(ctx context.Context, t Target) (string, error) {
	return patiently(ctx, func() (string, error) { return probeHostKey(ctx, t) })
}

func dial(ctx context.Context, t Target, auth []ssh.AuthMethod) (*ssh.Client, error) {
	return patiently(ctx, func() (*ssh.Client, error) { return dialOnce(ctx, t, auth) })
}

func probeHostKey(ctx context.Context, t Target) (string, error) {
	conn, err := t.connect(ctx)
	if err != nil {
		return "", explain(t, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	var seen ssh.PublicKey
	stop := errors.New("seen")
	_, _, _, err = ssh.NewClientConn(conn, t.address(), &ssh.ClientConfig{User: t.User,
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
		HostKeyCallback:   func(_ string, _ net.Addr, key ssh.PublicKey) error { seen = key; return stop }})
	if seen == nil {
		if err == nil {
			err = errors.New("no host key")
		}
		return "", explain(t, err)
	}
	return keyLine(seen), nil
}

func dialOnce(ctx context.Context, t Target, auth []ssh.AuthMethod) (*ssh.Client, error) {
	routes := t.routes()
	if len(routes) == 1 {
		return signIn(ctx, routes[0], auth, nil)
	}
	client, route, err := dialRoutes(ctx, routes, auth)
	if err == nil && t.chosen != nil {
		t.chosen(route > 0)
	}
	return client, err
}

// signIn connects to t. Once its host key is the right one, mine may still say
// no: then somebody else goes on.
func signIn(ctx context.Context, t Target, auth []ssh.AuthMethod, mine func() bool) (*ssh.Client, error) {
	pinned, err := parseKey(t.HostKey)
	if err != nil {
		return nil, err
	}
	conn, err := t.connect(ctx)
	if err != nil {
		return nil, explain(t, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	want := pinned.Marshal()
	config := &ssh.ClientConfig{User: t.User, Auth: auth, HostKeyAlgorithms: hostAlgorithms(pinned),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), want) {
				return ErrHostKey
			}
			if mine != nil && !mine() {
				return errOtherRoute
			}
			return nil
		}}
	config.Ciphers = []string{ssh.CipherAES128GCM, ssh.CipherAES256GCM, ssh.CipherChaCha20Poly1305, ssh.CipherAES128CTR, ssh.CipherAES192CTR, ssh.CipherAES256CTR}
	if t.NoAES {
		config.Ciphers = append([]string{ssh.CipherChaCha20Poly1305}, config.Ciphers...)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, t.address(), config)
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if strings.Contains(err.Error(), "no common algorithm for host key") {
			return nil, ErrHostKey
		}
		return nil, explain(t, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// slowAES tells whether the server works out AES without help of its processor,
// as a small one does, or a virtual machine that does not get to see all of it.
// ChaCha20 is several times faster there.
func slowAES(ctx context.Context, client *ssh.Client) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := runOn(ctx, client, "sh -c "+Quote("[ -r /proc/cpuinfo ] && { grep -qw aes /proc/cpuinfo || echo slow; }"), nil)
	return err == nil && strings.TrimSpace(out) == "slow"
}

func watch(client *ssh.Client, lost func()) {
	done := make(chan struct{})
	go func() { _ = client.Wait(); close(done); lost() }()
	go func() {
		t := time.NewTicker(keepAlive)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
			}
			answer := make(chan error, 1)
			go func() { _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); answer <- err }()
			select {
			case <-done:
				return
			case err := <-answer:
				if err != nil {
					_ = client.Close()
					return
				}
			case <-time.After(keepAliveWait):
				_ = client.Close()
				return
			}
		}
	}()
}

type Conn struct {
	target Target
	folder string
	auth   func() ([]ssh.AuthMethod, error)
	Lost   func()
	ping   pinger

	mu     sync.Mutex
	client *ssh.Client
	files  *sftp.Client
	closed bool
	asked  bool // whether the server is fast with AES
	// up mirrors client != nil, readable while a sign-in holds mu.
	up atomic.Bool
	// outside: the last sign-in used the outside address.
	outside atomic.Bool
}

func newConn(t Target, folder string, auth func() ([]ssh.AuthMethod, error)) *Conn {
	c := &Conn{target: t, folder: folder, auth: auth}
	c.target.chosen = c.outside.Store
	return c
}

func (c *Conn) lock(ctx context.Context) error {
	for !c.mu.TryLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	return nil
}

func (c *Conn) Client(ctx context.Context) (*ssh.Client, error) {
	if err := c.lock(ctx); err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	return c.clientLocked(ctx)
}

func (c *Conn) clientLocked(ctx context.Context) (*ssh.Client, error) {
	if c.closed {
		return nil, ErrClosed
	}
	if c.client != nil {
		return c.client, nil
	}
	methods, err := within(ctx, c.auth)
	if err != nil {
		return nil, err
	}
	client, err := dial(ctx, c.target, methods)
	if err != nil {
		return nil, err
	}
	if !c.asked {
		c.asked = true
		if c.target.NoAES = slowAES(ctx, client); c.target.NoAES {
			if again, err := dial(ctx, c.target, methods); err == nil {
				_ = client.Close()
				client = again
			}
		}
	}
	c.client = client
	c.up.Store(true)
	watch(client, func() {
		c.mu.Lock()
		mine := c.client == client
		if mine {
			c.client, c.files = nil, nil
			c.up.Store(false)
		}
		gone := mine && !c.closed
		c.mu.Unlock()
		if gone && c.Lost != nil {
			c.Lost()
		}
	})
	return client, nil
}

func (c *Conn) SFTP(ctx context.Context) (*sftp.Client, error) {
	if err := c.lock(ctx); err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	client, err := c.clientLocked(ctx)
	if err != nil {
		return nil, err
	}
	if c.files != nil {
		return c.files, nil
	}
	files, err := sftp.NewClient(client, sftp.UseConcurrentWrites(true), sftp.UseConcurrentReads(true), sftp.MaxConcurrentRequestsPerFile(64))
	if err != nil {
		return nil, fmt.Errorf("the server offers no SFTP: %w", err)
	}
	c.files = files
	go func() {
		_ = files.Wait()
		c.mu.Lock()
		if c.files == files {
			c.files = nil
		}
		c.mu.Unlock()
	}()
	return files, nil
}

func (c *Conn) Connected() bool { return c.up.Load() }

// Tuned gives a session of its own to this server the encryption that is fast
// there.
func (c *Conn) Tuned(s Session) Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	s.NoAES = c.target.NoAES
	return s
}

func (c *Conn) Drop() {
	c.mu.Lock()
	client := c.client
	c.client, c.files = nil, nil
	c.up.Store(false)
	c.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
}

func (c *Conn) Close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.Drop()
}

func (c *Conn) Dial(ctx context.Context, socket string) (net.Conn, error) {
	client, err := c.Client(ctx)
	if err != nil {
		return nil, err
	}
	return client.DialContext(ctx, "unix", socket)
}

type exitError struct {
	code   int
	stderr string
}

func (e *exitError) Error() string {
	if e.stderr != "" {
		return e.stderr
	}
	return fmt.Sprintf("the command on the server ended with code %d", e.code)
}

func exitCode(err error) int {
	var e *exitError
	if errors.As(err, &e) {
		return e.code
	}
	return -1
}

func runOn(ctx context.Context, client *ssh.Client, command string, stdin io.Reader) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	stop := context.AfterFunc(ctx, func() { _ = session.Close() })
	defer stop()
	var out, stderr bytes.Buffer
	session.Stdout, session.Stderr = &out, &stderr
	if stdin != nil {
		session.Stdin = stdin
	}
	err = session.Run(command)
	if ctx.Err() != nil {
		return out.String(), ctx.Err()
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return out.String(), &exitError{code: ee.ExitStatus(), stderr: strings.TrimSpace(lastLines(stderr.String(), 4))}
	}
	return out.String(), err
}

func (c *Conn) Run(ctx context.Context, command string, stdin io.Reader) (string, error) {
	client, err := c.Client(ctx)
	if err != nil {
		return "", err
	}
	return runOn(ctx, client, command, stdin)
}

func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func helperCommand(folder string, args ...string) string {
	quoted := make([]string, 0, len(args)+2)
	quoted = append(quoted, "sh", Quote(path.Join(folder, ".espcrypt", helperName)))
	for _, a := range args {
		quoted = append(quoted, Quote(a))
	}
	return strings.Join(quoted, " ")
}

func (c *Conn) Helper(ctx context.Context, args ...string) (string, error) {
	return c.HelperInput(ctx, nil, args...)
}

func (c *Conn) HelperInput(ctx context.Context, input []byte, args ...string) (string, error) {
	command := helperCommand(c.folder, args...)
	attempt := func() (string, error) {
		var in io.Reader
		if input != nil {
			in = bytes.NewReader(input)
		}
		out, err := c.Run(ctx, command, in)
		return readHelper(out, err)
	}
	out, err := attempt()
	if errors.Is(err, errNoHelper) {
		if err := c.installHelper(ctx); err != nil {
			return "", err
		}
		out, err = attempt()
	}
	return out, err
}

func readHelper(out string, err error) (string, error) {
	if err == nil {
		return out, nil
	}
	code := exitCode(err)
	if code == 127 || code == 126 || code == 2 && out == "" && helperNotFound(err) {
		return "", errNoHelper
	}
	if code == 1 {
		for _, l := range strings.Split(out, "\n") {
			if m, ok := strings.CutPrefix(l, "error "); ok {
				return out, errors.New(strings.TrimSpace(m))
			}
		}
	}
	return out, err
}

// helperNotFound tells "sh could not open the script" (exit 2) apart from a
// script that ran and failed, such as a syntax error, which must surface as is.
func helperNotFound(err error) bool {
	var e *exitError
	if !errors.As(err, &e) || e.stderr == "" {
		return true
	}
	s := strings.ToLower(e.stderr)
	return strings.Contains(s, "no such file") || strings.Contains(s, "can't open") || strings.Contains(s, "cannot open")
}

func (c *Conn) installHelper(ctx context.Context) error {
	files, err := c.SFTP(ctx)
	if err != nil {
		return err
	}
	dir := path.Join(c.folder, ".espcrypt")
	for _, d := range []string{c.folder, dir, path.Join(dir, "tmp"), path.Join(c.folder, "machines"), path.Join(c.folder, "containers"), path.Join(c.folder, "vaults")} {
		if _, err := files.Stat(d); err == nil {
			continue
		}
		if err := files.MkdirAll(d); err != nil {
			return fmt.Errorf("the folder %s could not be made: %w", d, err)
		}
		if err := files.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return writeFile(files, path.Join(dir, "tmp", randomToken(8)), path.Join(dir, helperName), helperScript, 0o700)
}

func writeFile(files *sftp.Client, tmp, target string, data []byte, mode os.FileMode) error {
	f, err := files.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		syncFile(files, f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = files.PosixRename(tmp, target)
	}
	if err != nil {
		_ = files.Remove(tmp)
	}
	return err
}

func syncFile(files *sftp.Client, f *sftp.File) {
	if _, ok := files.HasExtension("fsync@openssh.com"); ok {
		_ = f.Sync()
	}
}

func readFile(files *sftp.Client, name string, limit int64) ([]byte, error) {
	f, err := files.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
