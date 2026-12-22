package vmachine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/server"
	"espcrypt/internal/testboard"
	"espcrypt/internal/vault"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == RunnerArg {
		os.Exit(RunRunner())
	}
	os.Exit(m.Run())
}

type station struct {
	*Remote
	home  string
	board *testboard.Board
}

func (s *station) use(t *testing.T) { t.Setenv("HOME", s.home) }

func newStation(t *testing.T, name string, board *testboard.Board) *station {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &station{home: home, board: board}
	s.use(t)
	log := func(level, format string, args ...any) { t.Logf(name+" "+level+" "+format, args...) }
	servers := server.NewManager(func() []server.Board { return []server.Board{board} }, func() (server.Board, error) { return board, nil })
	servers.PC, servers.Log, servers.WorkDir = name, log, filepath.Join(home, "work")
	s.Remote = NewRemote(servers, NewManager(vault.NewManager(func() (vault.KeyStore, error) { return board, nil })))
	s.Log, s.Local.Log = log, log
	t.Cleanup(func() {
		t.Setenv("HOME", s.home)
		for _, run := range Running() {
			if isQemu(run.Qemu) {
				killPID(run.Qemu)
			}
		}
		servers.CloseAll()
	})
	return s
}

type field struct {
	one, two *station
	wire     *testboard.Wire
	id       string
}

func testField(t *testing.T) *field {
	t.Helper()
	at := os.Getenv("SERVER_E2E")
	if at == "" || !Detect().Installed {
		t.Skip("set SERVER_E2E=host:port, SERVER_USER and SERVER_PASSWORD to run against a throwaway Linux server")
	}
	host, port, _ := net.SplitHostPort(at)
	n, _ := strconv.Atoi(port)
	ctx := context.Background()
	board := testboard.New("ESP32-S3 AABBCCDDEEFF")
	f := &field{one: newStation(t, "pc-one", board)}
	line, err := server.ProbeHostKey(ctx, server.Target{Host: host, Port: n, User: os.Getenv("SERVER_USER")})
	if err != nil {
		t.Fatal(err)
	}
	setup, err := f.one.Servers.NewSetup(server.SetupRequest{Name: "Test server", Host: host, Port: n, User: os.Getenv("SERVER_USER"), Password: os.Getenv("SERVER_PASSWORD"),
		Folder: "vm-" + newID(), HostKey: line, Method: "password"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := setup.Run(ctx); err != nil {
		t.Fatal(err)
	}
	f.id = setup.State().ServerID
	f.two = newStation(t, "pc-two", board.Clone())
	if f.wire, err = testboard.NewWire(at); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.wire.Close)
	f.one.use(t)
	if err := f.one.Servers.Move(ctx, f.id, "127.0.0.1", f.wire.Port()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.two.use(t)
		if err := f.two.Servers.Remove(ctx, f.id, server.RemoveOptions{ServerKey: true, BoardKey: true, Data: true}); err != nil {
			t.Errorf("remove: %v", err)
		}
	})
	return f
}

func (s *station) machine(t *testing.T, serverID, id string) ServerMachine {
	t.Helper()
	s.use(t)
	list, err := s.List(context.Background(), serverID)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		if m.ID == id {
			return m
		}
	}
	t.Fatal("the machine is not in the list")
	return ServerMachine{}
}

func until(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > limit {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("%s after %.1f s", what, time.Since(start).Seconds())
}

type guest struct {
	port int
}

func (g guest) run(t *testing.T, command string, limit time.Duration) string {
	t.Helper()
	var out []byte
	var err error
	for till := time.Now().Add(limit); time.Now().Before(till); time.Sleep(time.Second) {
		var c *ssh.Client
		c, err = ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", g.port), &ssh.ClientConfig{User: "tester", Auth: []ssh.AuthMethod{ssh.Password("guest-only-pw")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second})
		if err != nil {
			continue
		}
		var s *ssh.Session
		if s, err = c.NewSession(); err == nil {
			out, err = s.CombinedOutput(command)
			c.Close()
			if err != nil {
				t.Fatalf("%s: %v\n%s", command, err, out)
			}
			return strings.TrimSpace(string(out))
		}
		c.Close()
	}
	t.Fatalf("the guest does not answer: %v", err)
	return ""
}

func TestServerMachine(t *testing.T) {
	system := os.Getenv("SERVER_VM_IMAGE")
	if system == "" {
		t.Skip("set SERVER_VM_IMAGE to an Ubuntu cloud image")
	}
	f := testField(t)
	ctx := context.Background()
	one, two := f.one, f.two
	one.use(t)
	rec, conn, err := one.Servers.Open(f.id)
	if err != nil {
		t.Fatal(err)
	}
	vm := VM{ID: newID(), Name: "Box", OS: "linux", Arch: hostArch(), DiskGB: 8, MemoryMB: 768, CPUs: 2, Network: "nat", GPU: "none", Distro: "ubuntu", Auto: true,
		User: "tester", Password: "guest-only-pw", LockAfter: true, Storage: "any", Cipher: "fast", Created: "2026-01-01 00:00:00"}
	start := time.Now()
	if err := one.place(ctx, rec, conn, &vm, system); err != nil {
		t.Fatal(err)
	}
	t.Logf("the machine was made in %.1f s", time.Since(start).Seconds())
	seen, err := conn.Run(ctx, "cd "+server.Quote(rec.Path(server.Machines, vm.ID))+" && cat config.enc disk.img vars.img | tr -d '\\0' | head -c 700000000 | grep -a -c -E 'Ubuntu|cloudimg|guest-only-pw|tester' ; true", nil)
	if err != nil || strings.TrimSpace(seen) != "0" {
		t.Fatalf("the server can read something: %q %v", seen, err)
	}
	if err := one.Start(ctx, f.id, vm.ID, false); err != nil {
		t.Fatal(err)
	}
	if m := one.machine(t, f.id, vm.ID); !m.Running || !m.Here || !m.Owner.Mine || m.State != runSetup {
		t.Fatalf("%+v", m)
	}
	if m := two.machine(t, f.id, vm.ID); m.Running || m.Here || m.Owner == nil || m.Owner.PC != "pc-one" || m.Owner.Mine {
		t.Fatalf("%+v", m)
	}
	var busy *server.BusyError
	if err := two.Start(ctx, f.id, vm.ID, false); !errors.As(err, &busy) || busy.Owner.PC != "pc-one" {
		t.Fatalf("the second computer was not refused: %v", err)
	}
	if err := two.Delete(ctx, f.id, vm.ID, false); !errors.As(err, &busy) {
		t.Fatalf("the second computer could delete it: %v", err)
	}
	two.use(t)
	if err := two.Update(ctx, f.id, vm); err == nil {
		t.Fatal("the second computer could change it")
	}

	one.use(t)
	until(t, "the automatic install", 9*time.Minute, func() bool { m := one.machine(t, f.id, vm.ID); return m.State == runRunning && m.Seeded })
	g := guest{port: one.machine(t, f.id, vm.ID).SSHPort}
	t.Log(g.run(t, "uname -rm; df -h / | tail -1", 2*time.Minute))
	t.Log("guest disk:", g.run(t, "sync; dd if=/dev/zero of=big bs=1M count=300 conv=fsync 2>&1 | tail -1; sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'; dd if=big of=/dev/null bs=1M 2>&1 | tail -1; rm big", time.Minute))
	g.run(t, `cat > w.sh <<'X'
mkdir -p data; n=0
while [ ! -e stop ]; do n=$((n+1)); head -c 300000 /dev/urandom > data/$n.new; sha256sum < data/$n.new > data/$n.sum; sync data/$n.new data/$n.sum; mv data/$n.new data/$n; sync data; echo $n > last.new; sync last.new; mv last.new last; sync .; done
X
rm -f stop; nohup sh w.sh > /dev/null 2>&1 & sleep 2`, 30*time.Second)
	count := func(limit time.Duration) int { n, _ := strconv.Atoi(g.run(t, "cat last", limit)); return n }
	check := func() string {
		return g.run(t, `last=$(cat last); bad=0; i=1; while [ $i -le $last ]; do [ "$(sha256sum < data/$i)" = "$(cat data/$i.sum)" ] || bad=$((bad+1)); i=$((i+1)); done; echo bad=$bad; sudo dmesg | grep -c -i -E 'i/o error|ext4-fs error|remount.*read-only' || true`, 2*time.Minute)
	}

	for _, away := range []time.Duration{4 * time.Second, 45 * time.Second} {
		before := count(10 * time.Second)
		f.wire.Cut(true)
		f.wire.Kill()
		time.Sleep(away)
		t.Logf("without network for %s: %+v", away, one.localStatus(vm.ID))
		f.wire.Cut(false)
		until(t, "the machine goes on", 40*time.Second, func() bool { return one.localStatus(vm.ID).State == runRunning && count(30*time.Second) > before+3 })
	}
	if got := check(); got != "bad=0\n0" {
		t.Fatalf("the disk was damaged by the network: %s", got)
	}

	one.use(t)
	run, _ := findRun(vm.ID)
	safe := count(10 * time.Second)
	killPID(run.PID)
	killPID(run.Qemu)
	time.Sleep(time.Second)
	two.use(t)
	if err := two.Start(ctx, f.id, vm.ID, false); !errors.As(err, &busy) {
		t.Fatalf("after a crash the lock was gone: %v", err)
	}
	if err := two.Start(ctx, f.id, vm.ID, true); err != nil {
		t.Fatalf("take over: %v", err)
	}
	g.port = two.machine(t, f.id, vm.ID).SSHPort
	if n := count(2 * time.Minute); n < safe {
		t.Fatalf("file %d was saved but only %d are there after the crash", safe, n)
	}
	if got := check(); got != "bad=0\n0" {
		t.Fatalf("the disk was damaged by the crash: %s", got)
	}

	one.use(t)
	if err := one.Start(ctx, f.id, vm.ID, true); err != nil {
		t.Fatalf("take over back: %v", err)
	}
	two.use(t)
	until(t, "the other computer notices the take-over", 40*time.Second, func() bool { _, ok := findRun(vm.ID); return !ok })
	if notes := two.TakeNotes(); len(notes) != 1 || !strings.Contains(notes[0], "took this machine over") {
		t.Fatalf("%q", notes)
	}
	one.use(t)
	run, _ = findRun(vm.ID)
	f.wire.Cut(true)
	f.wire.Kill()
	time.Sleep(2 * time.Second)
	two.use(t)
	if err := two.Start(ctx, f.id, vm.ID, true); err != nil {
		t.Fatal(err)
	}
	f.wire.Cut(false)
	one.use(t)
	until(t, "the cut-off computer switches its machine off", 40*time.Second, func() bool { _, ok := findRun(vm.ID); return !ok && !isQemu(run.Qemu) })
	g.port = two.machine(t, f.id, vm.ID).SSHPort
	if got := check(); got != "bad=0\n0" {
		t.Fatalf("the disk was damaged by the take-over: %s", got)
	}
	two.use(t)
	if err := two.Stop(vm.ID, false); err != nil {
		t.Fatal(err)
	}
	until(t, "a clean shutdown", time.Minute, func() bool { two.use(t); _, ok := findRun(vm.ID); return !ok })
	if m := one.machine(t, f.id, vm.ID); m.Owner != nil || m.Running {
		t.Fatalf("%+v", m)
	}
	one.use(t)
	x, err := one.images(ctx, rec, conn, vm.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.tool(ctx, x.diskKey, "", "check", "--image-opts", x.spec(x.disk)); err != nil {
		t.Errorf("the virtual disk has errors: %v", err)
	}
	x.close()
	edit := one.machine(t, f.id, vm.ID).VM
	edit.Name, edit.MemoryMB = "Box 2", 1024
	if err := one.Update(ctx, f.id, edit); err != nil {
		t.Fatal(err)
	}
	if m := two.machine(t, f.id, vm.ID); m.Name != "Box 2" || m.MemoryMB != 1024 || !m.Seeded {
		t.Fatalf("%+v", m)
	}
	two.use(t)
	if err := two.Delete(ctx, f.id, vm.ID, false); err != nil {
		t.Fatal(err)
	}
	if left, err := conn.Run(ctx, "ls "+server.Quote(rec.Path(server.Machines))+"; ls /tmp | grep espcrypt; pgrep -a qemu-nbd; true", nil); err != nil || strings.TrimSpace(left) != "" {
		t.Fatalf("something was left behind: %q %v", left, err)
	}
}

func (s *station) localStatus(id string) RunStatus {
	run, _ := findRun(id)
	st, _ := run.Status()
	return st
}
