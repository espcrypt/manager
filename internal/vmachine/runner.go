package vmachine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/server"
	"espcrypt/internal/vault"
)

const RunnerArg = "--espcrypt-machine-runner"

const (
	runStarting = "starting"
	runRunning  = "running"
	runWaiting  = "waiting"
	runPaused   = "paused"
	runSetup    = "setup"
	runStopping = "stopping"

	reconnectShort = 10
	reconnectLong  = 86400
)

type job struct {
	VM         VM             `json:"vm"`
	ServerID   string         `json:"serverId"`
	ServerName string         `json:"serverName"`
	Session    server.Session `json:"session"`
	ConfigKey  []byte         `json:"configKey"`
	DiskKey    string         `json:"diskKey"`
	VarsKey    string         `json:"varsKey"`
	Blank      bool           `json:"blank"`
	Shares     []Share        `json:"shares"`
	Board      string         `json:"board"`
	InApp      bool           `json:"inApp"`
}

type RunState struct {
	ID         string `json:"id"`
	Server     string `json:"server"`
	ServerName string `json:"serverName"`
	Name       string `json:"name"`
	Board      string `json:"board"`
	Session    string `json:"session"`
	PID        int    `json:"pid"`
	Qemu       int    `json:"qemu"`
	Port       int    `json:"port"`
	Token      string `json:"token"`
	Screen     string `json:"screen"`
	Agent      string `json:"agent"`
	Started    int64  `json:"started"`
}

type RunStatus struct {
	State string `json:"state"`
	Text  string `json:"text"`
	// Why the automatic setup does not go on, and how many seconds ago the
	// machine was asked to switch off.
	Stalled  string `json:"stalled"`
	Stopping int    `json:"stopping"`
	// What the disk moved over the network; At is 0 from an older version.
	Read    int64   `json:"read"`
	Written int64   `json:"written"`
	Ms      float64 `json:"ms"`
	Up      bool    `json:"up"`
	At      int64   `json:"at"`
}

type runNote struct {
	Name    string `json:"name"`
	Message string `json:"message"`
	Bad     bool   `json:"bad"`
}

func runDir() string {
	d := filepath.Join(vault.ConfigDir(), "vm-running")
	_ = os.MkdirAll(d, 0o700)
	return d
}

func runFile(id string) string  { return filepath.Join(runDir(), id+".json") }
func noteFile(id string) string { return filepath.Join(runDir(), id+".note") }

func writeJSON(name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(name+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(name+".tmp", name)
}

type answer struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
	Lost  bool   `json:"lost"`
}

func RunRunner() int {
	var j job
	in := bufio.NewReader(os.Stdin)
	line, err := in.ReadBytes('\n')
	if err == nil {
		err = json.Unmarshal(line, &j)
	}
	clear(line)
	say := func(a answer) {
		data, _ := json.Marshal(a)
		_, _ = os.Stdout.Write(append(data, '\n'))
		_ = os.Stdout.Close()
	}
	if err != nil || !idRe.MatchString(j.VM.ID) {
		say(answer{Error: "the machine could not be started: no settings received"})
		return 1
	}
	r := &runner{job: j, state: runStarting, link: server.NewLink(j.Session), dead: make(chan error, 1)}
	r.link.Log = r.logf
	return r.main(say)
}

type runner struct {
	job  job
	link *server.Link
	file *os.File
	dead chan error

	mu       sync.Mutex
	state    string
	text     string
	run      RunState
	proc     *proc
	stopping bool
	held     bool
	disk     *server.Bridge
	vars     *server.Bridge
}

func (r *runner) logf(format string, args ...any) {
	if r.file != nil {
		_, _ = fmt.Fprintf(r.file, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
	}
}

func (r *runner) set(state, text string) {
	r.mu.Lock()
	if r.state != state {
		r.logf("%s %s", state, text)
	}
	r.state, r.text = state, text
	r.mu.Unlock()
}

func (r *runner) status() RunStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := RunStatus{State: r.state, Text: r.text}
	if r.proc != nil {
		if st.Stopping = r.proc.stoppingFor(); r.state == runSetup {
			st.Text, st.Stalled = setupText(r.proc), r.proc.stall()
		}
	}
	return st
}

// measured is the status with what the disk moved over the network.
func (r *runner) measured() RunStatus {
	st := r.status()
	r.mu.Lock()
	disk := r.disk
	r.mu.Unlock()
	if disk != nil {
		st.Read, st.Written = disk.Moved()
		st.Up, st.Ms, st.At = r.link.Up(), r.link.Ms(), time.Now().UnixMilli()
	}
	return st
}

func (r *runner) note(message string, bad bool) {
	_ = writeJSON(noteFile(r.job.VM.ID), runNote{Name: r.job.VM.Name, Message: message, Bad: bad})
}

func (r *runner) main(say func(answer)) int {
	id := r.job.VM.ID
	if f, err := os.OpenFile(filepath.Join(runDir(), id+".log"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600); err == nil {
		r.file = f
		defer f.Close()
	}
	_ = os.Remove(noteFile(id))
	fail := func(err error) int {
		r.logf("%v", err)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if rerr := r.link.Release(ctx); rerr == nil {
			_ = os.Remove(runFile(id))
		}
		say(answer{Error: err.Error(), Lost: errors.Is(err, server.ErrLost)})
		return 1
	}
	control, err := r.listen()
	if err != nil {
		return fail(err)
	}
	defer control.Close()
	if err := r.link.Connect(context.Background()); err != nil {
		return fail(err)
	}
	defer r.link.Close()
	disk, err := server.NewBridge(r.link.DialDisk(newDisk))
	if err != nil {
		return fail(err)
	}
	r.mu.Lock()
	r.disk = disk
	r.mu.Unlock()
	defer r.disk.Close()
	if r.vars, err = server.NewBridge(r.link.DialDisk(newVars)); err != nil {
		return fail(err)
	}
	defer r.vars.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		if err := r.link.Keep(ctx); err != nil {
			r.dead <- err
		}
	}()
	told := false
	for {
		again, err := r.once(ctx, func() {
			if !told {
				told = true
				say(answer{OK: true})
			}
		})
		if err != nil {
			if !told {
				return fail(err)
			}
			r.logf("%v", err)
			if errors.Is(err, server.ErrLost) {
				r.note("Another computer took this machine over, so it stopped here. Changes from that moment on are not on the server.", true)
			} else {
				r.note(err.Error(), true)
			}
			if errors.Is(err, server.ErrLost) {
				_ = os.Remove(runFile(id))
				return 1
			}
		}
		if !again {
			break
		}
	}
	r.set(runStopping, "Closing the disk on the server")
	r.disk.Close()
	r.vars.Close()
	cancel()
	bye, stop := context.WithTimeout(context.Background(), 3*time.Minute)
	defer stop()
	if err := r.link.Release(bye); err != nil {
		r.logf("the lock on the server stays: %v", err)
		r.note("The server did not answer when this machine stopped, so other computers still see it as in use. Starting it here again solves that.", true)
		return 1
	}
	_ = os.Remove(runFile(id))
	return 0
}

func (r *runner) listen() (net.Listener, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	token := server.NewSession()
	r.run = RunState{ID: r.job.VM.ID, Server: r.job.ServerID, ServerName: r.job.ServerName, Name: r.job.VM.Name, Board: r.job.Board, Session: r.job.Session.Token,
		PID: os.Getpid(), Port: l.Addr().(*net.TCPAddr).Port, Token: token, Started: time.Now().Unix()}
	if err := writeJSON(runFile(r.run.ID), r.run); err != nil {
		_ = l.Close()
		return nil, err
	}
	mux := http.NewServeMux()
	allowed := func(w http.ResponseWriter, q *http.Request, method string) bool {
		if q.Method != method || subtle.ConstantTimeCompare([]byte(q.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return false
		}
		return true
	}
	mux.HandleFunc("/status", func(w http.ResponseWriter, q *http.Request) {
		if allowed(w, q, http.MethodGet) {
			_ = json.NewEncoder(w).Encode(r.measured())
		}
	})
	mux.HandleFunc("/stop", func(w http.ResponseWriter, q *http.Request) {
		if allowed(w, q, http.MethodPost) {
			go r.stop(q.URL.Query().Get("how"))
			w.WriteHeader(http.StatusNoContent)
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(l) }()
	return l, nil
}

func (r *runner) stop(how string) {
	r.mu.Lock()
	p := r.proc
	r.stopping = true
	r.mu.Unlock()
	if p == nil {
		return
	}
	switch how {
	case "force":
		p.stopping.CompareAndSwap(0, time.Now().Unix())
		if err := p.end(); err != nil {
			r.logf("%v", err)
		}
	case "lock":
		_ = p.shutDown()
		if !p.gone(25 * time.Second) {
			_ = p.end()
		}
	default:
		if err := p.shutDown(); err != nil {
			r.logf("%v", err)
		}
	}
}

func (r *runner) arguments(args []string) ([]string, []string, error) {
	delay := reconnectShort
	flags := ",werror=stop,rerror=stop"
	if r.nvme() {
		delay, flags = reconnectLong, ""
	}
	disk := diskSpec(r.disk, "ecdisk", r.job.Session.Token, delay) + flags
	vars := diskSpec(r.vars, "ecvars", r.job.Session.Token, reconnectLong)
	out := make([]string, 0, len(args)+4)
	found := 0
	for _, a := range args {
		switch {
		case strings.HasSuffix(a, "format=qcow2,file="+diskMark):
			a = strings.TrimSuffix(a, "format=qcow2,file="+diskMark) + disk
			found++
		case strings.HasPrefix(a, "if=pflash") && strings.HasSuffix(a, ",file="+varsMark):
			a = "if=pflash,unit=1," + vars
			found++
		}
		out = append(out, a)
	}
	if found == 0 || strings.Contains(strings.Join(out, " "), "@espcrypt") {
		return nil, nil, errors.New("the disk of this machine could not be connected")
	}
	return out, []string{"ecdisk", r.job.DiskKey, "ecvars", r.job.VarsKey}, nil
}

const (
	diskMark = "@espcrypt-disk"
	varsMark = "@espcrypt-vars"
)

func (r *runner) nvme() bool { return isWindows(r.job.VM) && r.job.VM.Arch == "aarch64" }

func (r *runner) once(ctx context.Context, ready func()) (bool, error) {
	r.mu.Lock()
	stopping := r.stopping // switched off during its restart
	r.mu.Unlock()
	if stopping {
		return false, nil
	}
	vm := r.job.VM
	info := Detect()
	paths := Paths{Disk: diskMark, DiscFirst: r.job.Blank || vm.BootDisc, Shares: r.job.Shares}
	if vm.ISO != "" {
		if _, err := os.Stat(vm.ISO); err == nil {
			paths.ISO = vm.ISO
		}
	}
	stick, err := windowsStick(vm, paths.DiscFirst)
	if err != nil {
		return false, err
	}
	if len(stick) > 0 && paths.ISO != "" {
		dir := filepath.Join(CacheDir(), "unattend-"+vm.ID)
		if err := writeStick(dir, stick); err != nil {
			return false, fmt.Errorf("could not prepare the Windows setup files: %w", err)
		}
		paths.Unattend = dir
		defer os.RemoveAll(dir)
	}
	if paths.UEFI, err = findUEFI(vm.Arch); err != nil {
		return false, err
	}
	if paths.UEFI.Code != "" && paths.UEFI.VarsSize > 0 {
		paths.Vars = varsMark
	}
	p := &proc{done: make(chan struct{}), since: time.Now(), slow: accelFor(vm.Arch) == "tcg"}
	launchVM, notes := thisHost(info).fit(vm)
	for _, n := range notes {
		r.logf("%s", n)
	}
	serial, seedPort := "", 0
	first := vm.Auto && !vm.Seeded
	seeded := make(chan struct{})
	isReady := func() { p.once.Do(func() { close(seeded) }) }
	if first {
		if seedPort, err = freePort(); err != nil {
			return false, err
		}
		if p.seed = (&Manager{}).seedServer(vm, seedPort, p, isReady); p.seed == nil {
			return false, errors.New("could not prepare the automatic install")
		}
		defer p.seed.Close()
		if launchVM.GPU != "passthrough" {
			p.setup, launchVM.GPU = true, "none"
			serial = filepath.Join(CacheDir(), "serial-"+vm.ID+".log")
			_ = os.Remove(serial)
			p.serial = serial
			defer os.Remove(serial)
		}
	}
	launch, err := BuildLaunch(launchVM, paths, seedPort, first, serial)
	if err != nil {
		return false, err
	}
	if p.sockets = launch.sockets(vm, r.job.InApp); p.sockets == nil {
		p.sockets = &sockets{}
	}
	defer p.sockets.close()
	args, secrets, err := r.arguments(launch.Args)
	if err != nil {
		return false, err
	}
	cmd := noConsole(exec.Command(WindowBinary(launch.Binary, vm)))
	done, err := giveSecrets(cmd, secrets)
	if err != nil {
		return false, err
	}
	defer done()
	cmd.Args = append(cmd.Args, append(WindowArgs(launch.Binary, args), secretArgs(cmd, secrets)...)...)
	var said tail
	cmd.Stderr = &said
	if p.qmp, err = attachMonitor(cmd, &said); err != nil {
		return false, err
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	p.cmd, p.pid, p.control = cmd, cmd.Process.Pid, p.sockets.control
	r.mu.Lock()
	r.proc, r.held = p, false
	stopping = r.stopping
	r.run.Qemu, r.run.Screen, r.run.Agent = cmd.Process.Pid, p.sockets.screen, p.sockets.agent
	_ = writeJSON(runFile(r.run.ID), r.run)
	r.mu.Unlock()
	var exit error
	go func() { exit = cmd.Wait(); close(p.done) }()
	if stopping {
		_ = p.end()
		return false, nil
	}
	if err := r.boot(p, &said); err != nil {
		return false, err
	}
	done()
	if first {
		go watchSetup(p, isReady)
		r.set(runSetup, "")
	} else {
		r.set(runRunning, "")
	}
	ready()
	if vm.OS == "windows" && paths.ISO != "" && paths.DiscFirst {
		go pressAnyKey(p.qmp, p.done)
	}
	if vm.BootDisc {
		r.job.VM.BootDisc = false
		r.save(ctx)
	}
	watching, stopWatching := context.WithCancel(ctx)
	defer stopWatching()
	go r.watchDisk(watching, p, first)
	again := false
	for {
		select {
		case <-seeded:
			seeded = nil
			again = true
			r.logf("the system is set up; restarting into it")
			r.job.VM.Seeded, r.job.Blank = true, false
			r.save(ctx)
			go func() {
				_ = p.run("system_powerdown")
				if !p.gone(10 * time.Second) {
					agentShutdown(p.agent())
					if !p.gone(50 * time.Second) {
						_ = p.end()
					}
				}
			}()
		case err := <-r.dead:
			_ = p.cmd.Process.Kill()
			<-p.done
			if errors.Is(err, server.ErrRestarted) {
				return false, errors.New("the server restarted, so this machine was switched off to protect its disk. Start it again")
			}
			return false, fmt.Errorf("%w, so this machine was switched off here", server.ErrLost)
		case <-p.done:
			r.mu.Lock()
			stopping := r.stopping
			r.proc = nil
			r.mu.Unlock()
			if exit != nil && !stopping && !again {
				return false, fmt.Errorf("the machine stopped by itself: %s", said.last(exit))
			}
			return again && !stopping, nil
		}
	}
}

type tail struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 8192 {
		t.buf = bytes.Clone(t.buf[len(t.buf)-4096:])
	}
	return len(p), nil
}

func (t *tail) last(err error) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	lines := strings.Split(strings.TrimSpace(string(t.buf)), "\n")
	if n := len(lines); n > 3 {
		lines = lines[n-3:]
	}
	if text := strings.TrimSpace(strings.Join(lines, " ")); text != "" {
		return text
	}
	return err.Error()
}

func (r *runner) boot(p *proc, said *tail) error {
	till := time.Now().Add(60 * time.Second)
	for {
		select {
		case <-p.done:
			return fmt.Errorf("QEMU did not start: %s", said.last(errors.New("it stopped right away")))
		case err := <-r.dead:
			_ = p.cmd.Process.Kill()
			<-p.done
			return err
		case <-time.After(150 * time.Millisecond):
		}
		if s := p.qmp.status(); s != "" {
			return nil
		}
		if time.Now().After(till) {
			_ = p.cmd.Process.Kill()
			<-p.done
			return errors.New("QEMU did not answer")
		}
	}
}

func (r *runner) save(ctx context.Context) {
	vm := r.job.VM
	vm.Rev, vm.Changed = vm.Rev+1, time.Now().UnixMilli()
	sealed, err := server.SealConfig(r.job.ConfigKey, server.Machines, vm.ID, driveOf(vm))
	if err == nil {
		c, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		err = r.link.Config(c, sealed)
	}
	if err != nil {
		r.logf("the settings could not be saved: %v", err)
		return
	}
	r.job.VM = vm
}

func (r *runner) watchDisk(ctx context.Context, p *proc, setup bool) {
	normal := func() {
		if setup {
			r.set(runSetup, "")
		} else {
			r.set(runRunning, "")
		}
	}
	tries := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case <-time.After(time.Second):
		}
		r.mu.Lock()
		stopping, held := r.stopping, r.held
		r.mu.Unlock()
		if !r.link.Up() {
			if stopping {
				continue
			}
			text := "The server does not answer. The machine waits and goes on by itself"
			if reason := r.link.Reason(); reason != "" {
				text += " (" + reason + ")"
			}
			r.set(runWaiting, text)
			if r.nvme() && !held {
				r.mu.Lock()
				r.held = true
				r.mu.Unlock()
				go func() { _ = p.qmp.run("stop") }()
			}
			continue
		}
		status := p.qmp.status()
		switch {
		case status == "io-error" || held && status == "paused":
			tries++
			if held {
				r.mu.Lock()
				r.held = false
				r.mu.Unlock()
			}
			if tries > 5 {
				r.set(runPaused, "The disk on the server gives an error. It may be full. The machine waits and tries again")
				if tries%5 != 0 {
					continue
				}
			}
			_ = p.qmp.run("cont")
		case status == "running":
			tries = 0
			normal()
		}
	}
}

func driveOf(vm VM) driveFile {
	return driveFile{Format: fileFormat, Version: max(vm.Layout, layoutOld), Rev: vm.Rev, Changed: vm.Changed, Machine: configOf(vm)}
}

func (s RunState) call(method, path string, into any) error {
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", s.Port, path), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return errors.New(resp.Status)
	}
	if into == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(into)
}

func (s RunState) Status() (RunStatus, bool) {
	var st RunStatus
	err := s.call(http.MethodGet, "/status", &st)
	return st, err == nil
}

func (s RunState) Stop(how string) error { return s.call(http.MethodPost, "/stop?how="+how, nil) }

func Running() []RunState {
	files, _ := filepath.Glob(filepath.Join(runDir(), "*.json"))
	var out []RunState
	for _, f := range files {
		var s RunState
		if data, err := os.ReadFile(f); err == nil && json.Unmarshal(data, &s) == nil && idRe.MatchString(s.ID) {
			out = append(out, s)
		}
	}
	return out
}

func findRun(id string) (RunState, bool) {
	for _, s := range Running() {
		if s.ID == id {
			return s, true
		}
	}
	return RunState{}, false
}

func spawn(j job) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	cmd := detached(exec.Command(exe, RunnerArg))
	cmd.Dir = os.TempDir()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, werr := stdin.Write(append(data, '\n'))
	clear(data)
	_ = stdin.Close()
	got := make(chan answer, 1)
	go func() {
		var a answer
		line, err := bufio.NewReader(stdout).ReadBytes('\n')
		if err != nil || json.Unmarshal(line, &a) != nil {
			a = answer{Error: "the machine stopped before it was started"}
		}
		got <- a
		_ = cmd.Wait()
	}()
	if werr != nil {
		return werr
	}
	a := <-got
	switch {
	case a.OK:
		return nil
	case a.Lost:
		return server.ErrLost
	}
	return errors.New(a.Error)
}
