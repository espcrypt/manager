package vmachine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"espcrypt/internal/vault"
)

// hereRun is what this computer remembers about a machine that runs, so that it
// can always be switched off: also from another espcrypt than the one that
// started it, and after that one crashed or was closed.
type hereRun struct {
	ID         string `json:"id"`
	Qemu       int    `json:"qemu"`
	Began      string `json:"began"` // tells a process apart from a later one with its number
	Owner      int    `json:"owner"`
	OwnerBegan string `json:"ownerBegan"`
	Dir        string `json:"dir"`
	Control    string `json:"control"`
	Screen     string `json:"screen"`
	Agent      string `json:"agent"`
	Serial     string `json:"serial"`
	Seed       int    `json:"seed"`
	Setup      bool   `json:"setup"`
	Slow       bool   `json:"slow"`
	Started    int64  `json:"started"`
}

func hereDir() string {
	d := filepath.Join(vault.ConfigDir(), "vm-here")
	_ = os.MkdirAll(d, 0o700)
	return d
}

func hereFile(id string) string { return filepath.Join(hereDir(), id+".json") }

func (h hereRun) alive() bool {
	return isQemu(h.Qemu) && (h.Began == "" || h.Began == began(h.Qemu))
}

func (h hereRun) owned() bool {
	return h.Owner > 0 && alive(h.Owner) && h.OwnerBegan == began(h.Owner)
}

func (h hereRun) save() { _ = writeJSON(hereFile(h.ID), h) }

func (h *hereRun) take() { h.Owner, h.OwnerBegan = os.Getpid(), began(os.Getpid()) }

// recover finds the machines that run here without this process having started
// them.
func (m *Manager) recover() {
	files, _ := filepath.Glob(filepath.Join(hereDir(), "*.json"))
	for _, name := range files {
		var h hereRun
		data, err := os.ReadFile(name)
		if err != nil || json.Unmarshal(data, &h) != nil || !idRe.MatchString(h.ID) || h.ID+".json" != filepath.Base(name) {
			continue
		}
		m.mu.Lock()
		_, known := m.running[h.ID]
		known = known || m.restarting[h.ID] || m.starting[h.ID]
		m.mu.Unlock()
		if known {
			continue
		}
		if !h.alive() {
			if !h.owned() {
				h.forget()
			}
			continue
		}
		vm, err := m.Store.Get(h.ID)
		if err != nil {
			continue
		}
		p := &proc{pid: h.Qemu, began: h.Began, control: h.Control, setup: h.Setup, slow: h.Slow, serial: h.Serial, since: time.Unix(h.Started, 0),
			sockets: &sockets{dir: h.Dir, control: h.Control, screen: h.Screen, agent: h.Agent}, done: make(chan struct{})}
		m.mu.Lock()
		if _, ok := m.running[h.ID]; ok {
			m.mu.Unlock()
			continue
		}
		m.running[h.ID] = p
		m.mu.Unlock()
		go m.follow(vm, p, h)
	}
}

// forget cleans up after a machine that no longer runs.
func (h hereRun) forget() {
	_ = os.Remove(hereFile(h.ID))
	// Only a folder that sockets made.
	if strings.HasPrefix(filepath.Base(h.Dir), "ecs") && filepath.Dir(h.Dir) == filepath.Clean(os.TempDir()) {
		_ = os.RemoveAll(h.Dir)
	}
}

// follow waits for the end of a machine that another espcrypt started. When that
// espcrypt is gone, this one does its work.
func (m *Manager) follow(vm VM, p *proc, h hereRun) {
	mine := false
	if p.setup {
		go watchSetup(p, func() {}) // only to see how it goes
	}
	for i := 0; h.isStill(i); i++ {
		if !mine && i%7 == 0 && !h.owned() {
			mine = true
			h.take()
			h.save()
			if p.setup {
				done := func() { p.once.Do(func() { go m.finishSetup(vm.ID, p) }) }
				if s := m.seedServer(vm, h.Seed, p, done); s != nil {
					defer s.Close()
				}
				go watchSetup(p, done)
			}
		}
		time.Sleep(700 * time.Millisecond)
	}
	close(p.done)
	m.mu.Lock()
	delete(m.running, h.ID)
	restarting := m.restarting[h.ID]
	m.mu.Unlock()
	if mine {
		h.forget()
		if !restarting {
			m.lockAfter(vm)
		}
	}
	m.changed()
}

// isStill is the cheap check of every moment, with a thorough one now and then.
func (h hereRun) isStill(round int) bool {
	if round%14 == 13 {
		return h.alive()
	}
	return alive(h.Qemu)
}

func (m *Manager) lockAfter(vm VM) {
	if now, err := m.Store.Get(vm.ID); err == nil {
		vm = now
	}
	if view, err := m.Vaults.Get(vm.VaultID); !vm.LockAfter || err != nil || !view.Mounted {
		return
	}
	if err := m.Vaults.Lock(context.Background(), vm.VaultID); err != nil {
		m.logf("warn", "[VM] The drive of %s stays unlocked: %v", vm.Name, err)
	}
}

// find is a machine that runs on this computer, whoever started it.
func (m *Manager) find(id string) *proc {
	m.recover()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running[id]
}

// ---- switching off ----

func (p *proc) run(command string) error {
	if p.qmp != nil && p.qmp.run(command) == nil {
		return nil
	}
	return runAt(p.control, command)
}

func (p *proc) gone(wait time.Duration) bool {
	select {
	case <-p.done:
		return true
	case <-time.After(wait):
		return false
	}
}

func (p *proc) kill() {
	if p.cmd != nil {
		_ = p.cmd.Process.Kill()
	} else if (hereRun{Qemu: p.pid, Began: p.began}).alive() {
		killPID(p.pid)
	}
}

// end switches a machine off at once, whatever it is doing.
func (p *proc) end() error {
	go func() { _ = p.run("quit") }()
	if p.gone(3 * time.Second) {
		return nil
	}
	p.kill()
	if p.gone(8 * time.Second) {
		return nil
	}
	return errors.New("the machine could not be switched off: this computer does not end its QEMU")
}

const setupStopWait = 20 * time.Second

// shutDown asks the system in a machine to shut down: with its power button, and
// when it does not listen to that, through its agent. While it is still being
// set up nothing is lost yet, so then the power goes off after a while.
func (p *proc) shutDown() error {
	p.stopping.CompareAndSwap(0, time.Now().Unix())
	err := p.run("system_powerdown")
	go func() {
		if p.gone(6 * time.Second) {
			return
		}
		agentShutdown(p.agent())
		if p.setup && !p.gone(setupStopWait-6*time.Second) {
			_ = p.end()
		}
	}()
	if err != nil && !p.setup && p.agent() == "" {
		return errors.New("the machine does not react. Switch it off with Force stop")
	}
	return nil
}

func (p *proc) agent() string {
	if p.sockets == nil {
		return ""
	}
	return p.sockets.agent
}

// agentShutdown gives no answer: the agent has none either when it works.
func agentShutdown(path string) {
	if path == "" {
		return
	}
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = c.Write([]byte("{\"execute\":\"guest-shutdown\",\"arguments\":{\"mode\":\"powerdown\"}}\n"))
	_, _ = bufio.NewReader(c).ReadByte()
}

// ---- the automatic setup ----

var (
	finishedRe = regexp.MustCompile(`Cloud-init v\. \S+ finished at .*Datasource (DataSource\w+)`)
	cloudRe    = regexp.MustCompile(`^(\[\s*[0-9.]+\]\s*)?(cloud-init\[\d+\]:\s*)?`)
	ansi       = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\r`)
)

const (
	noSettings  = "The system started, but it did not pick up its settings, so there is no user in it yet. Turn it off and start it again."
	noProgress  = "Nothing happened for a long time. Turn it off and start it again: the setup then begins anew."
	noSystem    = "Nothing on its drive can start, so there is nothing to wait for. This happens when the processor type was changed after the machine was made. Delete it and make a new one."
	settingsMax = 10 * time.Minute
	quietMax    = 45 * time.Minute
)

// noBoot is what the UEFI firmware says when it has tried everything.
const noBoot = "No bootable option or device was found"

func serialTail(name string, most int64) (string, int64) {
	f, err := os.Open(name)
	if err != nil {
		return "", 0
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0
	}
	off := max(st.Size()-most, 0)
	buf := make([]byte, st.Size()-off)
	n, _ := f.ReadAt(buf, off)
	return ansi.ReplaceAllString(string(buf[:n]), ""), st.Size()
}

// watchSetup notices that a setup is ready when the machine could not tell, and
// that it will never be.
func watchSetup(p *proc, done func()) {
	if p.serial == "" {
		return
	}
	patience := time.Duration(1)
	if p.slow {
		patience = 5
	}
	var size int64
	var ready, idle time.Time
	grew := time.Now()
	for !p.gone(2 * time.Second) {
		text, now := serialTail(p.serial, 64<<10)
		if now != size {
			size, grew = now, time.Now()
		}
		if strings.Contains(text, "DataSourceNoCloud") {
			p.fetched.Store(true)
		}
		why, source := "", ""
		if m := finishedRe.FindStringSubmatch(text); m != nil {
			source = m[1]
		}
		// It can have asked for its settings and still go on without them.
		if strings.Contains(text, noBoot) {
			why = noSystem
		} else if p.fetched.Load() && source != "DataSourceNone" {
			if strings.HasPrefix(source, "DataSourceNoCloud") {
				if ready.IsZero() {
					ready = time.Now()
				} else if time.Since(ready) > 20*time.Second {
					done()
					return
				}
			}
			if time.Since(grew) > patience*quietMax {
				why = noProgress
			}
		} else {
			if idle.IsZero() && (source != "" || strings.Contains(text, " login:")) {
				idle = time.Now()
			}
			if !idle.IsZero() && time.Since(idle) > patience*45*time.Second || time.Since(p.since) > patience*settingsMax {
				why = noSettings
			}
		}
		p.stalled.Store(&why)
	}
}

func (p *proc) stall() string {
	if s := p.stalled.Load(); s != nil && p.setup {
		return *s
	}
	return ""
}

func setupText(p *proc) string {
	text := fmt.Sprintf("Setting up · %d min", int(time.Since(p.since).Minutes()))
	if p.stopping.Load() > 0 {
		return "Turning off"
	}
	if p.serial == "" {
		return text
	}
	tail, _ := serialTail(p.serial, 4096)
	lines := strings.Split(tail, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(controlRe.ReplaceAllString(cloudRe.ReplaceAllString(strings.TrimSpace(lines[i]), ""), " "))
		// The prompt to sign in is no news: the setup goes on behind it.
		if len(line) <= 6 || strings.HasSuffix(line, " login:") {
			continue
		}
		if r := []rune(line); len(r) > 90 {
			line = string(r[:90])
		}
		return text + " · " + line
	}
	return text
}

// stoppingFor is how many seconds ago the machine was asked to switch off, at
// least 1, or 0 when it was not.
func (p *proc) stoppingFor() int {
	at := p.stopping.Load()
	if at == 0 {
		return 0
	}
	return max(int(time.Now().Unix()-at), 1)
}
