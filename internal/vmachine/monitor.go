package vmachine

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"sync"
	"time"
)

// monitor controls QEMU through its own input and output. There is no network
// port on purpose: a machine with NAT reaches every port of this computer, and
// whoever controls QEMU can read and write files here.
//
// One command at a time, and the next one only after the answer: on Windows QEMU
// drops what comes in while it is still busy with the line before. The very first
// command after qmp_capabilities got lost that way, which was mostly the one to
// switch the machine off.
type monitor struct {
	turn    chan struct{}
	hello   chan struct{}
	ready   bool // only touched by whoever has the turn
	in      io.Writer
	mu      sync.Mutex
	next    int64
	waiting map[int64]chan qmpReply
	garbled chan struct{}
	gone    bool
}

type qmpReply struct {
	ID     *int64          `json:"id"`
	Return json.RawMessage `json:"return"`
	Error  *struct {
		Desc string `json:"desc"`
	} `json:"error"`
	Greeting json.RawMessage `json:"QMP"`
}

const (
	qmpBusy   = 16
	qmpAnswer = 3 * time.Second
)

var errNoAnswer = errors.New("QEMU does not answer")

// attachMonitor connects a monitor to a QEMU that has not started yet. What
// QEMU prints besides answers goes to other.
func attachMonitor(cmd *exec.Cmd, other io.Writer) (*monitor, error) {
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	return newMonitor(in, out, other), nil
}

func newMonitor(in io.Writer, out io.Reader, other io.Writer) *monitor {
	m := &monitor{in: in, turn: make(chan struct{}, 1), hello: make(chan struct{}), garbled: make(chan struct{}, 1), waiting: map[int64]chan qmpReply{}}
	go m.read(out, other)
	return m
}

func (m *monitor) read(out io.Reader, other io.Writer) {
	r := bufio.NewReader(out)
	greeted := false
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			break
		}
		var a qmpReply
		if json.Unmarshal(line, &a) != nil {
			if other != nil {
				_, _ = other.Write(line)
			}
			continue
		}
		if a.Greeting != nil && !greeted {
			greeted = true
			close(m.hello)
			continue
		}
		if a.ID == nil {
			if a.Error != nil { // it could not read the command
				select {
				case m.garbled <- struct{}{}:
				default:
				}
			}
			continue
		}
		m.mu.Lock()
		if c := m.waiting[*a.ID]; c != nil {
			c <- a
			delete(m.waiting, *a.ID)
		}
		m.mu.Unlock()
	}
	m.mu.Lock()
	m.gone = true
	for id, c := range m.waiting {
		close(c)
		delete(m.waiting, id)
	}
	m.mu.Unlock()
}

func (m *monitor) send(command string, arguments any) (chan qmpReply, error) {
	m.mu.Lock()
	// Unanswered commands pile up when QEMU hangs; writing more would block.
	if m.gone || len(m.waiting) >= qmpBusy {
		m.mu.Unlock()
		return nil, errNoAnswer
	}
	m.next++
	id := m.next
	c := make(chan qmpReply, 1)
	m.waiting[id] = c
	m.mu.Unlock()
	request := map[string]any{"execute": command, "id": id}
	if arguments != nil {
		request["arguments"] = arguments
	}
	line, err := json.Marshal(request)
	if err == nil {
		_, err = m.in.Write(append(line, '\n'))
	}
	if err != nil {
		m.mu.Lock()
		delete(m.waiting, id)
		m.mu.Unlock()
		return nil, err
	}
	return c, nil
}

// exchange sends a command until QEMU understood it, and waits for the answer.
func (m *monitor) exchange(command string, arguments any, late <-chan time.Time) (qmpReply, error) {
	for {
		select {
		case <-m.garbled:
		default:
		}
		c, err := m.send(command, arguments)
		if err != nil {
			return qmpReply{}, err
		}
		select {
		case a, ok := <-c:
			if !ok {
				return a, errNoAnswer
			}
			// QEMU listens again a moment after its answer.
			time.Sleep(5 * time.Millisecond)
			return a, nil
		case <-m.garbled:
			time.Sleep(50 * time.Millisecond)
		case <-late:
			return qmpReply{}, errNoAnswer
		}
	}
}

// ask runs a command and decodes its answer; into may be nil.
func (m *monitor) ask(command string, arguments, into any) error {
	timer := time.NewTimer(qmpAnswer)
	defer timer.Stop()
	select {
	case m.turn <- struct{}{}:
	case <-timer.C:
		return errNoAnswer
	}
	defer func() { <-m.turn }()
	if !m.ready {
		select {
		case <-m.hello:
		case <-timer.C:
			return errNoAnswer
		}
		if _, err := m.exchange("qmp_capabilities", nil, timer.C); err != nil {
			return err
		}
		m.ready = true
	}
	a, err := m.exchange(command, arguments, timer.C)
	switch {
	case err != nil:
		return err
	case a.Error != nil:
		return fmt.Errorf("QEMU: %s", a.Error.Desc)
	case into != nil:
		return json.Unmarshal(a.Return, into)
	}
	return nil
}

func (m *monitor) run(command string) error { return m.ask(command, nil, nil) }

// status is the state QEMU says it is in, empty when it does not answer.
func (m *monitor) status() string {
	var s struct {
		Status string `json:"status"`
	}
	if m.ask("query-status", nil, &s) != nil {
		return ""
	}
	return s.Status
}

// runAt gives a command to a QEMU that this process did not start, through its
// control socket.
func runAt(path, command string) error {
	if path == "" {
		return errNoAnswer
	}
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return errNoAnswer
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * qmpAnswer))
	return newMonitor(c, c, nil).run(command)
}
