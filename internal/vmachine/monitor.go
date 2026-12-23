package vmachine

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"
)

// monitor controls QEMU through its own input and output. There is no network
// port on purpose: a machine with NAT reaches every port of this computer, and
// whoever controls QEMU can read and write files here.
type monitor struct {
	mu      sync.Mutex
	in      io.Writer
	next    int64
	waiting map[int64]chan qmpReply
	gone    bool
}

type qmpReply struct {
	ID     *int64          `json:"id"`
	Return json.RawMessage `json:"return"`
	Error  *struct {
		Desc string `json:"desc"`
	} `json:"error"`
}

const qmpBusy = 16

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
	m := &monitor{in: in, waiting: map[int64]chan qmpReply{}}
	go m.read(out, other)
	return m
}

func (m *monitor) read(out io.Reader, other io.Writer) {
	r := bufio.NewReader(out)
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
		if a.ID == nil {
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
	defer m.mu.Unlock()
	// Unanswered commands pile up when QEMU hangs; writing more would block.
	if m.gone || len(m.waiting) >= qmpBusy {
		return nil, errNoAnswer
	}
	if m.next == 0 {
		m.next++
		if _, err := io.WriteString(m.in, `{"execute":"qmp_capabilities"}`+"\n"); err != nil {
			return nil, err
		}
	}
	id := m.next
	m.next++
	request := map[string]any{"execute": command, "id": id}
	if arguments != nil {
		request["arguments"] = arguments
	}
	line, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if _, err := m.in.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	c := make(chan qmpReply, 1)
	m.waiting[id] = c
	return c, nil
}

// ask runs a command and decodes its answer; into may be nil.
func (m *monitor) ask(command string, arguments, into any) error {
	c, err := m.send(command, arguments)
	if err != nil {
		return err
	}
	select {
	case a, ok := <-c:
		switch {
		case !ok:
			return errNoAnswer
		case a.Error != nil:
			return fmt.Errorf("QEMU: %s", a.Error.Desc)
		case into != nil:
			return json.Unmarshal(a.Return, into)
		}
		return nil
	case <-time.After(3 * time.Second):
		return errNoAnswer
	}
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
