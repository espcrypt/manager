package server

import (
	"errors"
	"sync"
	"time"
)

// writeBack sends the writes of a live vault to the server many at a time.
// A write is answered as soon as it is in here, like the write cache of a real
// disk; flush waits until everything before it is on the server. Without this
// every block waits for the network, which makes a fast connection slow.
//
// Nothing is dropped when the server is gone for long: the callers get the
// error, and the writes stay here and go out when the server is back.
type writeBack struct {
	send func(p []byte, off int64) error

	mu      sync.Mutex
	change  *sync.Cond
	waiting []*pendingWrite // everything that is not on the server, oldest first
	bytes   int
	busy    int
	seq     uint64
	stuck   error // sending fails at the moment
	dead    error // sending will never work again
	ending  bool
}

type pendingWrite struct {
	off  int64
	data []byte
	seq  uint64
	sent bool // on its way: the data may not change any more
}

const (
	writeDepth  = 16
	writeMerge  = 1 << 20
	writeMemory = 16 << 20
)

func newWriteBack(send func([]byte, int64) error) *writeBack {
	w := &writeBack{send: send}
	w.change = sync.NewCond(&w.mu)
	return w
}

func (w *writeBack) failed() error {
	if w.dead != nil {
		return w.dead
	}
	return w.stuck
}

// overlap finds the newest pending write that shares bytes with this range.
func (w *writeBack) overlap(off int64, n int) *pendingWrite {
	for i := len(w.waiting) - 1; i >= 0; i-- {
		if p := w.waiting[i]; off < p.off+int64(len(p.data)) && p.off < off+int64(n) {
			return p
		}
	}
	return nil
}

func (p *pendingWrite) holds(off int64, n int) bool {
	return off >= p.off && off+int64(n) <= p.off+int64(len(p.data))
}

func (w *writeBack) write(data []byte, off int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		if w.dead != nil {
			return w.dead
		}
		p := w.overlap(off, len(data))
		if p != nil && !p.sent && p.holds(off, len(data)) {
			copy(p.data[off-p.off:], data)
			return nil
		}
		// The server may do two writes in any order, so writes to the same
		// place go one after the other.
		if p == nil && (w.bytes == 0 || w.bytes+len(data) <= writeMemory) {
			break
		}
		if w.stuck != nil {
			return w.stuck
		}
		w.change.Wait()
	}
	w.bytes += len(data)
	if n := len(w.waiting); n > 0 {
		if p := w.waiting[n-1]; !p.sent && p.off+int64(len(p.data)) == off && len(p.data)+len(data) <= writeMerge {
			p.data = append(p.data, data...)
			return nil
		}
	}
	w.seq++
	w.waiting = append(w.waiting, &pendingWrite{off: off, data: append([]byte(nil), data...), seq: w.seq})
	if w.busy < writeDepth {
		w.busy++
		go w.work()
	}
	return nil
}

func (w *writeBack) work() {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { w.busy--; w.change.Broadcast() }()
	for {
		var p *pendingWrite
		for _, x := range w.waiting {
			if !x.sent {
				p = x
				break
			}
		}
		if p == nil || w.dead != nil {
			return
		}
		p.sent = true
		for {
			w.mu.Unlock()
			err := w.send(p.data, p.off)
			w.mu.Lock()
			if err == nil {
				break
			}
			if w.dead == nil && (w.ending || errors.Is(err, ErrLost) || errors.Is(err, ErrClosed)) {
				w.dead = err
			}
			w.stuck = err
			w.change.Broadcast()
			for i := 0; i < 20 && w.dead == nil && !w.ending; i++ {
				w.mu.Unlock()
				time.Sleep(100 * time.Millisecond)
				w.mu.Lock()
			}
			if w.dead != nil {
				return
			}
		}
		w.stuck = nil
		for i, x := range w.waiting {
			if x == p {
				w.waiting = append(w.waiting[:i], w.waiting[i+1:]...)
				break
			}
		}
		w.bytes -= len(p.data)
		w.change.Broadcast()
	}
}

// read fills p when a pending write holds all of it. Otherwise it waits until
// no pending write touches this range, so the server has the newest bytes.
func (w *writeBack) read(p []byte, off int64) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		x := w.overlap(off, len(p))
		if x == nil {
			return false, nil
		}
		if x.holds(off, len(p)) {
			copy(p, x.data[off-x.off:])
			return true, nil
		}
		if err := w.failed(); err != nil {
			return false, err
		}
		w.change.Wait()
	}
}

// flush waits until every write from before this call is on the server.
func (w *writeBack) flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	last := w.seq
	for {
		if w.dead != nil {
			return w.dead
		}
		if len(w.waiting) == 0 || w.waiting[0].seq > last {
			return nil
		}
		if w.stuck != nil {
			return w.stuck
		}
		w.change.Wait()
	}
}

// end makes a failing write final instead of trying it again.
func (w *writeBack) end() {
	w.mu.Lock()
	w.ending, w.stuck = true, nil
	w.change.Broadcast()
	w.mu.Unlock()
}
