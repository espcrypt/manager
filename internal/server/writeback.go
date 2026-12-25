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
// A barrier does not wait: it only sees to it that nothing after it reaches the
// server before everything in front of it has. So whatever happens, the server
// has the vault as it was at some moment, never a later write without an
// earlier one that it builds on.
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
	epoch   uint64 // how many barriers there were
	stuck   error // sending fails at the moment
	dead    error // sending will never work again
	ending  bool

	// How fast it goes: sent bytes since then, and the bytes per second before.
	since time.Time
	sent  int
	speed float64
}

type pendingWrite struct {
	off  int64
	data []byte
	seq  uint64
	// Writes of a later epoch wait until all of an earlier one are there.
	epoch uint64
	sent  bool // on its way: the data may not change any more
}

const (
	writeDepth  = 16
	writeMerge  = 1 << 20
	writeMemory = 16 << 20
	// No more waits than goes out in this time: macOS gives up on a disk that
	// is silent for long.
	writeWait = 3 * time.Second
)

func newWriteBack(send func([]byte, int64) error) *writeBack {
	w := &writeBack{send: send}
	w.change = sync.NewCond(&w.mu)
	return w
}

// room is how much may wait. With w.mu.
func (w *writeBack) room() int {
	if w.speed == 0 {
		return writeMemory / 2
	}
	return int(min(max(w.speed*writeWait.Seconds(), writeMemory/4), writeMemory))
}

// measure keeps the speed up to date. With w.mu.
func (w *writeBack) measure(n int) {
	w.sent += n
	if took := time.Since(w.since); took > 300*time.Millisecond {
		now := float64(w.sent) / took.Seconds()
		if w.speed > 0 {
			now = (now + w.speed) / 2
		}
		w.speed, w.sent, w.since = now, 0, time.Now()
	}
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
		if p != nil && p.epoch != w.epoch {
			p = nil // the barrier keeps the two in order
		}
		if p != nil && !p.sent && p.holds(off, len(data)) {
			copy(p.data[off-p.off:], data)
			return nil
		}
		// The server may do two writes in any order, so writes to the same
		// place go one after the other.
		if p == nil && (w.bytes == 0 || w.bytes+len(data) <= w.room()) {
			break
		}
		if w.stuck != nil {
			return w.stuck
		}
		w.change.Wait()
	}
	if w.bytes == 0 {
		w.since, w.sent = time.Now(), 0
	}
	w.bytes += len(data)
	if n := len(w.waiting); n > 0 {
		if p := w.waiting[n-1]; !p.sent && p.epoch == w.epoch && p.off+int64(len(p.data)) == off && len(p.data)+len(data) <= writeMerge {
			p.data = append(p.data, data...)
			return nil
		}
	}
	w.seq++
	w.waiting = append(w.waiting, &pendingWrite{off: off, data: append([]byte(nil), data...), seq: w.seq, epoch: w.epoch})
	w.start()
	return nil
}

// next is the oldest write that may go out now, if any. With w.mu.
func (w *writeBack) next() *pendingWrite {
	for _, p := range w.waiting {
		if p.epoch != w.waiting[0].epoch {
			break
		}
		if !p.sent {
			return p
		}
	}
	return nil
}

// start adds a worker when there is something for it to do. With w.mu.
func (w *writeBack) start() {
	if w.busy < writeDepth && w.next() != nil {
		w.busy++
		go w.work()
	}
}

// barrier keeps the writes after it behind those before it, without waiting.
func (w *writeBack) barrier() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if n := len(w.waiting); n > 0 && w.waiting[n-1].epoch == w.epoch {
		w.epoch++
	}
	return w.failed()
}

func (w *writeBack) work() {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { w.busy--; w.change.Broadcast() }()
	for {
		p := w.next()
		if p == nil || w.dead != nil {
			return
		}
		p.sent = true
		w.start()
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
		w.measure(len(p.data))
		w.change.Broadcast()
	}
}

// pending copies the parts of this range that are not on the server yet, oldest
// first.
func (w *writeBack) pending(off int64, n int) []patch {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []patch
	for _, p := range w.waiting {
		from, to := max(p.off, off), min(p.off+int64(len(p.data)), off+int64(n))
		if from < to {
			out = append(out, patch{from, append([]byte(nil), p.data[from-p.off:to-p.off]...)})
		}
	}
	return out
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
