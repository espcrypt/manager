package server

import "sync"

// readCache keeps what was read last from a live vault and reads ahead of a
// program that reads on. VeraCrypt asks for one small block at a time, also
// while it writes (it reads the rest of a page before it changes a part), and
// each of those would wait for the network.
//
// Every write goes through here too, so the cache always has the newest bytes.
type readCache struct {
	fetch func(p []byte, off int64) error
	// pending copies the writes that are not on the server yet.
	pending func(off int64, n int) []patch
	size    int64

	mu      sync.Mutex
	chunks  map[int64]*chunk
	clock   uint64
	ahead   int // reads ahead that are on their way
	streams [8]stream
}

type patch struct {
	off  int64
	data []byte
}

type chunk struct {
	data  []byte
	used  uint64
	ready chan struct{} // closed when data is there
	done  bool
	err   error
	late  []patch // written while the chunk was on its way
}

// stream is a place where a program reads on.
type stream struct {
	last, sent int64 // the last chunk that was read, and that was asked ahead
	window     int64
	used       uint64
}

const (
	readBlock  = 64 << 10
	blocksKept = 1024 // 64 MB
	aheadMost  = 64   // 4 MB
)

func newReadCache(size int64, fetch func([]byte, int64) error, pending func(int64, int) []patch) *readCache {
	return &readCache{size: size, fetch: fetch, pending: pending, chunks: map[int64]*chunk{}}
}

func (p patch) onto(data []byte, off int64) {
	from, to := max(p.off, off), min(p.off+int64(len(p.data)), off+int64(len(data)))
	if from < to {
		copy(data[from-off:to-off], p.data[from-p.off:])
	}
}

func (c *readCache) read(p []byte, off int64) error {
	if len(p) == 0 {
		return nil
	}
	first, last := off/readBlock, (off+int64(len(p))-1)/readBlock
	c.mu.Lock()
	c.clock++
	need := make([]*chunk, 0, last-first+1)
	for i := first; i <= last; i++ {
		need = append(need, c.get(i))
	}
	c.readAhead(first, last)
	c.mu.Unlock()
	for i, x := range need {
		<-x.ready
		at := (first + int64(i)) * readBlock
		c.mu.Lock()
		if x.err != nil {
			c.mu.Unlock()
			return x.err
		}
		patch{at, x.data}.onto(p, off)
		c.mu.Unlock()
	}
	return nil
}

// get gives a chunk, and starts reading it when it is not here. With c.mu.
func (c *readCache) get(i int64) *chunk {
	x := c.chunks[i]
	if x == nil {
		at := i * readBlock
		x = &chunk{data: make([]byte, min(readBlock, c.size-at)), ready: make(chan struct{})}
		c.makeRoom()
		c.chunks[i] = x
		go c.load(x, i)
	}
	x.used = c.clock
	return x
}

func (c *readCache) load(x *chunk, i int64) {
	at := i * readBlock
	// The chunk is in the list already: a write that is not in here will find
	// it there, and is added below.
	before := c.pending(at, len(x.data))
	err := c.fetch(x.data, at)
	c.mu.Lock()
	defer c.mu.Unlock()
	if x.err = err; err != nil {
		delete(c.chunks, i)
	} else {
		for _, p := range append(before, x.late...) {
			p.onto(x.data, at)
		}
	}
	x.late, x.done = nil, true
	close(x.ready)
}

func (c *readCache) makeRoom() {
	if len(c.chunks) < blocksKept {
		return
	}
	oldest, found := int64(0), false
	for i, x := range c.chunks {
		if x.done && (!found || x.used < c.chunks[oldest].used) {
			oldest, found = i, true
		}
	}
	if found {
		delete(c.chunks, oldest)
	}
}

// readAhead asks for what comes next when a program reads on. The further it
// reads, the more is asked at once. With c.mu.
func (c *readCache) readAhead(first, last int64) {
	s := &c.streams[0]
	for i := range c.streams {
		x := &c.streams[i]
		if x.used > 0 && first >= x.last && first <= x.last+2 {
			s = x
			break
		}
		if x.used < s.used {
			s = x
		}
	}
	if s.used == 0 || first < s.last || first > s.last+2 {
		*s = stream{last: last, sent: last, used: c.clock}
		return
	}
	s.used = c.clock
	if last <= s.last {
		return
	}
	s.last = last
	s.sent = max(s.sent, last)
	s.window = min(max(4, s.window*2), aheadMost)
	// Ask again when half is used, so that the next blocks are always near.
	if s.sent-last > s.window/2 {
		return
	}
	for i := s.sent + 1; i <= last+s.window && i*readBlock < c.size && c.ahead < aheadMost; i++ {
		s.sent = i
		if c.chunks[i] != nil {
			continue
		}
		x := c.get(i)
		c.ahead++
		go func() {
			<-x.ready
			c.mu.Lock()
			c.ahead--
			c.mu.Unlock()
		}()
	}
}

// wrote puts a write into the chunks that are here or on their way. Writes
// arrive one after the other, in the order in which the server gets them.
func (c *readCache) wrote(data []byte, off int64) {
	if len(data) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var kept []byte
	for i := off / readBlock; i <= (off+int64(len(data))-1)/readBlock; i++ {
		x := c.chunks[i]
		if x == nil {
			continue
		}
		if x.done {
			patch{off, data}.onto(x.data, i*readBlock)
			continue
		}
		if kept == nil {
			kept = append(kept, data...)
		}
		x.late = append(x.late, patch{off, kept})
	}
}
