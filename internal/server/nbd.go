package server

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	nbdMagic       = 0x4e42444d41474943
	nbdOption      = 0x49484156454f5054
	nbdReplyMagic  = 0x3e889045565a9
	nbdRequest     = 0x25609513
	nbdSimpleReply = 0x67446698
	nbdRead        = 0
	nbdWrite       = 1
	nbdDisconnect  = 2
	nbdFlush       = 3
)

// nbdClient sends many requests at once over one connection; the answers come
// back in any order.
type nbdClient struct {
	conn net.Conn
	r    *bufio.Reader
	size int64

	send sync.Mutex // one request at a time on the wire

	mu     sync.Mutex
	handle uint64
	calls  map[uint64]*nbdCall
	broken error
}

type nbdCall struct {
	into []byte
	done chan error
}

// nbdError is an answer of the disk service itself: the connection is fine.
type nbdError uint32

func (e nbdError) Error() string {
	switch e {
	case 28:
		return "the disk of the server is full"
	case 5:
		return "the disk of the server cannot be read or written"
	}
	return fmt.Sprintf("the disk service reports error %d", uint32(e))
}

func openNBD(conn net.Conn, export string) (*nbdClient, error) {
	c := &nbdClient{conn: conn, r: bufio.NewReaderSize(conn, 256<<10), calls: map[uint64]*nbdCall{}}
	var hello struct {
		Magic, Option uint64
		Flags         uint16
	}
	if err := binary.Read(c.r, binary.BigEndian, &hello); err != nil {
		return nil, fmt.Errorf("the disk service does not answer: %w", err)
	}
	if hello.Magic != nbdMagic || hello.Option != nbdOption || hello.Flags&1 == 0 {
		return nil, errors.New("the disk service speaks an unknown version")
	}
	req := binary.BigEndian.AppendUint32(nil, uint32(hello.Flags&3))
	req = binary.BigEndian.AppendUint64(req, nbdOption)
	req = binary.BigEndian.AppendUint32(req, 7)
	req = binary.BigEndian.AppendUint32(req, uint32(4+len(export)+2))
	req = binary.BigEndian.AppendUint32(req, uint32(len(export)))
	req = append(req, export...)
	req = binary.BigEndian.AppendUint16(req, 0)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	for {
		var reply struct {
			Magic        uint64
			Option, Type uint32
			Length       uint32
		}
		if err := binary.Read(c.r, binary.BigEndian, &reply); err != nil {
			return nil, err
		}
		if reply.Magic != nbdReplyMagic || reply.Length > 1<<20 {
			return nil, errors.New("the disk service gave an unknown answer")
		}
		data := make([]byte, reply.Length)
		if _, err := io.ReadFull(c.r, data); err != nil {
			return nil, err
		}
		switch {
		case reply.Type == 1:
			go c.listen()
			return c, nil
		case reply.Type == 3 && len(data) >= 12 && binary.BigEndian.Uint16(data) == 0:
			c.size = int64(binary.BigEndian.Uint64(data[2:]))
		case reply.Type&(1<<31) != 0:
			return nil, fmt.Errorf("the disk service refused: %s", data)
		}
	}
}

func (c *nbdClient) request(kind uint16, handle uint64, offset int64, length int, data []byte) error {
	b := make([]byte, 0, 28+len(data))
	b = binary.BigEndian.AppendUint32(b, nbdRequest)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, kind)
	b = binary.BigEndian.AppendUint64(b, handle)
	b = binary.BigEndian.AppendUint64(b, uint64(offset))
	b = binary.BigEndian.AppendUint32(b, uint32(length))
	b = append(b, data...)
	c.send.Lock()
	defer c.send.Unlock()
	_, err := c.conn.Write(b)
	return err
}

// listen hands every answer to the call that waits for it.
func (c *nbdClient) listen() {
	err := func() error {
		for {
			var head [16]byte
			if _, err := io.ReadFull(c.r, head[:]); err != nil {
				return err
			}
			if binary.BigEndian.Uint32(head[:]) != nbdSimpleReply {
				return errors.New("the disk service gave an unknown answer")
			}
			handle := binary.BigEndian.Uint64(head[8:])
			c.mu.Lock()
			call := c.calls[handle]
			c.mu.Unlock()
			if call == nil {
				return errors.New("the disk service answered something that was not asked")
			}
			var result error
			if code := binary.BigEndian.Uint32(head[4:]); code != 0 {
				result = nbdError(code)
			} else if call.into != nil {
				if _, err := io.ReadFull(c.r, call.into); err != nil {
					return err
				}
			}
			c.mu.Lock()
			delete(c.calls, handle)
			c.mu.Unlock()
			call.done <- result
		}
	}()
	_ = c.conn.Close()
	c.mu.Lock()
	c.broken = err
	calls := c.calls
	c.calls = nil
	c.mu.Unlock()
	for _, call := range calls {
		call.done <- err
	}
}

func (c *nbdClient) call(kind uint16, off int64, length int, data, into []byte) error {
	call := &nbdCall{into: into, done: make(chan error, 1)}
	c.mu.Lock()
	if c.broken != nil {
		c.mu.Unlock()
		return c.broken
	}
	c.handle++
	handle := c.handle
	c.calls[handle] = call
	c.mu.Unlock()
	if err := c.request(kind, handle, off, length, data); err != nil {
		// listen sees the closed connection and answers every call.
		_ = c.conn.Close()
	}
	return <-call.done
}

func (c *nbdClient) ReadAt(p []byte, off int64) (int, error) {
	if err := c.call(nbdRead, off, len(p), nil, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *nbdClient) WriteAt(p []byte, off int64) (int, error) {
	if err := c.call(nbdWrite, off, len(p), p, nil); err != nil {
		return 0, err
	}
	return len(p), nil
}

// stream moves count blocks, depth at a time, to measure the speed.
func (c *nbdClient) stream(kind uint16, block, count, depth int) error {
	var next atomic.Int64
	failed := make(chan error, depth)
	for range depth {
		go func() {
			buf := make([]byte, block)
			for i := range buf {
				buf[i] = byte(i*7 + i>>8)
			}
			var err error
			for err == nil {
				i := next.Add(1) - 1
				if i >= int64(count) {
					break
				}
				if kind == nbdWrite {
					_, err = c.WriteAt(buf, i*int64(block))
				} else {
					_, err = c.ReadAt(buf, i*int64(block))
				}
			}
			failed <- err
		}()
	}
	var first error
	for range depth {
		if err := <-failed; first == nil {
			first = err
		}
	}
	return first
}

func (c *nbdClient) Flush() error { return c.call(nbdFlush, 0, 0, nil, nil) }

func (c *nbdClient) Close() error {
	_ = c.request(nbdDisconnect, 0, 0, 0, nil)
	return c.conn.Close()
}
