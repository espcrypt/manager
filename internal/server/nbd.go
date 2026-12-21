package server

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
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

type nbdClient struct {
	conn net.Conn
	r    *bufio.Reader
	size int64

	mu     sync.Mutex
	handle uint64
}

func openNBD(conn net.Conn, export string) (*nbdClient, error) {
	c := &nbdClient{conn: conn, r: bufio.NewReaderSize(conn, 256<<10)}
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
			return c, nil
		case reply.Type == 3 && len(data) >= 12 && binary.BigEndian.Uint16(data) == 0:
			c.size = int64(binary.BigEndian.Uint64(data[2:]))
		case reply.Type&(1<<31) != 0:
			return nil, fmt.Errorf("the disk service refused: %s", data)
		}
	}
}

func (c *nbdClient) request(kind uint16, offset int64, length int, data []byte) uint64 {
	c.handle++
	b := make([]byte, 0, 28+len(data))
	b = binary.BigEndian.AppendUint32(b, nbdRequest)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, kind)
	b = binary.BigEndian.AppendUint64(b, c.handle)
	b = binary.BigEndian.AppendUint64(b, uint64(offset))
	b = binary.BigEndian.AppendUint32(b, uint32(length))
	b = append(b, data...)
	_, _ = c.conn.Write(b)
	return c.handle
}

func (c *nbdClient) reply(into []byte) error {
	var r struct {
		Magic, Error uint32
		Handle       uint64
	}
	if err := binary.Read(c.r, binary.BigEndian, &r); err != nil {
		return err
	}
	if r.Magic != nbdSimpleReply {
		return errors.New("the disk service gave an unknown answer")
	}
	if r.Error != 0 {
		return fmt.Errorf("the disk service reports error %d", r.Error)
	}
	if into != nil {
		_, err := io.ReadFull(c.r, into)
		return err
	}
	return nil
}

func (c *nbdClient) ReadAt(p []byte, off int64) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.request(nbdRead, off, len(p), nil)
	if err := c.reply(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *nbdClient) WriteAt(p []byte, off int64) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.request(nbdWrite, off, len(p), p)
	if err := c.reply(nil); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *nbdClient) stream(kind uint16, block, count, depth int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var data []byte
	if kind == nbdWrite {
		data = make([]byte, block)
		for i := range data {
			data[i] = byte(i*7 + i>>8)
		}
	}
	slots := make(chan struct{}, depth)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for i := range count {
			slots <- struct{}{}
			c.request(kind, int64(i)*int64(block), block, data)
		}
	}()
	var into []byte
	if kind == nbdRead {
		into = make([]byte, block)
	}
	for range count {
		if err := c.reply(into); err != nil {
			_ = c.conn.Close()
			for {
				select {
				case <-slots:
				case <-sent:
					return err
				}
			}
		}
		<-slots
	}
	<-sent
	return nil
}

func (c *nbdClient) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.request(nbdFlush, 0, 0, nil)
	return c.reply(nil)
}

func (c *nbdClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.request(nbdDisconnect, 0, 0, nil)
	return c.conn.Close()
}
