package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// Machines made before layout 2 have a qcow2 disk whose data is encrypted, but
// whose tables are not. A hostile server could change those tables, so that
// QEMU reads unencrypted data or files of this computer. OldImage reads such a
// disk safely: it fetches the tables once, refuses everything espcrypt never
// makes, and gives QEMU only the tables that were checked.

var errOldImage = errors.New("the disk on the server is not the way espcrypt made it. It is damaged, or someone changed it")

type oldImage struct {
	disk interface {
		ReadAt([]byte, int64) (int, error)
	}
	size int64
	unit int64
	// known holds the checked pieces, by number of the piece.
	known map[int64][]byte
}

// OldImage offers the old disk d, read only and checked, to QEMU.
func (l *Lease) OldImage(ctx context.Context, d Disk) (*Bridge, error) {
	pipe, err := l.conn.Dial(ctx, d.Socket)
	if err != nil {
		return nil, err
	}
	c, err := openNBD(pipe, l.Session)
	if err != nil {
		_ = pipe.Close()
		return nil, err
	}
	image, err := checkOldImage(ctx, c, c.size)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	b, err := NewBridge(func(context.Context) (net.Conn, error) {
		here, there := net.Pipe()
		go image.serve(there, l.Session)
		return here, nil
	})
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	b.after = func() { _ = c.Close() }
	return b, nil
}

func checkOldImage(ctx context.Context, disk interface {
	ReadAt([]byte, int64) (int, error)
}, size int64) (*oldImage, error) {
	m := &oldImage{disk: disk, size: size, unit: 64 << 10, known: map[int64][]byte{}}
	if size < 4*m.unit {
		return nil, errOldImage
	}
	h, err := m.learn(0)
	if err != nil {
		return nil, err
	}
	u32 := func(at int) uint32 { return binary.BigEndian.Uint32(h[at:]) }
	u64 := func(at int) uint64 { return binary.BigEndian.Uint64(h[at:]) }
	switch {
	case u32(0) != 0x514649fb, u32(4) != 3, // qcow2, version 3
		u64(8) != 0, u32(16) != 0, // no other file below it
		u32(20) != 16,           // pieces of 64 KB
		u32(32) != 2,            // encrypted with LUKS
		u32(60) != 0,            // no snapshots
		u64(72)&^uint64(1) != 0, // no separate data file, no other compression
		u64(88) != 0,            // no bitmaps
		u32(100) < 104 || u32(100) > 4096:
		return nil, errOldImage
	}
	encrypted := false
	for at := int(u32(100)); ; {
		if at+8 > len(h) {
			return nil, errOldImage
		}
		kind, length := u32(at), int(u32(at+4))
		if kind == 0 {
			break
		}
		if length > 8192 || at+8+length > len(h) {
			return nil, errOldImage
		}
		switch kind {
		case 0x6803f857: // names of features
		case 0x0537be77: // where the LUKS header is
			if length != 16 || encrypted {
				return nil, errOldImage
			}
			encrypted = true
			from, n := int64(u64(at+8)), int64(u64(at+16))
			if from <= 0 || n <= 0 || n > 16<<20 || from%m.unit != 0 || from > size-n {
				return nil, errOldImage
			}
			for p := from / m.unit; p <= (from+n-1)/m.unit; p++ {
				if _, err := m.learn(p); err != nil {
					return nil, err
				}
			}
		default:
			return nil, errOldImage
		}
		at += 8 + (length+7)/8*8
	}
	const place, flags = uint64(0x00fffffffffffe00), uint64(1) << 63
	entries := uint64(m.unit / 8)
	virtual, tables, first := u64(24), uint64(u32(36)), int64(u64(40))
	perTable := uint64(m.unit) * entries
	if !encrypted || virtual == 0 || virtual > 1<<46 || tables < (virtual+perTable-1)/perTable || tables > 1<<20 ||
		first <= 0 || first%m.unit != 0 || first > size-int64(tables*8) {
		return nil, errOldImage
	}
	seen := map[uint64]bool{}
	use := func(at uint64) bool {
		if at == 0 || at%uint64(m.unit) != 0 || at > uint64(size-m.unit) || seen[at] {
			return false
		}
		seen[at] = true
		return true
	}
	for t := uint64(0); t < tables; t++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		list, err := m.learn((first + int64(t*8)) / m.unit)
		if err != nil {
			return nil, err
		}
		e := binary.BigEndian.Uint64(list[t*8%uint64(m.unit):])
		if e == 0 {
			continue
		}
		if e&^(place|flags) != 0 || !use(e&place) {
			return nil, errOldImage
		}
		table, err := m.learn(int64(e&place) / m.unit)
		if err != nil {
			return nil, err
		}
		for i := uint64(0); i < entries; i++ {
			d := binary.BigEndian.Uint64(table[i*8:])
			// Bit 0: reads as zeros. Everything else, such as bit 62 for
			// compressed data that is not encrypted, is refused.
			if d&^(place|flags|1) != 0 || d&place != 0 && !use(d&place) {
				return nil, errOldImage
			}
		}
	}
	return m, nil
}

// learn reads a piece once and remembers it.
func (m *oldImage) learn(piece int64) ([]byte, error) {
	if b := m.known[piece]; b != nil {
		return b, nil
	}
	b := make([]byte, m.unit)
	if piece < 0 || piece*m.unit >= m.size {
		return nil, errOldImage
	}
	if _, err := m.disk.ReadAt(b[:min(m.unit, m.size-piece*m.unit)], piece*m.unit); err != nil {
		return nil, err
	}
	m.known[piece] = b
	return b, nil
}

func (m *oldImage) read(p []byte, off int64) error {
	if _, err := m.disk.ReadAt(p, off); err != nil {
		return err
	}
	for piece := off / m.unit; piece*m.unit < off+int64(len(p)); piece++ {
		if b := m.known[piece]; b != nil {
			if at := piece*m.unit - off; at >= 0 {
				copy(p[at:], b)
			} else {
				copy(p, b[-at:])
			}
		}
	}
	return nil
}

// serve speaks just enough NBD for QEMU to read the disk.
func (m *oldImage) serve(c net.Conn, export string) {
	defer c.Close()
	r := bufio.NewReader(c)
	put := func(parts ...any) bool {
		var b []byte
		for _, p := range parts {
			switch v := p.(type) {
			case []byte:
				b = append(b, v...)
			default:
				b, _ = binary.Append(b, binary.BigEndian, v)
			}
		}
		_, err := c.Write(b)
		return err == nil
	}
	var flags uint32
	if !put(uint64(nbdMagic), uint64(nbdOption), uint16(3)) || binary.Read(r, binary.BigEndian, &flags) != nil {
		return
	}
	for ready := false; !ready; {
		var q struct {
			Magic          uint64
			Option, Length uint32
		}
		if binary.Read(r, binary.BigEndian, &q) != nil || q.Magic != nbdOption || q.Length > 1<<16 {
			return
		}
		data := make([]byte, q.Length)
		if _, err := io.ReadFull(r, data); err != nil {
			return
		}
		answer := func(kind uint32, data []byte) bool {
			return put(uint64(nbdReplyMagic), q.Option, kind, uint32(len(data)), data)
		}
		switch q.Option {
		case 2: // abort
			answer(1, nil)
			return
		case 6, 7: // info, go
			if len(data) < 4 || uint64(binary.BigEndian.Uint32(data))+4 > uint64(len(data)) || string(data[4:4+binary.BigEndian.Uint32(data)]) != export {
				if !answer(1<<31|6, nil) {
					return
				}
				continue
			}
			info := binary.BigEndian.AppendUint16(nil, 0)
			info = binary.BigEndian.AppendUint64(info, uint64(m.size))
			info = binary.BigEndian.AppendUint16(info, 3) // read only
			if !answer(3, info) || !answer(1, nil) {
				return
			}
			ready = q.Option == 7
		default:
			if !answer(1<<31|1, nil) {
				return
			}
		}
	}
	for {
		var q struct {
			Magic       uint32
			Flags, Kind uint16
			Handle, At  uint64
			Length      uint32
		}
		if binary.Read(r, binary.BigEndian, &q) != nil || q.Magic != nbdRequest || q.Kind == nbdDisconnect {
			return
		}
		if q.Kind != nbdRead || q.Length > 64<<20 || q.At > uint64(m.size) || uint64(q.Length) > uint64(m.size)-q.At {
			if q.Kind == nbdWrite || !put(uint32(nbdSimpleReply), uint32(22), q.Handle) {
				return
			}
			continue
		}
		data := make([]byte, q.Length)
		if err := m.read(data, int64(q.At)); err != nil {
			put(uint32(nbdSimpleReply), uint32(5), q.Handle)
			return
		}
		if !put(uint32(nbdSimpleReply), uint32(0), q.Handle, data) {
			return
		}
	}
}

// Prune deletes the "old" or the "new" disks of a machine that has both.
func (l *Lease) Prune(ctx context.Context, which string) error {
	out, err := l.conn.Helper(ctx, "prune", l.Kind, l.ID, l.Session, which)
	if err = leaseError(&l.record, l.ID, out, err); err != nil {
		return fmt.Errorf("the "+which+" disk could not be deleted: %w", err)
	}
	return nil
}
