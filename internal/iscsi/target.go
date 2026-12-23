// Package iscsi is a small iSCSI target that offers one block device to the
// iSCSI initiator built into Windows. It listens on 127.0.0.1 only, has no
// authentication of its own, and supports one connection per session, error
// recovery level 0, and the SCSI block commands Windows uses for a data disk.
package iscsi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
)

const BlockSize = 512

// Disk is what the target serves. Offsets and lengths are whole blocks.
type Disk interface {
	io.ReaderAt
	io.WriterAt
	Flush() error
}

type Target struct {
	IQN    string
	Serial string
	Size   int64
	Disk   Disk
	Log    func(format string, args ...any)

	ln   net.Listener
	mu   sync.Mutex
	open map[net.Conn]bool
	wg   sync.WaitGroup
}

const (
	opNopOut   = 0x00
	opCommand  = 0x01
	opTaskMgmt = 0x02
	opLogin    = 0x03
	opText     = 0x04
	opDataOut  = 0x05
	opLogout   = 0x06
	opNopIn    = 0x20
	opResponse = 0x21
	opTaskResp = 0x22
	opLoginRsp = 0x23
	opTextRsp  = 0x24
	opDataIn   = 0x25
	opLogoutRs = 0x26
	opR2T      = 0x31
	opReject   = 0x3f

	ourMaxRecv  = 256 << 10
	ourMaxBurst = 256 << 10
	noTag       = 0xffffffff
)

// Listen starts the target on a free port of 127.0.0.1.
func (t *Target) Listen() (int, error) {
	if t.Size%BlockSize != 0 || t.Size == 0 {
		return 0, fmt.Errorf("the disk size %d is not a whole number of blocks", t.Size)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	t.ln = ln
	t.open = map[net.Conn]bool{}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.mu.Lock()
			t.open[c] = true
			t.mu.Unlock()
			t.wg.Add(1)
			go func() {
				defer t.wg.Done()
				ackAtOnce(c)
				s := &conn{t: t, c: c}
				if err := s.run(); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					t.logf("iSCSI connection ended: %v", err)
				}
				_ = c.Close()
				t.mu.Lock()
				delete(t.open, c)
				t.mu.Unlock()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (t *Target) Close() error {
	if t.ln == nil {
		return nil
	}
	err := t.ln.Close()
	t.mu.Lock()
	for c := range t.open {
		_ = c.Close()
	}
	t.mu.Unlock()
	t.wg.Wait()
	return err
}

func (t *Target) logf(format string, args ...any) {
	if t.Log != nil {
		t.Log(format, args...)
	}
}

type pdu struct {
	bhs  [48]byte
	data []byte
}

func (p *pdu) op() byte          { return p.bhs[0] & 0x3f }
func (p *pdu) immediate() bool   { return p.bhs[0]&0x40 != 0 }
func (p *pdu) flags() byte       { return p.bhs[1] }
func (p *pdu) u32(at int) uint32 { return binary.BigEndian.Uint32(p.bhs[at:]) }

type conn struct {
	t *Target
	c net.Conn

	statSN    uint32
	expCmdSN  uint32
	discovery bool
	theirMax  int // their MaxRecvDataSegmentLength
	maxBurst  int
	ttt       uint32
	queued    []*pdu // commands that arrived while a write waited for its data
}

func (s *conn) read() (*pdu, error) {
	p := &pdu{}
	if _, err := io.ReadFull(s.c, p.bhs[:]); err != nil {
		return nil, err
	}
	ahs := int(p.bhs[4]) * 4
	n := int(p.bhs[5])<<16 | int(p.bhs[6])<<8 | int(p.bhs[7])
	if n > ourMaxRecv+4096 {
		return nil, fmt.Errorf("a PDU of %d bytes is too large", n)
	}
	if ahs > 0 {
		if _, err := io.CopyN(io.Discard, s.c, int64(ahs)); err != nil {
			return nil, err
		}
	}
	pad := (4 - n%4) % 4
	buf := make([]byte, n+pad)
	if _, err := io.ReadFull(s.c, buf); err != nil {
		return nil, err
	}
	p.data = buf[:n]
	return p, nil
}

func (s *conn) write(p *pdu) error {
	n := len(p.data)
	p.bhs[5], p.bhs[6], p.bhs[7] = byte(n>>16), byte(n>>8), byte(n)
	out := make([]byte, 0, 48+n+3)
	out = append(out, p.bhs[:]...)
	out = append(out, p.data...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	_, err := s.c.Write(out)
	return err
}

// stamp fills the sequence numbers every target PDU carries at 24..35.
func (s *conn) stamp(p *pdu, status bool) {
	binary.BigEndian.PutUint32(p.bhs[24:], s.statSN)
	if status {
		s.statSN++
	}
	binary.BigEndian.PutUint32(p.bhs[28:], s.expCmdSN)
	binary.BigEndian.PutUint32(p.bhs[32:], s.expCmdSN+31)
}

func (s *conn) run() error {
	if err := s.login(); err != nil {
		return err
	}
	for {
		var p *pdu
		var err error
		if len(s.queued) > 0 {
			p, s.queued = s.queued[0], s.queued[1:]
		} else if p, err = s.read(); err != nil {
			return err
		}
		if !p.immediate() && p.op() != opDataOut && p.op() != opNopOut {
			if sn := p.u32(24); sn == s.expCmdSN {
				s.expCmdSN++
			}
		}
		switch p.op() {
		case opNopOut:
			if p.u32(16) == noTag {
				continue
			}
			r := &pdu{data: p.data}
			r.bhs[0], r.bhs[1] = opNopIn, 0x80
			copy(r.bhs[8:16], p.bhs[8:16])
			copy(r.bhs[16:20], p.bhs[16:20])
			binary.BigEndian.PutUint32(r.bhs[20:], noTag)
			s.stamp(r, true)
			err = s.write(r)
		case opCommand:
			if s.discovery {
				return errors.New("a discovery session sent a SCSI command")
			}
			err = s.command(p)
		case opTaskMgmt:
			r := &pdu{}
			r.bhs[0], r.bhs[1] = opTaskResp, 0x80
			copy(r.bhs[16:20], p.bhs[16:20])
			s.stamp(r, true)
			err = s.write(r)
		case opText:
			err = s.text(p)
		case opLogout:
			r := &pdu{}
			r.bhs[0], r.bhs[1] = opLogoutRs, 0x80
			copy(r.bhs[16:20], p.bhs[16:20])
			s.stamp(r, true)
			_ = s.write(r)
			return nil
		case opDataOut:
			// Data-Out outside a write we asked for: ignore it.
		default:
			r := &pdu{data: p.bhs[:]}
			r.bhs[0], r.bhs[1], r.bhs[2] = opReject, 0x80, 0x04
			binary.BigEndian.PutUint32(r.bhs[16:], noTag)
			s.stamp(r, true)
			err = s.write(r)
		}
		if err != nil {
			return err
		}
	}
}

func parseKeys(data []byte) [][2]string {
	var out [][2]string
	for _, kv := range bytes.Split(data, []byte{0}) {
		if k, v, ok := strings.Cut(string(kv), "="); ok {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

func keys(kv [][2]string) []byte {
	var b []byte
	for _, p := range kv {
		b = append(b, p[0]+"="+p[1]...)
		b = append(b, 0)
	}
	return b
}

func num(v string, def int) int {
	if n, err := strconv.Atoi(v); err == nil {
		return n
	}
	return def
}

func (s *conn) login() error {
	s.theirMax, s.maxBurst = 8192, ourMaxBurst
	sentOwn := false
	var pending []byte
	for {
		p, err := s.read()
		if err != nil {
			return err
		}
		if p.op() != opLogin {
			return fmt.Errorf("expected a login, got opcode %#x", p.op())
		}
		pending = append(pending, p.data...)
		cont := p.flags()&0x40 != 0
		r := &pdu{}
		r.bhs[0] = opLoginRsp
		copy(r.bhs[8:16], p.bhs[8:16])
		copy(r.bhs[16:20], p.bhs[16:20])
		if s.statSN == 0 {
			s.statSN = p.u32(28)
		}
		s.expCmdSN = p.u32(24)
		if cont {
			// More text follows in the next PDU; answer with an empty one.
			r.bhs[1] = p.flags() & 0x0c
			s.stamp(r, true)
			if err := s.write(r); err != nil {
				return err
			}
			continue
		}
		var reply [][2]string
		fail := ""
		for _, kv := range parseKeys(pending) {
			k, v := kv[0], kv[1]
			switch k {
			case "InitiatorName", "InitiatorAlias", "TargetName":
			case "SessionType":
				s.discovery = v == "Discovery"
			case "AuthMethod":
				if !strings.Contains(","+v+",", ",None,") {
					fail = "auth"
				}
				reply = append(reply, [2]string{k, "None"})
			case "HeaderDigest", "DataDigest":
				reply = append(reply, [2]string{k, "None"})
			case "MaxConnections":
				reply = append(reply, [2]string{k, "1"})
			case "InitialR2T":
				reply = append(reply, [2]string{k, "Yes"})
			case "ImmediateData":
				// Small writes come along with their command, without asking.
				reply = append(reply, [2]string{k, v})
			case "MaxRecvDataSegmentLength":
				s.theirMax = num(v, 8192)
			case "MaxBurstLength":
				s.maxBurst = min(num(v, ourMaxBurst), ourMaxBurst)
				reply = append(reply, [2]string{k, strconv.Itoa(s.maxBurst)})
			case "FirstBurstLength":
				reply = append(reply, [2]string{k, strconv.Itoa(min(num(v, 65536), ourMaxBurst))})
			case "DefaultTime2Wait":
				reply = append(reply, [2]string{k, strconv.Itoa(max(num(v, 2), 2))})
			case "DefaultTime2Retain":
				reply = append(reply, [2]string{k, "0"})
			case "MaxOutstandingR2T":
				reply = append(reply, [2]string{k, "1"})
			case "DataPDUInOrder", "DataSequenceInOrder":
				reply = append(reply, [2]string{k, "Yes"})
			case "ErrorRecoveryLevel":
				reply = append(reply, [2]string{k, "0"})
			case "IFMarker", "OFMarker":
				reply = append(reply, [2]string{k, "No"})
			default:
				reply = append(reply, [2]string{k, "NotUnderstood"})
			}
		}
		pending = nil
		if !sentOwn {
			sentOwn = true
			if !s.discovery {
				reply = append(reply, [2]string{"TargetPortalGroupTag", "1"})
			}
			reply = append(reply, [2]string{"MaxRecvDataSegmentLength", strconv.Itoa(ourMaxRecv)})
		}
		if fail != "" {
			r.bhs[36], r.bhs[37] = 2, 1
			s.stamp(r, true)
			_ = s.write(r)
			return errors.New("the initiator wants authentication")
		}
		transit := p.flags()&0x80 != 0
		csg, nsg := (p.flags()>>2)&3, p.flags()&3
		r.bhs[1] = csg << 2
		if transit {
			r.bhs[1] |= 0x80 | nsg
		}
		if transit && nsg == 3 {
			binary.BigEndian.PutUint16(r.bhs[14:], 1)
		}
		r.data = keys(reply)
		s.stamp(r, true)
		if err := s.write(r); err != nil {
			return err
		}
		if transit && nsg == 3 {
			s.t.logf("iSCSI login from %s (discovery %v)", s.c.RemoteAddr(), s.discovery)
			return nil
		}
	}
}

func (s *conn) text(p *pdu) error {
	var reply [][2]string
	for _, kv := range parseKeys(p.data) {
		if kv[0] == "SendTargets" {
			reply = append(reply, [2]string{"TargetName", s.t.IQN}, [2]string{"TargetAddress", s.c.LocalAddr().String() + ",1"})
		}
	}
	r := &pdu{data: keys(reply)}
	r.bhs[0], r.bhs[1] = opTextRsp, 0x80
	copy(r.bhs[8:16], p.bhs[8:16])
	copy(r.bhs[16:20], p.bhs[16:20])
	binary.BigEndian.PutUint32(r.bhs[20:], noTag)
	s.stamp(r, true)
	return s.write(r)
}

type sense struct{ key, asc, ascq byte }

var (
	badOpcode = &sense{0x05, 0x20, 0x00}
	badField  = &sense{0x05, 0x24, 0x00}
	badLBA    = &sense{0x05, 0x21, 0x00}
	readFail  = &sense{0x03, 0x11, 0x00}
	writeFail = &sense{0x03, 0x0c, 0x00}
)

func (s *conn) respond(cmd *pdu, sn *sense, residual int) error {
	r := &pdu{}
	r.bhs[0], r.bhs[1] = opResponse, 0x80
	copy(r.bhs[16:20], cmd.bhs[16:20])
	if residual > 0 {
		r.bhs[1] |= 0x02
		binary.BigEndian.PutUint32(r.bhs[44:], uint32(residual))
	}
	if sn != nil {
		r.bhs[3] = 0x02
		d := []byte{0x70, 0, sn.key, 0, 0, 0, 0, 10, 0, 0, 0, 0, sn.asc, sn.ascq, 0, 0, 0, 0}
		r.data = append([]byte{0, byte(len(d))}, d...)
	}
	s.stamp(r, true)
	return s.write(r)
}

// dataIn sends data for a read command, ending with the status.
func (s *conn) dataIn(cmd *pdu, data []byte) error {
	want := int(cmd.u32(20))
	residual := 0
	if len(data) > want {
		data = data[:want]
	} else if len(data) < want {
		residual = want - len(data)
	}
	if len(data) == 0 {
		return s.respond(cmd, nil, residual)
	}
	chunk := max(512, s.theirMax)
	var sn uint32
	for off := 0; off < len(data); off += chunk {
		end := min(off+chunk, len(data))
		r := &pdu{data: data[off:end]}
		r.bhs[0] = opDataIn
		last := end == len(data)
		if last {
			r.bhs[1] = 0x81
			if residual > 0 {
				r.bhs[1] |= 0x02
				binary.BigEndian.PutUint32(r.bhs[44:], uint32(residual))
			}
		}
		copy(r.bhs[8:16], cmd.bhs[8:16])
		copy(r.bhs[16:20], cmd.bhs[16:20])
		binary.BigEndian.PutUint32(r.bhs[20:], noTag)
		binary.BigEndian.PutUint32(r.bhs[36:], sn)
		binary.BigEndian.PutUint32(r.bhs[40:], uint32(off))
		sn++
		s.stamp(r, last)
		if err := s.write(r); err != nil {
			return err
		}
	}
	return nil
}

// dataOut asks for and collects the data of a write command.
func (s *conn) dataOut(cmd *pdu, length int) ([]byte, error) {
	buf := make([]byte, length)
	got := copy(buf, cmd.data)
	var r2tsn uint32
	for got < length {
		s.ttt++
		ttt := s.ttt
		want := min(length-got, s.maxBurst)
		r := &pdu{}
		r.bhs[0], r.bhs[1] = opR2T, 0x80
		copy(r.bhs[8:16], cmd.bhs[8:16])
		copy(r.bhs[16:20], cmd.bhs[16:20])
		binary.BigEndian.PutUint32(r.bhs[20:], ttt)
		s.stamp(r, false)
		binary.BigEndian.PutUint32(r.bhs[36:], r2tsn)
		binary.BigEndian.PutUint32(r.bhs[40:], uint32(got))
		binary.BigEndian.PutUint32(r.bhs[44:], uint32(want))
		r2tsn++
		if err := s.write(r); err != nil {
			return nil, err
		}
		end := got + want
		for got < end {
			p, err := s.read()
			if err != nil {
				return nil, err
			}
			switch p.op() {
			case opDataOut:
			case opNopOut:
				if p.u32(16) != noTag {
					n := &pdu{data: p.data}
					n.bhs[0], n.bhs[1] = opNopIn, 0x80
					copy(n.bhs[16:20], p.bhs[16:20])
					binary.BigEndian.PutUint32(n.bhs[20:], noTag)
					s.stamp(n, true)
					if err := s.write(n); err != nil {
						return nil, err
					}
				}
				continue
			case opCommand, opTaskMgmt, opText, opLogout:
				s.queued = append(s.queued, p)
				continue
			default:
				return nil, fmt.Errorf("opcode %#x arrived in the middle of a write", p.op())
			}
			off := int(p.u32(40))
			if off < 0 || off+len(p.data) > length {
				return nil, errors.New("write data falls outside the command")
			}
			copy(buf[off:], p.data)
			got = max(got, off+len(p.data))
			if p.flags()&0x80 != 0 {
				break
			}
		}
	}
	return buf, nil
}

func (s *conn) blocks() int64 { return s.t.Size / BlockSize }

func (s *conn) command(cmd *pdu) error {
	cdb := cmd.bhs[32:48]
	lun := binary.BigEndian.Uint64(cmd.bhs[8:16])
	if lun != 0 && cdb[0] != 0x12 && cdb[0] != 0xa0 {
		return s.respond(cmd, &sense{0x05, 0x25, 0x00}, 0)
	}
	switch cdb[0] {
	case 0x00, 0x1b, 0x1e, 0x2f, 0x8f: // TEST UNIT READY, START STOP, PREVENT ALLOW, VERIFY
		return s.respond(cmd, nil, 0)
	case 0x03: // REQUEST SENSE
		return s.dataIn(cmd, []byte{0x70, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	case 0x12:
		return s.inquiry(cmd, cdb, lun)
	case 0x25: // READ CAPACITY(10)
		last := s.blocks() - 1
		if last > 0xffffffff {
			last = 0xffffffff
		}
		b := binary.BigEndian.AppendUint32(nil, uint32(last))
		return s.dataIn(cmd, binary.BigEndian.AppendUint32(b, BlockSize))
	case 0x9e: // READ CAPACITY(16)
		if cdb[1]&0x1f != 0x10 {
			return s.respond(cmd, badOpcode, 0)
		}
		b := binary.BigEndian.AppendUint64(nil, uint64(s.blocks()-1))
		b = binary.BigEndian.AppendUint32(b, BlockSize)
		return s.dataIn(cmd, append(b, make([]byte, 20)...))
	// DPOFUA is set and the caching page says there is a write cache, so
	// Windows asks for a flush, or for FUA, when data must be safe.
	case 0x1a: // MODE SENSE(6)
		page := cachingPage(cdb[2])
		return s.dataIn(cmd, trim(append([]byte{byte(3 + len(page)), 0, 0x10, 0}, page...), int(cdb[4])))
	case 0x5a: // MODE SENSE(10)
		page := cachingPage(cdb[2])
		return s.dataIn(cmd, trim(append([]byte{0, byte(6 + len(page)), 0, 0x10, 0, 0, 0, 0}, page...), int(binary.BigEndian.Uint16(cdb[7:]))))
	case 0xa0: // REPORT LUNS
		b := binary.BigEndian.AppendUint32(nil, 8)
		return s.dataIn(cmd, trim(append(b, make([]byte, 12)...), int(binary.BigEndian.Uint32(cdb[6:]))))
	case 0x35, 0x91: // SYNCHRONIZE CACHE
		if err := s.t.Disk.Flush(); err != nil {
			s.t.logf("flush failed: %v", err)
			return s.respond(cmd, writeFail, 0)
		}
		return s.respond(cmd, nil, 0)
	case 0x08, 0x28, 0x88, 0x0a, 0x2a, 0x8a:
		return s.rw(cmd, cdb)
	}
	return s.respond(cmd, badOpcode, 0)
}

// cachingPage is mode page 8 with the write cache on, when it is asked for.
func cachingPage(ask byte) []byte {
	if code := ask & 0x3f; code != 0x08 && code != 0x3f {
		return nil
	}
	page := make([]byte, 20)
	page[0], page[1] = 0x08, 18
	if ask>>6 != 1 { // 1 asks which bits can be changed: none
		page[2] = 0x04
	}
	return page
}

func trim(b []byte, n int) []byte {
	if n < len(b) {
		return b[:n]
	}
	return b
}

func (s *conn) rw(cmd *pdu, cdb []byte) error {
	var lba int64
	var count int
	switch cdb[0] {
	case 0x08, 0x0a:
		lba = int64(cdb[1]&0x1f)<<16 | int64(cdb[2])<<8 | int64(cdb[3])
		count = int(cdb[4])
		if count == 0 {
			count = 256
		}
	case 0x28, 0x2a:
		lba = int64(binary.BigEndian.Uint32(cdb[2:]))
		count = int(binary.BigEndian.Uint16(cdb[7:]))
	default:
		lba = int64(binary.BigEndian.Uint64(cdb[2:]))
		count = int(binary.BigEndian.Uint32(cdb[10:]))
	}
	write := cdb[0] == 0x0a || cdb[0] == 0x2a || cdb[0] == 0x8a
	if lba < 0 || lba+int64(count) > s.blocks() || count > 64<<20/BlockSize {
		if write {
			if _, err := s.dataOut(cmd, int(cmd.u32(20))); err != nil {
				return err
			}
		}
		return s.respond(cmd, badLBA, 0)
	}
	n := count * BlockSize
	if !write {
		buf := make([]byte, n)
		if _, err := s.t.Disk.ReadAt(buf, lba*BlockSize); err != nil {
			s.t.logf("read at block %d failed: %v", lba, err)
			return s.respond(cmd, readFail, 0)
		}
		return s.dataIn(cmd, buf)
	}
	buf, err := s.dataOut(cmd, min(n, int(cmd.u32(20))))
	if err != nil {
		return err
	}
	if len(buf) < n {
		return s.respond(cmd, badField, 0)
	}
	if _, err := s.t.Disk.WriteAt(buf, lba*BlockSize); err != nil {
		s.t.logf("write at block %d failed: %v", lba, err)
		return s.respond(cmd, writeFail, 0)
	}
	if fua := cdb[0] != 0x0a && cdb[1]&0x08 != 0; fua {
		if err := s.t.Disk.Flush(); err != nil {
			s.t.logf("flush failed: %v", err)
			return s.respond(cmd, writeFail, 0)
		}
	}
	return s.respond(cmd, nil, 0)
}

func pad(s string, n int) []byte {
	b := []byte(s)
	for len(b) < n {
		b = append(b, ' ')
	}
	return b[:n]
}

func (s *conn) inquiry(cmd *pdu, cdb []byte, lun uint64) error {
	alloc := int(binary.BigEndian.Uint16(cdb[3:]))
	kind := byte(0x00)
	if lun != 0 {
		kind = 0x7f
	}
	if cdb[1]&1 == 0 {
		if cdb[2] != 0 {
			return s.respond(cmd, badField, 0)
		}
		b := []byte{kind, 0, 0x05, 0x02, 31, 0, 0, 0x02}
		b = append(b, pad("ESPCRYPT", 8)...)
		b = append(b, pad("Live vault", 16)...)
		b = append(b, pad("1.0", 4)...)
		return s.dataIn(cmd, trim(b, alloc))
	}
	var page []byte
	switch cdb[2] {
	case 0x00:
		page = []byte{0x00, 0x80, 0x83, 0xb0}
	case 0x80:
		page = []byte(s.t.Serial)
	case 0x83:
		id := append(pad("ESPCRYPT", 8), s.t.Serial...)
		page = append([]byte{0x02, 0x01, 0, byte(len(id))}, id...)
	case 0xb0:
		page = make([]byte, 60)
		binary.BigEndian.PutUint16(page[2:], 8)                            // optimal transfer granularity: 4 KiB
		binary.BigEndian.PutUint32(page[4:], uint32(s.maxBurst/BlockSize)) // maximum transfer length
	default:
		return s.respond(cmd, badField, 0)
	}
	b := []byte{kind, cdb[2], byte(len(page) >> 8), byte(len(page))}
	return s.dataIn(cmd, trim(append(b, page...), alloc))
}
