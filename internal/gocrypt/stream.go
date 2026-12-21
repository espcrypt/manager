package gocrypt

import (
	"encoding/binary"
	"errors"
	"io"
	"runtime"
)

const batch = 32

type reader struct {
	c     *Crypt
	r     io.Reader
	file  []byte
	block uint64
	raw   []byte
	plain []byte
	have  []byte
	err   error
}

func (c *Crypt) Reader(r io.Reader) io.Reader {
	return &reader{c: c, r: r, raw: make([]byte, batch*CipherBlock), plain: make([]byte, 0, batch*BlockSize)}
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func (r *reader) header() error {
	h := make([]byte, HeaderSize)
	n, err := io.ReadFull(r.r, h)
	if n == 0 && errors.Is(err, io.EOF) {
		return io.EOF
	}
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return ErrDamaged
		}
		return err
	}
	if binary.BigEndian.Uint16(h) != version || allZero(h[2:]) {
		return ErrDamaged
	}
	r.file = h[2:]
	return nil
}

func (r *reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.file == nil && r.err == nil {
		r.err = r.header()
	}
	for len(r.have) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		n, err := io.ReadFull(r.r, r.raw)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = io.EOF
		}
		r.err = err
		if n > 0 {
			if derr := r.open(r.raw[:n]); derr != nil {
				r.err, r.have = derr, nil
				return 0, derr
			}
		}
	}
	n := copy(p, r.have)
	r.have = r.have[n:]
	return n, nil
}

func (r *reader) open(raw []byte) error {
	r.plain = r.plain[:0]
	count := (len(raw) + CipherBlock - 1) / CipherBlock
	last := len(raw) - (count-1)*CipherBlock
	if last <= overhead {
		return ErrDamaged
	}
	r.plain = r.plain[:(count-1)*BlockSize+last-overhead]
	first := r.block
	err := parallel(count, func(i int) error {
		b := raw[i*CipherBlock : min((i+1)*CipherBlock, len(raw))]
		out := r.plain[i*BlockSize : i*BlockSize+len(b)-overhead]
		if allZero(b[:IVSize]) {
			if !allZero(b) {
				return ErrDamaged
			}
			clear(out)
			return nil
		}
		if _, err := r.c.content.Open(out[:0:len(out)], b[:IVSize], b[IVSize:], aad(first+uint64(i), r.file)); err != nil {
			return ErrDamaged
		}
		return nil
	})
	r.block += uint64(count)
	r.have = r.plain
	return err
}

func parallel(n int, fn func(int) error) error {
	workers := min(n, runtime.GOMAXPROCS(0), 4)
	if n < 8 || workers < 2 {
		for i := range n {
			if err := fn(i); err != nil {
				return err
			}
		}
		return nil
	}
	errs := make(chan error, workers)
	for w := range workers {
		go func() {
			var err error
			for i := w; i < n && err == nil; i += workers {
				err = fn(i)
			}
			errs <- err
		}()
	}
	var first error
	for range workers {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return first
}

type encrypter struct {
	c     *Crypt
	r     io.Reader
	file  []byte
	block uint64
	plain []byte
	out   []byte
	have  []byte
	begun bool
	err   error
}

func (c *Crypt) Encrypter(r io.Reader) io.Reader {
	return &encrypter{c: c, r: r, file: Random(16), plain: make([]byte, batch*BlockSize), out: make([]byte, HeaderSize+batch*CipherBlock)}
}

func (e *encrypter) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(e.have) == 0 {
		if e.err != nil {
			return 0, e.err
		}
		n, err := io.ReadFull(e.r, e.plain)
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = io.EOF
		}
		e.err = err
		if n == 0 {
			continue
		}
		at := 0
		if !e.begun {
			binary.BigEndian.PutUint16(e.out, version)
			copy(e.out[2:], e.file)
			at, e.begun = HeaderSize, true
		}
		count := (n + BlockSize - 1) / BlockSize
		body := e.out[at:]
		first := e.block
		nonces := Random(count * IVSize)
		_ = parallel(count, func(i int) error {
			in := e.plain[i*BlockSize : min((i+1)*BlockSize, n)]
			dst := body[i*CipherBlock : i*CipherBlock+IVSize]
			copy(dst, nonces[i*IVSize:])
			e.c.content.Seal(dst, dst[:IVSize:IVSize], in, aad(first+uint64(i), e.file))
			return nil
		})
		e.block += uint64(count)
		e.have = e.out[:at+n+count*overhead]
	}
	n := copy(p, e.have)
	e.have = e.have[n:]
	return n, nil
}
