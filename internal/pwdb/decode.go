package pwdb

import (
	"bytes"
	"errors"
)

type reader struct {
	data []byte
	pos  int
	err  error
}

func (r *reader) varint() int {
	var v uint64
	var shift uint
	for {
		if r.pos >= len(r.data) || shift > 35 {
			r.err = errors.New("the password store is damaged")
			return 0
		}
		b := r.data[r.pos]
		r.pos++
		v |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return int(v)
		}
		shift += 7
	}
}

func (r *reader) byte() byte {
	if r.pos >= len(r.data) {
		r.err = errors.New("the password store is damaged")
		return 0
	}
	b := r.data[r.pos]
	r.pos++
	return b
}

func (r *reader) take(n int) []byte {
	if n < 0 || r.pos+n > len(r.data) {
		r.err = errors.New("the password store is damaged")
		return nil
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b
}

func Decode(data []byte) (*DB, error) {
	if len(data) == 0 {
		return &DB{}, nil
	}
	if !bytes.HasPrefix(data, magic) {
		return nil, errors.New("this is not an espvault password store, or it was made by a newer version")
	}
	r := &reader{data: data, pos: len(magic)}
	db := &DB{NextID: r.varint()}
	nStrings := r.varint()
	var table []string
	if nStrings > 0 {
		used := r.varint()
		var lengths [256]uint8
		for i := 0; i < used && r.err == nil; i++ {
			sym, l := r.byte(), r.byte()
			lengths[sym] = l
		}
		payload := r.take(r.varint())
		if r.err != nil {
			return nil, r.err
		}
		dec, err := newDecoder(lengths)
		if err != nil {
			return nil, err
		}
		stream, err := dec.decode(payload, nStrings)
		if err != nil {
			return nil, err
		}
		for _, part := range bytes.Split(stream, []byte{0}) {
			table = append(table, string(part))
		}
		table = table[:len(table)-1]
		if len(table) != nStrings {
			return nil, errors.New("the password store is damaged")
		}
	}
	str := func() string {
		i := r.varint()
		if i < 0 || i >= len(table) {
			r.err = errors.New("the password store is damaged")
			return ""
		}
		return table[i]
	}
	n := r.varint()
	for i := 0; i < n && r.err == nil; i++ {
		a := Account{ID: r.varint()}
		a.Updated = int64(r.varint()) + epoch
		flags := r.varint()
		if flags&hasTitle != 0 {
			a.Title = str()
		}
		if flags&hasUsername != 0 {
			a.Username = str()
		}
		if flags&hasEmail != 0 {
			a.Email = str()
		}
		if flags&hasPassword != 0 {
			a.Password = str()
		}
		if flags&hasNotes != 0 {
			a.Notes = str()
		}
		if flags&hasFolder != 0 {
			a.Folder = str()
		}
		if flags&hasURLs != 0 {
			for c := r.varint(); c > 0 && r.err == nil; c-- {
				a.URLs = append(a.URLs, str())
			}
		}
		if flags&hasTOTP != 0 {
			t := &TOTP{Secret: str()}
			params := r.byte()
			if int(params&3) >= len(algorithms) {
				r.err = errors.New("the password store is damaged")
			} else {
				t.Algorithm = algorithms[params&3]
			}
			t.Digits = int(params>>2&3) + 6
			t.Period = r.varint()
			a.TOTP = t
		}
		if flags&hasFields != 0 {
			for c := r.varint(); c > 0 && r.err == nil; c-- {
				name := str()
				a.Fields = append(a.Fields, Field{Name: name, Value: str()})
			}
		}
		db.Accounts = append(db.Accounts, a)
	}
	if r.err != nil {
		return nil, r.err
	}
	return db, nil
}
