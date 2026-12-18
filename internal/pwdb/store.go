package pwdb

import "errors"

type Device interface {
	PasswordStoreRead() ([]byte, uint32, error)
	PasswordStoreWrite([]byte) error
}

func Load(d any) (*DB, error) {
	dev, ok := d.(Device)
	if !ok {
		return nil, errors.New("this connection cannot keep passwords")
	}
	data, _, err := dev.PasswordStoreRead()
	if err != nil {
		return nil, err
	}
	return Decode(data)
}

func Save(d any, db *DB) error {
	dev, ok := d.(Device)
	if !ok {
		return errors.New("this connection cannot keep passwords")
	}
	data, err := Encode(db)
	if err != nil {
		return err
	}
	return dev.PasswordStoreWrite(data)
}
