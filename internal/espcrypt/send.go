package espcrypt

import (
	"encoding/base64"
	"errors"
	"strings"
)

// NewReceiveCode has the board make a key pair for something that somebody will
// send. Only the public half comes out, with the id to find it again.
func (d *Device) NewReceiveCode() (id, public []byte, err error) {
	var out struct {
		ID     string `json:"id"`
		Public string `json:"public"`
	}
	if err := sendErr(d.call(request{Command: "send_key"}, &out)); err != nil {
		return nil, nil, err
	}
	if id, err = base64.StdEncoding.DecodeString(out.ID); err != nil {
		return nil, nil, err
	}
	public, err = base64.StdEncoding.DecodeString(out.Public)
	return id, public, err
}

// ReceiveKey gives the key of one file that was sent to this board.
func (d *Device) ReceiveKey(id, sender []byte) ([]byte, error) {
	var out struct {
		Key string `json:"key"`
	}
	ask := append(append([]byte{}, id...), sender...)
	if err := sendErr(d.call(request{Command: "send_key", Data: base64.StdEncoding.EncodeToString(ask)}, &out)); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Key)
}

func sendErr(err error) error {
	switch {
	case err == nil:
		return nil
	case strings.Contains(err.Error(), "unknown command"):
		return errors.New("the firmware on your espvault cannot receive files yet; update it first")
	case strings.Contains(err.Error(), "nothing was ever asked for"):
		return errors.New("this file was shared with another espvault; only that one can open it")
	}
	return err
}
