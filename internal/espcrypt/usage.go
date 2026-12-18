package espcrypt

import "encoding/base64"

// Usage is how often a key, keyfile, SSH key or passkey on the board was
// used, when last (Unix seconds, 0 when the board had no clock yet) and over
// which connection ("usb" or "wifi"). Firmware 0.1.58+ keeps it.
type Usage struct {
	Uses     int    `json:"uses"`
	LastUsed int64  `json:"lastUsed"`
	LastVia  string `json:"lastVia"`
}

// PeekDataObject reads a data object only to show it (a list of static
// keys); the board does not count it as a use.
func (d *Device) PeekDataObject(id byte) ([]byte, error) {
	var out struct {
		Data string `json:"data"`
	}
	if err := d.call(request{Command: "read", IDValue: int(id), Peek: true}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data)
}
