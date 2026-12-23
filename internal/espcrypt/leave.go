package espcrypt

import "strings"

// Leaving says whether a board was locked when this computer left it.
type Leaving int

const (
	LeftLocked Leaving = iota
	// LeftShared: another computer uses it, so it stays open.
	LeftShared
	// LeftUnsure: its firmware cannot tell whether another computer uses it,
	// and one could, so it stays open.
	LeftUnsure
)

// Leave tells the board that nobody is at this computer. The open vault is the
// same one for every computer, so the board locks only when no other uses it.
// own is the key ID this computer is paired with, or "".
func (d *Device) Leave(own string) (Leaving, error) {
	var r struct {
		Locked bool `json:"locked"`
	}
	err := d.call(request{Command: "leave"}, &r)
	switch {
	case err == nil && r.Locked:
		d.setCachedUnlocked(false)
		return LeftLocked, nil
	case err == nil:
		return LeftShared, nil
	case !strings.Contains(err.Error(), "unknown command"):
		return LeftUnsure, err
	}
	// Older firmware. Another computer could be on the cable, or on Wi-Fi.
	if d.Link != nil {
		return LeftUnsure, nil
	}
	var radio RadioStatus
	if err := d.Command("radio_get", "", "", "", "", &radio); err != nil && !strings.Contains(err.Error(), "unknown command") {
		return LeftUnsure, err
	}
	if radio.WiFiActive {
		for _, c := range radio.Clients {
			if !strings.EqualFold(c.KeyID, own) {
				return LeftUnsure, nil
			}
		}
	}
	return LeftLocked, d.Lock()
}

// LeaveOrLock is for when this computer stops using the board: older firmware
// that cannot tell whether another one uses it is locked, as always.
func (d *Device) LeaveOrLock(own string) error {
	left, err := d.Leave(own)
	if err != nil || left == LeftUnsure {
		return d.Lock()
	}
	return nil
}
