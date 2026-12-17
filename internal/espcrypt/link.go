package espcrypt

import (
	"strings"
	"sync"
	"time"
)

// Over the air nothing says that a board lost its power: the connection just
// goes quiet, and a command waits many seconds before it gives up. So the
// board is asked every few seconds whether it is still there. Its firmware
// answers that apart from its commands, also while one is running.
const (
	// LinkCheckInterval is the pause between two checks.
	LinkCheckInterval = 2 * time.Second

	linkAnswerTime = time.Second
	linkMisses     = 4
)

type linkWatch struct {
	mu       sync.Mutex
	answered bool // it answered a check at least once on this network
	misses   int
	heard    time.Time
}

func (w *linkWatch) alive() {
	w.mu.Lock()
	w.misses, w.heard = 0, time.Now()
	w.mu.Unlock()
}

// LinkAlive: the board answered something over the air a moment ago.
func (d *Device) LinkAlive() bool {
	d.watch.mu.Lock()
	defer d.watch.mu.Unlock()
	return d.watch.misses == 0 && time.Since(d.watch.heard) < 10*time.Second
}

// LinkLost asks a board over the air whether it is still there and reports
// true once it missed several checks in a row (after about 12 seconds). On a
// network that does not let the checks through it is always false, and a lost
// board then shows by its commands failing.
func (d *Device) LinkLost() bool {
	if d.Link == nil || d.gone.Load() {
		return false
	}
	d.cacheMu.Lock()
	id := d.last.DeviceID
	d.cacheMu.Unlock()
	if id == "" {
		return false
	}
	began := time.Now()
	b, err := ProbeWiFi(d.Link.Address(), linkAnswerTime)
	ok := err == nil && strings.EqualFold(b.ID, id)
	if !ok {
		d.watch.mu.Lock()
		look := d.watch.answered && d.watch.misses == linkMisses-1
		d.watch.mu.Unlock()
		if look {
			// Last look: the router may have given it another address.
			boards, _ := DiscoverWiFi(linkAnswerTime)
			for _, b := range boards {
				ok = ok || strings.EqualFold(b.ID, id)
			}
		}
	}
	d.watch.mu.Lock()
	defer d.watch.mu.Unlock()
	switch {
	case ok:
		d.watch.answered, d.watch.misses, d.watch.heard = true, 0, time.Now()
	case d.watch.heard.After(began):
		d.watch.misses = 0
	case d.watch.answered:
		d.watch.misses++
	}
	return d.watch.misses >= linkMisses
}

// Gone: the connection was retired and is not used again.
func (d *Device) Gone() bool { return d.gone.Load() }
