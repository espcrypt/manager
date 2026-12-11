package espcrypt

// Bluetooth LE: the espvault's GATT service as a line connection.
//
// Bluetooth only carries bytes. Over it runs the same session as over Wi-Fi
// (Handshake): only an espvault this computer was paired with over USB answers
// it, both sides prove they hold the pairing key, and every message is
// encrypted and authenticated with keys from a fresh key exchange. Anyone
// listening, or pretending to be either side, learns and can do nothing.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"tinygo.org/x/bluetooth"
)

var (
	bleService = bluetooth.NewUUID([16]byte{0x6e, 0x5f, 0x00, 0x01, 0x8b, 0x2a, 0x4c, 0x3e, 0x9a, 0x51, 0x7a, 0x3c, 0x1d, 0x2e, 0x4f, 0x60})
	bleRX      = bluetooth.NewUUID([16]byte{0x6e, 0x5f, 0x00, 0x02, 0x8b, 0x2a, 0x4c, 0x3e, 0x9a, 0x51, 0x7a, 0x3c, 0x1d, 0x2e, 0x4f, 0x60})
	bleTX      = bluetooth.NewUUID([16]byte{0x6e, 0x5f, 0x00, 0x03, 0x8b, 0x2a, 0x4c, 0x3e, 0x9a, 0x51, 0x7a, 0x3c, 0x1d, 0x2e, 0x4f, 0x60})
)

// The computer has one Bluetooth adapter; scans and connects take turns.
var bleMu sync.Mutex
var bleEnabled bool

func bleAdapter() (*bluetooth.Adapter, error) {
	a := bluetooth.DefaultAdapter
	if !bleEnabled {
		if err := a.Enable(); err != nil {
			return nil, fmt.Errorf("Bluetooth is not available: %w", err)
		}
		bleEnabled = true
	}
	return a, nil
}

type BLEBoard struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	Address string `json:"address"`
	addr    bluetooth.Address
}

// DiscoverBLE lists espvaults advertising the espcrypt service nearby.
func DiscoverBLE(timeout time.Duration) ([]BLEBoard, error) {
	bleMu.Lock()
	defer bleMu.Unlock()
	return discoverBLELocked(timeout, "")
}

func discoverBLELocked(timeout time.Duration, want string) ([]BLEBoard, error) {
	a, err := bleAdapter()
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	seen := map[string]BLEBoard{}
	stop := time.AfterFunc(timeout, func() { _ = a.StopScan() })
	defer stop.Stop()
	err = a.Scan(func(a *bluetooth.Adapter, r bluetooth.ScanResult) {
		if !r.HasServiceUUID(bleService) {
			return
		}
		id := ""
		for _, m := range r.ManufacturerData() {
			if m.CompanyID == 0xffff && len(m.Data) >= 6 {
				id = strings.ToUpper(hex.EncodeToString(m.Data[:6]))
			}
		}
		if id == "" {
			return
		}
		mu.Lock()
		seen[id] = BLEBoard{Name: r.LocalName(), ID: id, Address: r.Address.String(), addr: r.Address}
		mu.Unlock()
		if want != "" && strings.EqualFold(id, want) {
			_ = a.StopScan()
		}
	})
	if err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	out := make([]BLEBoard, 0, len(seen))
	for _, b := range seen {
		out = append(out, b)
	}
	return out, nil
}

type bleConn struct {
	dev   bluetooth.Device
	rx    bluetooth.DeviceCharacteristic
	chunk int

	mu     sync.Mutex
	buf    []byte
	queue  [][]byte      // whole lines not read yet
	ready  chan struct{} // signalled when a line is queued
	closed chan struct{}
	once   sync.Once

	// noResponse: writes without response work; false after one failed.
	noResponse bool
}

func (c *bleConn) onNotify(b []byte) {
	c.mu.Lock()
	c.buf = append(c.buf, b...)
	queued := false
	for {
		i := bytes.IndexByte(c.buf, '\n')
		if i < 0 {
			break
		}
		// Never drop a line: a lost reply only shows up as a time-out later.
		c.queue = append(c.queue, append([]byte(nil), c.buf[:i]...))
		c.buf = c.buf[i+1:]
		queued = true
	}
	if len(c.buf) > maxResponse {
		c.buf = nil
	}
	c.mu.Unlock()
	if queued {
		select {
		case c.ready <- struct{}{}:
		default:
		}
	}
}

// confirmEvery: one write in so many waits for the espvault's answer, so a
// long request cannot run far ahead of what the espvault has taken in.
const confirmEvery = 8

func (c *bleConn) WriteLine(line []byte) error {
	data := append(append([]byte(nil), line...), '\n')
	for i := 1; len(data) > 0; i++ {
		n := min(c.chunk, len(data))
		// A write without response goes out in the next connection event; one
		// with response waits a round trip (two events, ~60 ms on macOS).
		// The pieces arrive in order either way.
		var err error
		if c.noResponse && i%confirmEvery != 0 {
			if _, err = c.rx.WriteWithoutResponse(data[:n]); err != nil {
				c.noResponse = false
			}
		}
		if !c.noResponse || i%confirmEvery == 0 {
			_, err = c.rx.Write(data[:n])
		}
		if err != nil {
			return fmt.Errorf("sending over Bluetooth failed: %w", err)
		}
		data = data[n:]
	}
	return nil
}

func (c *bleConn) ReadLine(timeout time.Duration) ([]byte, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		c.mu.Lock()
		if len(c.queue) > 0 {
			l := c.queue[0]
			c.queue = c.queue[1:]
			c.mu.Unlock()
			return l, nil
		}
		c.mu.Unlock()
		select {
		case <-c.ready:
		case <-c.closed:
			return nil, errors.New("the Bluetooth connection was closed")
		case <-deadline.C:
			return nil, errors.New("ESP32 did not respond over Bluetooth")
		}
	}
}

func (c *bleConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.dev.Disconnect()
}

// BLEDialer opens a session with a paired espvault over Bluetooth.
type BLEDialer struct {
	Pairing Pairing
	mu      sync.Mutex
	addr    string
}

func (d *BLEDialer) Transport() string { return "ble" }

func (d *BLEDialer) Address() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.addr
}

func (d *BLEDialer) Dial() (*Session, error) {
	bleMu.Lock()
	defer bleMu.Unlock()
	boards, err := discoverBLELocked(12*time.Second, d.Pairing.DeviceID)
	if err != nil {
		return nil, err
	}
	var board *BLEBoard
	for i := range boards {
		if strings.EqualFold(boards[i].ID, d.Pairing.DeviceID) {
			board = &boards[i]
		}
	}
	if board == nil {
		return nil, fmt.Errorf("%s is not nearby over Bluetooth", d.Pairing.Name)
	}
	a, err := bleAdapter()
	if err != nil {
		return nil, err
	}
	dev, err := a.Connect(board.addr, bluetooth.ConnectionParams{ConnectionTimeout: bluetooth.NewDuration(8 * time.Second)})
	if err != nil {
		return nil, fmt.Errorf("connecting over Bluetooth failed: %w", err)
	}
	fail := func(err error) (*Session, error) {
		_ = dev.Disconnect()
		return nil, err
	}
	// Service discovery on macOS waits without a time limit when the board
	// goes quiet halfway; that would hold the adapter (and every later scan
	// and connect) for good. Give it a deadline and drop the link instead.
	type setup struct {
		c   *bleConn
		tx  bluetooth.DeviceCharacteristic
		err error
	}
	done := make(chan setup, 1)
	go func() {
		svcs, err := dev.DiscoverServices([]bluetooth.UUID{bleService})
		if err != nil || len(svcs) == 0 {
			done <- setup{err: errors.New("the espvault's Bluetooth service was not found")}
			return
		}
		chars, err := svcs[0].DiscoverCharacteristics([]bluetooth.UUID{bleRX, bleTX})
		if err != nil || len(chars) < 2 {
			done <- setup{err: errors.New("the espvault's Bluetooth service is incomplete")}
			return
		}
		c := &bleConn{dev: dev, chunk: 20, ready: make(chan struct{}, 1), closed: make(chan struct{}), noResponse: true}
		var tx bluetooth.DeviceCharacteristic
		for _, ch := range chars {
			switch ch.UUID() {
			case bleRX:
				c.rx = ch
			case bleTX:
				tx = ch
			}
		}
		if mtu, err := c.rx.GetMTU(); err == nil && mtu > 23 {
			c.chunk = min(int(mtu)-3, 244)
		}
		// On macOS GetMTU gives the longest write with response (512), not the
		// packet size (usually 185). A longer piece becomes a slow "long write"
		// of several round trips; 182 bytes fit in one packet.
		if runtime.GOOS == "darwin" {
			c.chunk = min(c.chunk, 182)
		}
		if err := tx.EnableNotifications(c.onNotify); err != nil {
			done <- setup{err: fmt.Errorf("Bluetooth notifications failed: %w", err)}
			return
		}
		done <- setup{c: c, tx: tx}
	}()
	var c *bleConn
	select {
	case r := <-done:
		if r.err != nil {
			return fail(r.err)
		}
		c = r.c
	case <-time.After(8 * time.Second):
		return fail(errors.New("the espvault did not finish connecting over Bluetooth"))
	}
	s, err := Handshake(c, d.Pairing, 15*time.Second)
	if err != nil {
		return fail(err)
	}
	d.mu.Lock()
	d.addr = board.Address
	d.mu.Unlock()
	return s, nil
}
