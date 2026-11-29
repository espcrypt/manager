package espcrypt

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"tinygo.org/x/bluetooth"
)

var (
	bleVaultService = bluetooth.NewUUID([16]byte{0xe5, 0xc7, 0x00, 0x01, 0x7a, 0x1b, 0x4c, 0x2e, 0x9d, 0x3f, 0x5b, 0x6a, 0x8c, 0x0e, 0x1f, 0x20})
	bleVaultRX      = bluetooth.NewUUID([16]byte{0xe5, 0xc7, 0x00, 0x02, 0x7a, 0x1b, 0x4c, 0x2e, 0x9d, 0x3f, 0x5b, 0x6a, 0x8c, 0x0e, 0x1f, 0x20})
	bleVaultTX      = bluetooth.NewUUID([16]byte{0xe5, 0xc7, 0x00, 0x03, 0x7a, 0x1b, 0x4c, 0x2e, 0x9d, 0x3f, 0x5b, 0x6a, 0x8c, 0x0e, 0x1f, 0x20})

	bleEnableOnce sync.Once
	bleEnableErr  error
	bleScanMu     sync.Mutex
)

type BLEBoard struct {
	Name    string
	Address bluetooth.Address
	RSSI    int16
}

func bleAdapter() (*bluetooth.Adapter, error) {
	bleEnableOnce.Do(func() { bleEnableErr = bluetooth.DefaultAdapter.Enable() })
	if bleEnableErr != nil {
		return nil, fmt.Errorf("Bluetooth is not available: %w", bleEnableErr)
	}
	return bluetooth.DefaultAdapter, nil
}

func DiscoverBLE(timeout time.Duration) ([]BLEBoard, error) {
	adapter, err := bleAdapter()
	if err != nil {
		return nil, err
	}
	bleScanMu.Lock()
	defer bleScanMu.Unlock()
	seen := map[string]BLEBoard{}
	var mu sync.Mutex
	timer := time.AfterFunc(timeout, func() { _ = adapter.StopScan() })
	defer timer.Stop()
	err = adapter.Scan(func(_ *bluetooth.Adapter, r bluetooth.ScanResult) {
		if !r.HasServiceUUID(bleVaultService) {
			return
		}
		mu.Lock()
		b := seen[r.Address.String()]
		b.Address, b.RSSI = r.Address, r.RSSI
		if name := r.LocalName(); name != "" {
			b.Name = name
		}
		seen[r.Address.String()] = b
		mu.Unlock()
	})
	if err != nil {
		return nil, err
	}
	out := make([]BLEBoard, 0, len(seen))
	for _, b := range seen {
		out = append(out, b)
	}
	return out, nil
}

type bleConn struct {
	dev     bluetooth.Device
	rx      bluetooth.DeviceCharacteristic
	chunk   int
	mu      sync.Mutex
	buf     []byte
	signal  chan struct{}
	closed  bool
	closeMu sync.Once
}

func (c *bleConn) notify(data []byte) {
	c.mu.Lock()
	c.buf = append(c.buf, data...)
	c.mu.Unlock()
	select {
	case c.signal <- struct{}{}:
	default:
	}
}

func (c *bleConn) WriteLine(line []byte) error {
	out := append(append([]byte(nil), line...), '\n')
	defer wipe(out)
	for off := 0; off < len(out); off += c.chunk {
		end := min(off+c.chunk, len(out))
		if _, err := c.rx.WriteWithoutResponse(out[off:end]); err != nil {
			return err
		}
	}
	return nil
}

func (c *bleConn) ReadLine(timeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		c.mu.Lock()
		if i := bytes.IndexByte(c.buf, '\n'); i >= 0 {
			line := append([]byte(nil), c.buf[:i]...)
			rest := copy(c.buf, c.buf[i+1:])
			wipe(c.buf[rest:])
			c.buf = c.buf[:rest]
			c.mu.Unlock()
			return line, nil
		}
		if len(c.buf) > maxResponse {
			c.mu.Unlock()
			return nil, errors.New("ESP Crypt response is too large")
		}
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return nil, errors.New("the Bluetooth connection was closed")
		}
		wait := time.Until(deadline)
		if wait <= 0 {
			return nil, errors.New("ESP Crypt did not respond over Bluetooth")
		}
		select {
		case <-c.signal:
		case <-time.After(wait):
		}
	}
}

func (c *bleConn) Close() error {
	var err error
	c.closeMu.Do(func() {
		c.mu.Lock()
		c.closed = true
		wipe(c.buf)
		c.buf = nil
		c.mu.Unlock()
		err = c.dev.Disconnect()
	})
	return err
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func dialBLE(adapter *bluetooth.Adapter, address bluetooth.Address) (*bleConn, error) {
	dev, err := adapter.Connect(address, bluetooth.ConnectionParams{})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*bleConn, error) {
		_ = dev.Disconnect()
		return nil, err
	}
	services, err := dev.DiscoverServices([]bluetooth.UUID{bleVaultService})
	if err != nil || len(services) == 0 {
		return fail(errors.New("this board has no Bluetooth vault service"))
	}
	chars, err := services[0].DiscoverCharacteristics([]bluetooth.UUID{bleVaultRX, bleVaultTX})
	if err != nil {
		return fail(err)
	}
	c := &bleConn{dev: dev, chunk: 20, signal: make(chan struct{}, 1)}
	var tx *bluetooth.DeviceCharacteristic
	for i := range chars {
		switch chars[i].UUID() {
		case bleVaultRX:
			c.rx = chars[i]
		case bleVaultTX:
			tx = &chars[i]
		}
	}
	if tx == nil || c.rx.UUID() != bleVaultRX {
		return fail(errors.New("this board has an incomplete Bluetooth vault service"))
	}
	if mtu, err := c.rx.GetMTU(); err == nil && mtu > 23 {
		c.chunk = min(int(mtu)-3, 244)
	}
	if err := tx.EnableNotifications(c.notify); err != nil {
		return fail(err)
	}
	return c, nil
}

type BLEDialer struct {
	Pairing Pairing
	mu      sync.Mutex
	addr    *bluetooth.Address
}

func (d *BLEDialer) Transport() string { return "ble" }

func (d *BLEDialer) Address() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.addr == nil {
		return ""
	}
	return d.addr.String()
}

func (d *BLEDialer) SetAddress(a bluetooth.Address) {
	d.mu.Lock()
	d.addr = &a
	d.mu.Unlock()
}

func (d *BLEDialer) Dial() (*Session, error) {
	adapter, err := bleAdapter()
	if err != nil {
		return nil, err
	}
	try := func(a bluetooth.Address) (*Session, error) {
		c, err := dialBLE(adapter, a)
		if err != nil {
			return nil, err
		}
		s, err := Handshake(c, d.Pairing, 15*time.Second)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		d.SetAddress(a)
		return s, nil
	}
	d.mu.Lock()
	known := d.addr
	d.mu.Unlock()
	if known != nil {
		if s, err := try(*known); err == nil {
			return s, nil
		} else if errors.Is(err, ErrBadHandshake) || errors.Is(err, ErrUnknownClient) {
			return nil, err
		}
	}
	boards, err := DiscoverBLE(4 * time.Second)
	if err != nil {
		return nil, err
	}
	for _, b := range boards {
		if d.Pairing.Name != "" && b.Name != "" && !strings.EqualFold(b.Name, d.Pairing.Name) {
			continue
		}
		s, err := try(b.Address)
		if err == nil {
			return s, nil
		}
		if errors.Is(err, ErrUnknownClient) || errors.Is(err, ErrBadHandshake) {
			continue
		}
	}
	return nil, fmt.Errorf("%s is not in Bluetooth range", d.Pairing.Name)
}
