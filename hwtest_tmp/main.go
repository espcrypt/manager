package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"espcrypt/internal/espcrypt"
)

const board = "90DA7246D98C"

func pairing() espcrypt.Pairing {
	dir, _ := os.UserConfigDir()
	files, _ := filepath.Glob(filepath.Join(dir, "*", "*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil || !strings.Contains(strings.ToLower(f), "esp") {
			continue
		}
		var raw struct {
			Wireless map[string]espcrypt.Pairing `json:"wireless"`
		}
		_ = json.Unmarshal(b, &raw)
		for id, p := range raw.Wireless {
			if strings.EqualFold(id, board) && p.Key != "" {
				p.DeviceID = board
				return p
			}
		}
	}
	panic("no pairing found")
}

func device(mode string) *espcrypt.Device {
	switch mode {
	case "usb":
		return &espcrypt.Device{Port: "/dev/cu.usbmodem" + board + "1"}
	case "wifi":
		return &espcrypt.Device{Port: "wifi", Link: &espcrypt.WiFiDialer{Pairing: pairing()}}
	default:
		return &espcrypt.Device{Port: "ble", Link: &espcrypt.BLEDialer{Pairing: pairing()}}
	}
}

func main() {
	mode, action := os.Args[1], os.Args[2]
	switch action {
	case "led":
		d := device(mode)
		defer d.Close()
		before, err := d.LEDSettings()
		fmt.Println(mode, "get", before.Adjustable, before.Brightness, err)
		after, err := d.SetLEDBrightness(map[string]int{"locked": 30, "unlocked": 40})
		fmt.Println(mode, "set", after.Brightness, err)
	case "reset":
		d := device(mode)
		defer d.Close()
		all := map[string]int{}
		for _, n := range []string{"locked", "unlocked", "noPassphrase", "unlocking", "backupSync", "updating", "bootConfirm", "wireless"} {
			all[n] = 72
		}
		after, err := d.SetLEDBrightness(all)
		fmt.Println(mode, "reset", after.Brightness, err)
	case "hold":
		var rounds int
		fmt.Sscan(os.Args[3], &rounds)
		d := device(mode)
		defer d.Close()
		ok := 0
		for i := range rounds {
			start := time.Now()
			st, err := d.Status()
			if err == nil {
				ok++
			}
			if i%8 == 0 || err != nil {
				fmt.Println(time.Now().Format("15:04:05"), mode, "poll", i+1, "ok", ok, "duur", time.Since(start).Round(time.Millisecond), "up", int(st.Uptime), err)
			}
			time.Sleep(15 * time.Second)
		}
		fmt.Println("totaal", ok, "/", rounds)
	case "stress":
		var rounds int
		fmt.Sscan(os.Args[3], &rounds)
		ok := 0
		for i := range rounds {
			start := time.Now()
			d := device(mode)
			st, err := d.Status()
			for range 3 {
				if err == nil {
					st, err = d.Status()
				}
			}
			d.Close()
			if err == nil && st.DeviceID == board {
				ok++
			}
			fmt.Println(time.Now().Format("15:04:05"), mode, "ronde", i+1, "ok", ok, "duur", time.Since(start).Round(100*time.Millisecond), "up", int(st.Uptime), err)
			var pause int
			fmt.Sscan(os.Args[4], &pause)
			time.Sleep(time.Duration(pause) * time.Second)
		}
		fmt.Println("totaal", ok, "/", rounds)
	}
}
