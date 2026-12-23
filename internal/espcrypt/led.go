package espcrypt

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type LEDSettings struct {
	Adjustable bool           `json:"adjustable"`
	// Switchable: one LED of one colour. It is on or
	// off per state; any level above 0 is on.
	Switchable bool           `json:"switchable"`
	Default    int            `json:"default"`
	Brightness map[string]int `json:"brightness"`
	// Colors per state as #rrggbb; older firmware does not tell them.
	Colors map[string]string `json:"colors,omitempty"`
}

// HasLED: only the ESP32-S3 uses its LED. On an ESP32-C3 and C6 it stays off,
// also where older firmware still says that it can be set.
func HasLED(chip string) bool { return chip != "ESP32-C3" && chip != "ESP32-C6" }

func (d *Device) LEDSettings() (LEDSettings, error) {
	var out LEDSettings
	if st, err := d.CachedStatus(time.Hour); err == nil && !HasLED(st.Chip) {
		return out, nil
	}
	err := d.call(request{Command: "led_get"}, &out)
	if err != nil && strings.Contains(err.Error(), "unknown command") {
		return LEDSettings{}, nil
	}
	return out, err
}

func (d *Device) SetLEDBrightness(levels map[string]int) (LEDSettings, error) {
	var out LEDSettings
	if st, err := d.CachedStatus(time.Hour); err == nil && !HasLED(st.Chip) {
		return out, errors.New("this board has no LED to set")
	}
	data, err := json.Marshal(levels)
	if err != nil {
		return out, err
	}
	err = d.call(request{Command: "led_set", Data: string(data)}, &out)
	return out, err
}
