package espcrypt

import (
	"encoding/json"
	"strings"
)

type LEDSettings struct {
	Adjustable bool           `json:"adjustable"`
	// Switchable: one LED of one colour (ESP32-C3 Super Mini). It is on or
	// off per state; any level above 0 is on.
	Switchable bool           `json:"switchable"`
	Default    int            `json:"default"`
	Brightness map[string]int `json:"brightness"`
}

func (d *Device) LEDSettings() (LEDSettings, error) {
	var out LEDSettings
	err := d.call(request{Command: "led_get"}, &out)
	if err != nil && strings.Contains(err.Error(), "unknown command") {
		return LEDSettings{}, nil
	}
	return out, err
}

func (d *Device) SetLEDBrightness(levels map[string]int) (LEDSettings, error) {
	var out LEDSettings
	data, err := json.Marshal(levels)
	if err != nil {
		return out, err
	}
	err = d.call(request{Command: "led_set", Data: string(data)}, &out)
	return out, err
}
