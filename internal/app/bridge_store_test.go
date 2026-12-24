package app

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"testing"
)

// The extension of the folder and the one of the Chrome Web Store may talk to
// the app, and nothing else may.
func TestBridgeOrigins(t *testing.T) {
	bridgeState.Lock()
	bridgeState.token = "test"
	bridgeState.Unlock()
	for origin, want := range map[string]bool{
		"chrome-extension://ahgbihcioafplcliaofcgbcdeaglopof/": true,
		"chrome-extension://ocfofjmiimibbdpkgjckoemlcnflpcgd/": true,
		"firefox:extension@espcrypt.org":                       true,
		"safari:espcrypt":                                      true,
		"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/": false,
		"firefox:another@example.org":                          false,
		"chrome-extension://ocfofjmiimibbdpkgjckoemlcnflpcgd":  false,
		"": false,
	} {
		here, there := net.Pipe()
		go (&App{}).serveBridge(there)
		go fmt.Fprintf(here, `{"token":"test","origin":%q,"req":{"rid":1,"op":"hello"}}`+"\n", origin)
		var reply struct {
			OK bool `json:"ok"`
		}
		line, err := bufio.NewReader(here).ReadBytes('\n')
		if err != nil || json.Unmarshal(line, &reply) != nil {
			t.Fatalf("%q: %v %s", origin, err, line)
		}
		if reply.OK != want {
			t.Errorf("%q: %s", origin, line)
		}
		here.Close()
	}
}
