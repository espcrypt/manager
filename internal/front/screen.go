package front

import (
	"net"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
)

// PassScreen connects a page to the screen of a machine, at the socket path.
// Who may do that is up to the caller; allowed checks the page it comes from.
func PassScreen(w http.ResponseWriter, q *http.Request, path string, allowed func(*http.Request) bool) {
	// First, so that a page that is refused never touches the machine.
	if !allowed(q) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	vm, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer vm.Close()
	up := websocket.Upgrader{ReadBufferSize: 32 << 10, WriteBufferSize: 64 << 10, CheckOrigin: allowed}
	page, err := up.Upgrade(w, q, nil)
	if err != nil {
		return
	}
	defer page.Close()
	go func() {
		defer vm.Close()
		for {
			_, data, err := page.ReadMessage()
			if err != nil {
				return
			}
			if _, err := vm.Write(data); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		n, err := vm.Read(buf)
		if n > 0 && page.WriteMessage(websocket.BinaryMessage, buf[:n]) != nil {
			return
		}
		if err != nil {
			return
		}
	}
}
