package main

import (
	"sync"
	"time"

	"espcrypt/internal/server"
	"espcrypt/internal/vmachine"
)

// Machines that did not answer are left alone for a while: on Windows a closed
// port takes seconds to say so.
var (
	quietMu sync.Mutex
	quiet   = map[string]time.Time{}
)

// LiveTraffic tells what every live vault and every machine with its disk on a
// server has moved over the network.
func (a *App) LiveTraffic() []server.Traffic {
	a.servers()
	out := a.drives.Traffic()
	found := make(chan server.Traffic, 64)
	asked := 0
	for _, s := range vmachine.Running() {
		quietMu.Lock()
		skip := time.Now().Before(quiet[s.Session])
		quietMu.Unlock()
		if skip || asked == cap(found) {
			continue
		}
		asked++
		go func() {
			st, ok := s.Status()
			if !ok {
				quietMu.Lock()
				quiet[s.Session] = time.Now().Add(15 * time.Second)
				quietMu.Unlock()
			}
			found <- server.Traffic{Kind: "machine", Server: s.Server, ID: s.ID, Read: st.Read, Written: st.Written, Ms: st.Ms, Up: st.Up, At: st.At}
		}()
	}
	late := time.After(700 * time.Millisecond)
	for ; asked > 0; asked-- {
		select {
		case t := <-found:
			if t.At > 0 {
				out = append(out, t)
			}
		case <-late:
			return out
		}
	}
	return out
}
