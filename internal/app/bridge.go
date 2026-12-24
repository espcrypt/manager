package app

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/accounts"
	"espcrypt/internal/front"
	"espcrypt/internal/pwdb"
	"espcrypt/internal/slots"
	"espcrypt/internal/webext"
)

const bridgeApproval = 15 * time.Minute

var bridgeState struct {
	sync.Mutex
	approvedUntil map[string]time.Time // by the origin of the extension
	token         string
	asking        string // the origin it is asked for now
}

type bridgeEnvelope struct {
	Token  string          `json:"token"`
	Origin string          `json:"origin"`
	Req    json.RawMessage `json:"req"`
}

type bridgeRequest struct {
	RID    json.RawMessage `json:"rid"`
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params"`
}

func (a *App) startBridge() {
	if a.GetSettings().NoBrowserExtension {
		_ = os.Remove(bridgeFilePath())
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		a.logf("warn", "Browser extension bridge could not start: %v", err)
		return
	}
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	token := hex.EncodeToString(raw)
	bridgeState.Lock()
	bridgeState.token = token
	bridgeState.Unlock()
	info, _ := json.Marshal(bridgeFile{Port: ln.Addr().(*net.TCPAddr).Port, Token: token})
	if err := os.WriteFile(bridgeFilePath(), info, 0o600); err != nil {
		a.logf("warn", "Browser extension bridge could not start: %v", err)
		ln.Close()
		return
	}
	a.registerNativeHost()
	a.refreshExtension()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go a.serveBridge(c)
		}
	}()
}

func (a *App) stopBridge() {
	_ = os.Remove(bridgeFilePath())
}

func (a *App) serveBridge(c net.Conn) {
	defer c.Close()
	r := bufio.NewReaderSize(c, 2*maxNative)
	for {
		line, err := r.ReadSlice('\n') // a longer line is an error
		if err != nil {
			return
		}
		var env bridgeEnvelope
		if json.Unmarshal(line, &env) != nil {
			return
		}
		bridgeState.Lock()
		okToken := subtle.ConstantTimeCompare([]byte(env.Token), []byte(bridgeState.token)) == 1
		bridgeState.Unlock()
		var req bridgeRequest
		_ = json.Unmarshal(env.Req, &req)
		reply := map[string]any{"rid": req.RID}
		switch {
		case !okToken:
			reply["ok"], reply["error"] = false, "not allowed"
		case env.Origin != webext.Origin(webext.Chrome) && env.Origin != webext.Origin(webext.Firefox) && env.Origin != webext.Origin(webext.Safari):
			reply["ok"], reply["error"] = false, "this browser extension is not the espcrypt extension"
		default:
			result, err := a.bridgeHandle(env.Origin, req)
			if err != nil {
				reply["ok"], reply["error"] = false, err.Error()
			} else {
				reply["ok"], reply["result"] = true, result
			}
		}
		out, _ := json.Marshal(reply)
		if _, err := c.Write(append(out, '\n')); err != nil {
			return
		}
	}
}

func (a *App) bridgeDevice() (id, label string, unlocked bool, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.vaultdevs[a.activeVaultID]
	if e == nil {
		return "", "", false, false
	}
	return a.activeVaultID, e.Info.Label, e.Device.PinVerified(), true
}

// bridgeApproved: what one browser may, another one asks for itself.
func bridgeApproved(origin string) bool {
	bridgeState.Lock()
	defer bridgeState.Unlock()
	return time.Now().Before(bridgeState.approvedUntil[origin])
}

// bridgeAsking: the question whether this browser may use it is open now.
func bridgeAsking(origin string) bool {
	bridgeState.Lock()
	defer bridgeState.Unlock()
	return bridgeState.asking == origin
}

// browserName is what the question calls the browser of an extension.
func browserName(origin string) string {
	switch origin {
	case webext.Origin(webext.Firefox):
		return "Firefox"
	case webext.Origin(webext.Safari):
		return "Safari"
	}
	return "the browser" // Chrome, Edge and Brave have the same one
}

func revokeBridge() {
	bridgeState.Lock()
	bridgeState.approvedUntil = nil
	bridgeState.Unlock()
}

func (a *App) bridgeState(origin string) map[string]any {
	_, label, unlocked, ok := a.bridgeDevice()
	switch {
	case !ok:
		return map[string]any{"state": "offline", "error": "No espvault is connected to the espcrypt app"}
	case !unlocked:
		return map[string]any{"state": "locked", "name": label, "asking": bridgeAsking(origin)}
	case !bridgeApproved(origin):
		return map[string]any{"state": "approval", "name": label, "asking": bridgeAsking(origin)}
	}
	return map[string]any{"state": "unlocked", "name": label}
}

func (a *App) bridgeApprove(origin string) error {
	bridgeState.Lock()
	if bridgeState.asking != "" {
		bridgeState.Unlock()
		return errors.New("the espcrypt app is already asking")
	}
	bridgeState.asking = origin
	bridgeState.Unlock()
	defer func() {
		bridgeState.Lock()
		bridgeState.asking = ""
		bridgeState.Unlock()
	}()
	if _, _, _, ok := a.bridgeDevice(); !ok {
		return errors.New("no espvault is connected to the espcrypt app")
	}
	a.ShowWindow("")
	deadline := time.Now().Add(2 * time.Minute)
	for {
		_, _, unlocked, _ := a.bridgeDevice()
		if unlocked {
			break
		}
		front.Emit("app:unlock", nil)
		if time.Now().After(deadline) {
			return errors.New("the espvault was not unlocked in time")
		}
		time.Sleep(2 * time.Second)
	}
	choice, err := front.Ask("Allow the browser extension?",
		"The espcrypt extension in "+browserName(origin)+" asks to use your passwords for 15 minutes. Allow it only if you just opened it yourself.", "Allow", "Deny")
	if err != nil || choice != "Allow" {
		return errors.New("denied in the espcrypt app")
	}
	bridgeState.Lock()
	if bridgeState.approvedUntil == nil {
		bridgeState.approvedUntil = map[string]time.Time{}
	}
	bridgeState.approvedUntil[origin] = time.Now().Add(bridgeApproval)
	bridgeState.Unlock()
	a.logf("info", "Browser extension approved for %d minutes", int(bridgeApproval.Minutes()))
	return nil
}

func (a *App) bridgeHandle(origin string, req bridgeRequest) (any, error) {
	switch req.Op {
	case "hello":
		return map[string]any{"app": "espcrypt"}, nil
	case "state":
		return a.bridgeState(origin), nil
	case "approve":
		return nil, a.bridgeApprove(origin)
	case "lock":
		revokeBridge()
		if err := a.Logout(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	_, _, unlocked, ok := a.bridgeDevice()
	if !ok || !unlocked {
		return nil, errors.New("the espvault is locked")
	}
	if !bridgeApproved(origin) {
		return nil, errors.New("approve the browser extension in the espcrypt app first")
	}
	var p struct {
		ID      int          `json:"id"`
		Field   string       `json:"field"`
		Account pwdb.Account `json:"account"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, errors.New("invalid request")
		}
	}
	switch req.Op {
	case "list":
		views, err := a.ListAccounts()
		if err != nil {
			return nil, err
		}
		sort.SliceStable(views, func(i, j int) bool { return strings.ToLower(views[i].Title) < strings.ToLower(views[j].Title) })
		return views, nil
	case "reveal":
		acc, err := a.GetAccount(p.ID)
		if err != nil {
			return nil, err
		}
		a.logf("info", "Browser extension read %q", acc.Title)
		return acc, nil
	case "code":
		acc, err := a.GetAccount(p.ID)
		if err != nil {
			return nil, err
		}
		if acc.TOTP == nil {
			return nil, errors.New("this account has no one-time code")
		}
		code, remaining := accounts.Code(acc.TOTP, time.Now())
		if code == "" {
			return nil, errors.New("this secret is not valid")
		}
		return map[string]any{"code": code, "remaining": remaining, "period": acc.TOTP.Period}, nil
	case "copy":
		// The browser cannot take it off the clipboard again, the app does.
		return nil, a.CopyAccountField(p.ID, p.Field)
	case "save":
		id, err := a.SaveAccount(p.Account)
		return id, err
	case "remove":
		return nil, a.DeleteAccount(p.ID)
	case "passkeys":
		return a.bridgePasskeys()
	case "random":
		d, err := a.keyStore()
		if err != nil {
			return nil, err
		}
		raw, err := d.NewKeyfileBytes(96)
		if err != nil {
			return nil, err
		}
		return base64.StdEncoding.EncodeToString(raw), nil
	}
	return nil, errors.New("unknown request")
}

func (a *App) bridgePasskeys() (any, error) {
	a.mu.Lock()
	e := a.vaultdevs[a.activeVaultID]
	a.mu.Unlock()
	if e == nil {
		return []any{}, nil
	}
	// The board itself, without asking every USB port for its passkeys.
	if st, err := e.Device.CachedStatus(15 * time.Second); err == nil && st.Passkey {
		return a.ListPasskeys(e.Info.Port)
	}
	devices := a.ListPasskeyDevices()
	for _, d := range devices {
		if d.Port == e.Info.Port && d.Error == "" {
			return a.ListPasskeys(d.Port)
		}
	}
	for _, d := range devices {
		if d.Error == "" {
			return a.ListPasskeys(d.Port)
		}
	}
	return []any{}, nil
}

var _ = slots.Wipe
