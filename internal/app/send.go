package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strings"
	"time"

	"espcrypt/internal/front"
	"espcrypt/internal/sealfile"
	"espcrypt/internal/vault"
)

// Files and messages to somebody else with an espvault, see sealfile/send.go.

// ReceiveCode was made here and given to somebody. Only the name is private,
// and that stays on this computer.
type ReceiveCode struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Code  string `json:"code"`
	Check string `json:"check"`
	Board string `json:"board"` // the serial of the espvault
	Made  int64  `json:"made"`
	Used  int64  `json:"used"`
}

type SendTo struct {
	Check string `json:"check"`
	// Own: the code was made on this computer, so it goes to the user.
	Own bool `json:"own"`
}

type Received struct {
	Path     string `json:"path"`
	From     string `json:"from"` // who got the code, when it was made here
	Known    bool   `json:"known"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Folder   bool   `json:"folder"`
	Text     string `json:"text"`
	SaveIn   string `json:"saveIn"`
	Modified int64  `json:"modified"`
}

func receiveCodesPath() string { return filepath.Join(configDir(), "receive.json") }

func readReceiveCodes() ([]ReceiveCode, error) {
	var l []ReceiveCode
	data, err := os.ReadFile(receiveCodesPath())
	if errors.Is(err, fs.ErrNotExist) {
		return l, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &l)
	}
	return l, err
}

func (a *App) changeReceiveCodes(change func([]ReceiveCode) []ReceiveCode) error {
	a.sealed.mu.Lock()
	defer a.sealed.mu.Unlock()
	l, err := readReceiveCodes()
	if err != nil {
		return fmt.Errorf("the list of receive codes cannot be read: %w", err)
	}
	data, err := json.Marshal(change(l))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	tmp := receiveCodesPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, receiveCodesPath()); err != nil {
		return err
	}
	a.emit("receive:changed", nil)
	return nil
}

// ListReceiveCodes has the newest first.
func (a *App) ListReceiveCodes() ([]ReceiveCode, error) {
	a.sealed.mu.Lock()
	defer a.sealed.mu.Unlock()
	all, err := readReceiveCodes()
	l := []ReceiveCode{}
	for _, c := range all {
		// Leaves out codes of a kind that is not used any more.
		if _, err := sealfile.ReadCode(c.Code); err == nil {
			l = append(l, c)
		}
	}
	sort.SliceStable(l, func(i, j int) bool { return l[i].Made > l[j].Made })
	return l, err
}

func (a *App) receiveCode(id string) (ReceiveCode, bool) {
	l, _ := a.ListReceiveCodes()
	for _, c := range l {
		if c.ID == id {
			return c, true
		}
	}
	return ReceiveCode{}, false
}

// MakeReceiveCode has the espvault make a new key pair and gives its public
// half as a code for one person.
func (a *App) MakeReceiveCode(name string) (ReceiveCode, error) {
	e, err := a.activeVault()
	if err != nil {
		return ReceiveCode{}, errors.New("connect your espvault first")
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return ReceiveCode{}, errors.New("type who will send you something")
	}
	st, err := e.Device.CachedStatus(statusFreshness(e, 5*time.Second))
	if err != nil {
		return ReceiveCode{}, err
	}
	if !st.Send {
		return ReceiveCode{}, errors.New("the firmware on your espvault cannot receive files yet; update it first")
	}
	if !st.Unlocked {
		return ReceiveCode{}, a.needUnlocked(e, "to make a receive code")
	}
	id, public, err := e.Device.NewReceiveCode()
	if err != nil {
		return ReceiveCode{}, err
	}
	c, err := sealfile.NewCode(id, public)
	if err != nil {
		return ReceiveCode{}, err
	}
	made := ReceiveCode{ID: c.ID(), Name: name, Code: c.String(), Check: c.Check(), Board: e.Info.serialKey(), Made: time.Now().Unix()}
	if err := a.changeReceiveCodes(func(l []ReceiveCode) []ReceiveCode { return append(l, made) }); err != nil {
		return ReceiveCode{}, err
	}
	a.logf("info", "[Send] Made a receive code")
	return made, nil
}

// ForgetReceiveCode takes a code off the list. What was sent with it can still
// be opened, but the app cannot tell any more who it is from.
func (a *App) ForgetReceiveCode(id string) error {
	return a.changeReceiveCodes(func(l []ReceiveCode) []ReceiveCode {
		kept := l[:0]
		for _, c := range l {
			if c.ID != id {
				kept = append(kept, c)
			}
		}
		return kept
	})
}

// SaveReceiveCode puts a receive code in a text file, for where it is too long
// to paste.
func (a *App) SaveReceiveCode(id string) (string, error) {
	c, ok := a.receiveCode(id)
	if !ok {
		return "", errors.New("this receive code is not on the list any more")
	}
	return a.saveFile("Save the receive code", "espcrypt receive code.txt", []byte(c.Code+"\r\n"), front.Filter{Name: "Text files (*.txt)", Pattern: "*.txt"})
}

// OpenReceiveCode reads a receive code from a text file.
func (a *App) OpenReceiveCode() (string, error) {
	_, data, err := a.openFile("Open a receive code", front.Filter{Name: "Text files (*.txt)", Pattern: "*.txt"})
	if err != nil {
		return "", err
	}
	c, err := sealfile.ReadCode(string(data))
	if err != nil {
		return "", err
	}
	return c.String(), nil
}

func (a *App) CheckReceiveCode(code string) (SendTo, error) {
	c, err := sealfile.ReadCode(code)
	if err != nil {
		return SendTo{}, err
	}
	_, own := a.receiveCode(c.ID())
	return SendTo{Check: c.Check(), Own: own}, nil
}

// SendFiles makes a file next to each one that only the owner of the code can
// open. The originals stay as they are.
func (a *App) SendFiles(code string, paths []string) ([]FileDone, error) {
	c, err := sealfile.ReadCode(code)
	if err != nil {
		return nil, err
	}
	ctx, cancel := a.filesContext()
	defer cancel()
	out := make([]FileDone, 0, len(paths))
	for i, p := range paths {
		d := FileDone{Path: p}
		k, err := c.Key()
		var done sealfile.Sealed
		if err == nil {
			done, err = sealfile.Encrypt(ctx, k, p, a.filesProgress(many("Encrypting", filepath.Base(p), i, len(paths))))
		}
		switch {
		case ctx.Err() != nil:
			d.Error = "Stopped"
		case err != nil:
			d.Error = err.Error()
			a.logf("error", "[Send] Encrypting %s failed: %v", p, err)
		default:
			d.Out = done.Path
			a.logf("info", "[Send] Encrypted %s for somebody else", p)
		}
		out = append(out, d)
	}
	return out, nil
}

func (a *App) SendText(code, text string) (string, error) {
	c, err := sealfile.ReadCode(code)
	if err != nil {
		return "", err
	}
	return c.SealText(text)
}

// receivedKey asks the espvaults that are here for the key of something that
// was sent with a receive code.
func (a *App) receivedKey(id string, ask func(sealfile.Receiver) (sealfile.Key, error)) (sealfile.Key, error) {
	code, _ := a.receiveCode(id)
	boards := a.boardsByUse()
	if len(boards) == 0 {
		return sealfile.Key{}, errors.New("connect your espvault first")
	}
	mine := func(e *vaultDeviceConnection) bool { return code.Board != "" && e.Info.serialKey() == code.Board }
	sort.SliceStable(boards, func(i, j int) bool { return mine(boards[i]) && !mine(boards[j]) })
	var locked *vaultDeviceConnection
	var failed error
	for _, e := range boards {
		st, err := e.Device.CachedStatus(statusFreshness(e, 5*time.Second))
		switch {
		case err != nil:
			failed = fmt.Errorf("%s does not answer: %w", e.Info.Label, err)
			continue
		case !st.StorageReady:
			continue
		case !st.Send:
			if failed == nil {
				failed = errors.New("the firmware on your espvault cannot receive files yet; update it first")
			}
			continue
		case !st.Unlocked:
			if locked == nil {
				locked = e
			}
			continue
		}
		k, err := ask(e.Device)
		if err == nil {
			return k, nil
		}
		if failed == nil || mine(e) {
			failed = err
		}
	}
	switch {
	case locked != nil && (code.Board == "" || mine(locked)):
		return sealfile.Key{}, a.needUnlocked(locked, "to open what you received")
	case code.Board != "" && !mine(boards[0]):
		return sealfile.Key{}, fmt.Errorf("the receive code for this was made with %s; connect that espvault, or put its backup on this one", vault.ChipLabel(code.Board))
	case failed != nil:
		return sealfile.Key{}, failed
	}
	return sealfile.Key{}, sealfile.ErrSent
}

func (a *App) received(id string) Received {
	c, ok := a.receiveCode(id)
	if ok {
		_ = a.changeReceiveCodes(func(l []ReceiveCode) []ReceiveCode {
			for i := range l {
				if l[i].ID == id {
					l[i].Used = time.Now().Unix()
				}
			}
			return l
		})
	}
	return Received{From: c.Name, Known: ok}
}

// LookAtReceived tells what is in a file that somebody sent, without saving it.
func (a *App) LookAtReceived(path string) (Received, error) {
	id, err := sealfile.SentTo(path)
	if err != nil {
		return Received{}, err
	}
	if id == "" {
		return Received{}, errors.New("this file was not sent to you: it was encrypted with an espvault itself")
	}
	k, err := a.keyOfFile(path)
	if err != nil {
		return Received{}, err
	}
	about, err := k.Read(path)
	if err != nil {
		return Received{}, err
	}
	r := a.received(id)
	r.Path, r.Name, r.Size, r.Folder, r.Modified, r.SaveIn = path, about.Name, about.Size, about.Folder, about.Modified, saveFolder(path)
	return r, nil
}

func (a *App) OpenReceivedText(text string) (Received, error) {
	m, err := sealfile.ReadMessage(text)
	if err != nil {
		return Received{}, err
	}
	k, err := a.receivedKey(m.SentTo(), m.Key)
	if err != nil {
		return Received{}, err
	}
	body, err := m.Open(k)
	if err != nil {
		return Received{}, err
	}
	r := a.received(m.SentTo())
	r.Text = body
	return r, nil
}

func saveFolder(path string) string {
	if home, err := os.UserHomeDir(); err == nil {
		d := filepath.Join(home, "Downloads")
		if i, err := os.Stat(d); err == nil && i.IsDir() {
			return d
		}
	}
	return filepath.Dir(path)
}

func (a *App) PickSaveFolder(now string) (string, error) {
	p, err := front.OpenFolder(front.Files{Title: "Where to save it", Folder: now, InPlace: true})
	if err != nil || p == "" {
		return "", orCancelled(err)
	}
	return p, nil
}

// SaveReceived puts what somebody sent in a folder, readable.
func (a *App) SaveReceived(path, dir string) (string, error) {
	k, err := a.keyOfFile(path)
	if err != nil {
		return "", err
	}
	ctx, cancel := a.filesContext()
	defer cancel()
	out, err := sealfile.Decrypt(ctx, k, path, dir, a.filesProgress(many("Decrypting", filepath.Base(path), 0, 1)))
	if ctx.Err() != nil && err != nil {
		return "", errors.New("cancelled")
	}
	if err != nil {
		a.logf("error", "[Send] Opening %s failed: %v", path, err)
		return "", err
	}
	fromElsewhere(out)
	a.logf("info", "[Send] Saved %s", out)
	return out, nil
}

// fromElsewhere has Windows warn before it starts a program from somebody else,
// as it does for a download.
func fromElsewhere(path string) {
	if goruntime.GOOS != "windows" {
		return
	}
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if i, err := d.Info(); err == nil {
				if os.WriteFile(p+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o600) == nil {
					_ = os.Chtimes(p, time.Now(), i.ModTime())
				}
			}
		}
		return nil
	})
}
