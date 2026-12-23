package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	Machines   = "machines"
	Containers = "containers"
	beatEvery  = 20 * time.Second
	beatStale  = 90
)

var ErrLost = errors.New("SERVER_TAKEN_OVER: another computer took this over")

type Owner struct {
	Session string `json:"session"`
	PC      string `json:"pc"`
	Since   int64  `json:"since"`
	Quiet   int64  `json:"quiet"`
	Mine    bool   `json:"mine"`
	// Here is set when this computer left the lease behind (a crash, an update,
	// a lost connection): nothing uses it, so it is safe to take back.
	Here bool `json:"here"`
}

func (o Owner) Silent() bool { return o.Quiet > beatStale }

type BusyError struct{ Owner Owner }

func (e *BusyError) Error() string {
	where := e.Owner.PC
	if where == "" {
		where = "another computer"
	}
	return "SERVER_IN_USE: this is still open on " + where + "; close it there first"
}

type Disk struct{ Name, Socket string }

type Item struct {
	ID      string
	Version string
	Used    int64
	Owner   *Owner
}

func PCName() string {
	name, err := os.Hostname()
	if err != nil || strings.TrimSpace(name) == "" {
		return "this computer"
	}
	name, _, _ = strings.Cut(name, ".")
	return name
}

func (r Record) sealLabel(id, pc string) string {
	sealed, err := Seal(r.Derive("label", id), "label|"+id, []byte(pc))
	if err != nil {
		return "-"
	}
	return base64.RawURLEncoding.EncodeToString(sealed)
}

func (r Record) openLabel(id, label string) string {
	raw, err := base64.RawURLEncoding.DecodeString(label)
	if err != nil {
		return ""
	}
	plain, err := Open(r.Derive("label", id), "label|"+id, raw)
	if err != nil {
		return ""
	}
	return string(plain)
}

func (r Record) owner(id, line string) *Owner {
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "lock" {
		return nil
	}
	since, _ := strconv.ParseInt(f[3], 10, 64)
	quiet, _ := strconv.ParseInt(f[4], 10, 64)
	return &Owner{Session: f[1], PC: r.openLabel(id, f[2]), Since: since, Quiet: max(quiet, 0)}
}

func (r Record) busy(id, out string) error {
	for _, l := range strings.Split(out, "\n") {
		if o := r.owner(id, l); o != nil {
			return &BusyError{Owner: *o}
		}
	}
	return &BusyError{}
}

func (r Record) HelperError(id, out string, err error) error {
	if exitCode(err) == 3 {
		return r.busy(id, out)
	}
	return leaseError(&r, id, out, err)
}

type Lease struct {
	Kind    string
	ID      string
	Session string
	record  Record
	conn    *Conn
	m       *Manager
}

func NewSession() string { return randomToken(16) }

func (m *Manager) Acquire(ctx context.Context, r Record, conn *Conn, kind, id, session, publicKey string, take bool) (*Lease, error) {
	mode := "new"
	if take {
		mode = "take"
	}
	if publicKey == "" {
		publicKey = "-"
	}
	out, err := conn.Helper(ctx, "acquire", kind, id, session, r.sealLabel(id, m.pc()), strings.ReplaceAll(publicKey, " ", "_"), mode)
	switch exitCode(err) {
	case 3:
		return nil, r.busy(id, out)
	case 5:
		return nil, errors.New("this is no longer on the server")
	}
	if err != nil {
		return nil, err
	}
	m.hold(session)
	return &Lease{Kind: kind, ID: id, Session: session, record: r, conn: conn, m: m}, nil
}

func parseDisks(out string) []Disk {
	var disks []Disk
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "disk" {
			disks = append(disks, Disk{Name: f[1], Socket: f[2]})
		}
	}
	return disks
}

func leaseError(r *Record, id, out string, err error) error {
	switch exitCode(err) {
	case 4:
		if r != nil {
			var busy *BusyError
			if errors.As(r.busy(id, out), &busy) && busy.Owner.PC != "" {
				return fmt.Errorf("%w (%s)", ErrLost, busy.Owner.PC)
			}
		}
		return ErrLost
	case 6:
		return ErrRestarted
	}
	return err
}

var ErrRestarted = errors.New("the server restarted while this was in use")

func (l *Lease) Serve(ctx context.Context) ([]Disk, error) {
	out, err := l.conn.Helper(ctx, "serve", l.Kind, l.ID, l.Session)
	if err != nil {
		return nil, leaseError(&l.record, l.ID, out, err)
	}
	return parseDisks(out), nil
}

func (l *Lease) Beat(ctx context.Context) error {
	out, err := l.conn.Helper(ctx, "beat", l.Kind, l.ID, l.Session)
	return leaseError(&l.record, l.ID, out, err)
}

func (l *Lease) Release(ctx context.Context) error {
	_, err := l.conn.Helper(ctx, "release", l.Kind, l.ID, l.Session)
	l.m.unhold(l.Session, err == nil)
	return err
}

// HandOver gives the lease to another process (the one that runs a machine).
func (l *Lease) HandOver(pid int) {
	l.m.unhold(l.Session, pid <= 0)
	if f := l.m.heldFile(l.Session); f != "" && pid > 0 {
		_ = os.WriteFile(f, []byte(strconv.Itoa(pid)), 0o600)
	}
}

func (l *Lease) Swap(ctx context.Context, tmp string) error {
	out, err := l.conn.Helper(ctx, "swap", l.Kind, l.ID, l.Session, tmp)
	return leaseError(&l.record, l.ID, out, err)
}

func (l *Lease) Drop(ctx context.Context) error {
	_, err := l.conn.Helper(ctx, "drop", l.Kind, l.ID, l.Session)
	if err == nil {
		l.m.unhold(l.Session, true)
	}
	return err
}

func (l *Lease) keep(ctx context.Context, lost func(error)) {
	t := time.NewTicker(beatEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := l.Beat(ctx); errors.Is(err, ErrLost) {
			lost(err)
			return
		}
	}
}

func (r Record) items(out string) []Item {
	var items []Item
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 4 && f[0] == "item" && idExpression.MatchString(f[1]) {
			used, _ := strconv.ParseInt(f[3], 10, 64)
			items = append(items, Item{ID: f[1], Version: f[2], Used: used})
		} else if len(items) > 0 {
			if o := r.owner(items[len(items)-1].ID, l); o != nil {
				items[len(items)-1].Owner = o
			}
		}
	}
	return items
}

func (m *Manager) Items(ctx context.Context, r Record, conn *Conn, kind string) ([]Item, error) {
	out, err := conn.Helper(ctx, "list", kind)
	if err != nil {
		return nil, err
	}
	return r.items(out), nil
}

func (m *Manager) ReadConfig(ctx context.Context, r Record, conn *Conn, kind, id string, into any) error {
	files, err := conn.SFTP(ctx)
	if err != nil {
		return err
	}
	data, err := readFile(files, path.Join(r.Folder, kind, id, "config.enc"), 4<<20)
	if err != nil {
		return err
	}
	plain, err := Open(r.Derive("config", id), kind+"|"+id, data)
	if err != nil {
		return errors.New("these settings do not open with the key on your espvault")
	}
	defer wipe(plain)
	return json.Unmarshal(plain, into)
}

func SealConfig(key []byte, kind, id string, from any) ([]byte, error) {
	plain, err := json.Marshal(from)
	if err != nil {
		return nil, err
	}
	defer wipe(plain)
	return Seal(key, kind+"|"+id, plain)
}

func (m *Manager) WriteConfig(ctx context.Context, r Record, conn *Conn, kind, id, session string, from any) error {
	sealed, err := SealConfig(r.Derive("config", id), kind, id, from)
	if err != nil {
		return err
	}
	out, err := conn.HelperInput(ctx, sealed, "config", kind, id, session)
	return leaseError(&r, id, out, err)
}

func (m *Manager) MakeImage(ctx context.Context, conn *Conn, kind, id, name string, size int64) error {
	_, err := conn.Helper(ctx, "image", kind, id, name, strconv.FormatInt(size, 10))
	return err
}
