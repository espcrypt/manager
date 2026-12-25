package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"espcrypt/internal/iscsi"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
)

// A keeper is a small process that is the disk of one server vault. espcrypt
// itself may stop at any moment (force quit, a crash): the keeper then sends
// what is left to the server, locks the vault and gives it free. Without it the
// disk would be gone while the vault is still open.
//
// It has a key of its own for this vault only, so it also finds its way back
// after a network change, without the espvault.
//
// The same process, started as a guard, locks the vaults on this computer when
// espcrypt stops without doing so.
const (
	KeeperArg = "--espcrypt-vault-keeper"
	// keeperStart starts the keeper and ends at once. Windows ends all children
	// of a program together with it; a grandchild is not one of them.
	keeperStart = "--espcrypt-vault-keeper-start"
	// orphanPatience is how long a keeper without espcrypt tries to reach the
	// server: nobody is waiting, and giving up loses changes.
	orphanPatience = 12 * time.Hour
)

type keeperJob struct {
	Guard   bool    `json:"guard,omitempty"`
	Session Session `json:"session"`
	Name    string  `json:"name"`
	Size    int64   `json:"size"`
	Held    string  `json:"held"`
	Note    string  `json:"note"`
	Parent  int     `json:"parent"`
}

// order is what espcrypt tells the keeper, one per line.
type order struct {
	Do    string `json:"do"` // mounted, close
	Drive string `json:"drive,omitempty"`
}

// news is what the keeper tells espcrypt, one per line.
type news struct {
	Is      string  `json:"is"` // ready, failed, log, moved, taken, closed
	Device  string  `json:"device,omitempty"`
	PID     int     `json:"pid,omitempty"`
	Early   bool    `json:"early,omitempty"` // failed before the vault was a disk
	Level   string  `json:"level,omitempty"`
	Text    string  `json:"text,omitempty"`
	Detach  string  `json:"detach,omitempty"`
	Read    int64   `json:"read,omitempty"`
	Written int64   `json:"written,omitempty"`
	Ms      float64 `json:"ms,omitempty"`
	Up      bool    `json:"up,omitempty"`
	At      int64   `json:"at,omitempty"`
}

// IsKeeper tells whether this process was started to be a keeper.
func IsKeeper(args []string) bool {
	return len(args) > 0 && (args[0] == KeeperArg || args[0] == keeperStart)
}

// RunKeeper is the main function of a keeper.
func RunKeeper(args []string) int {
	if args[0] == keeperStart {
		exe, err := os.Executable()
		if err != nil {
			return 1
		}
		cmd := ownProcess(exec.Command(exe, KeeperArg))
		cmd.Dir, cmd.Stdin, cmd.Stdout = os.TempDir(), os.Stdin, os.Stdout
		if cmd.Start() != nil {
			return 1
		}
		return 0
	}
	// Writing to an espcrypt that is gone must not end this process.
	broken := make(chan os.Signal, 1)
	signal.Notify(broken, syscall.SIGPIPE)
	asked := make(chan os.Signal, 4)
	signal.Notify(asked, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	in := bufio.NewReader(os.Stdin)
	line, err := in.ReadBytes('\n')
	var j keeperJob
	if err != nil || json.Unmarshal(line, &j) != nil {
		return 1
	}
	clear(line)
	k := &keeper{job: j, out: make(chan news, 256), orders: make(chan order, 8), alone: make(chan struct{})}
	go k.speak()
	go k.listen(in)
	go k.watchParent()
	go func() { <-asked; k.leave() }()
	if j.Guard {
		k.guard()
		return 0
	}
	return k.run()
}

type keeper struct {
	job    keeperJob
	out    chan news
	orders chan order
	alone  chan struct{} // closed when espcrypt is gone
	once   sync.Once
	disk   atomic.Pointer[LiveDisk]
	lost   atomic.Bool
	spoken sync.WaitGroup
}

func (k *keeper) speak() {
	enc := json.NewEncoder(os.Stdout)
	for n := range k.out {
		_ = enc.Encode(n)
		k.spoken.Done()
	}
}

// say never waits for espcrypt: the disk may not hang because nobody reads.
func (k *keeper) say(n news) {
	k.spoken.Add(1)
	select {
	case k.out <- n:
	default:
		k.spoken.Done()
	}
}

// finish waits a moment until the last words are out.
func (k *keeper) finish() {
	done := make(chan struct{})
	go func() { k.spoken.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

func (k *keeper) listen(in *bufio.Reader) {
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			k.leave()
			return
		}
		var o order
		if json.Unmarshal(line, &o) == nil {
			k.orders <- o
		}
	}
}

// watchParent is for when another program holds the pipe of espcrypt open.
func (k *keeper) watchParent() {
	for processAlive(k.job.Parent) {
		time.Sleep(2 * time.Second)
	}
	k.leave()
}

// leave says that espcrypt is gone.
func (k *keeper) leave() {
	k.once.Do(func() {
		if k.job.Held != "" {
			_ = os.WriteFile(k.job.Held, fmt.Appendf(nil, "%d closing", os.Getpid()), 0o600)
		}
		if d := k.disk.Load(); d != nil {
			d.patience.Store(int64(orphanPatience))
		}
		close(k.alone)
	})
}

func (k *keeper) gone() bool {
	select {
	case <-k.alone:
		return true
	default:
		return false
	}
}

func (k *keeper) logf(level, format string, args ...any) {
	k.say(news{Is: "log", Level: level, Text: fmt.Sprintf(format, args...)})
}

func (k *keeper) run() int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-k.alone:
			cancel() // only of use while the vault is still being connected
		case <-ctx.Done():
		}
	}()
	link := NewLink(k.job.Session)
	link.anyBoot = true
	fail := func(err error, early bool) int {
		if k.gone() && k.release(link) == nil {
			_ = os.Remove(k.job.Held)
		}
		link.Close()
		k.say(news{Is: "failed", Text: err.Error(), Early: early})
		k.finish()
		return 1
	}
	if err := link.Connect(ctx); err != nil {
		return fail(err, true)
	}
	keep, end := context.WithCancel(context.Background())
	defer end()
	go func() {
		if err := link.Keep(keep); err != nil && keep.Err() == nil {
			k.lost.Store(true)
			k.say(news{Is: "taken"})
		}
	}()
	disk, err := openDisk(ctx, k.job.Name, k.job.Session.Token, k.job.Size, func(ctx context.Context, again bool) (net.Conn, error) {
		if k.lost.Load() {
			return nil, ErrLost
		}
		c, err := link.DialDisk("disk")(ctx)
		if err != nil && again && link.Up() {
			// Signed in, but the disk service is gone: start it again.
			link.Drop()
		}
		if err != nil && !again {
			err = fmt.Errorf("%w (%v)", errNoForward, err)
		}
		return c, err
	}, k.logf)
	if err != nil {
		return fail(err, true)
	}
	k.disk.Store(disk)
	device, detach, err := attachDisk(ctx, k.job.Session.ID, k.job.Name, disk, func(f string, a ...any) { k.logf("warn", "[Server] "+f, a...) })
	if err != nil {
		_ = disk.Close()
		return fail(err, false)
	}
	k.say(news{Is: "ready", Device: device, PID: os.Getpid()})
	go func() {
		for t := time.NewTicker(time.Second); ; {
			select {
			case <-keep.Done():
				t.Stop()
				return
			case <-t.C:
				k.say(news{Is: "moved", Read: disk.moved.read.Load(), Written: disk.moved.written.Load(), Ms: link.Ms(), Up: link.Up(), At: time.Now().UnixMilli()})
			}
		}
	}()

	drive := ""
	for open := true; open; {
		select {
		case o := <-k.orders:
			if o.Do == "mounted" {
				drive = o.Drive
				iscsi.Mounted(device, drive)
			}
			open = o.Do != "close"
		case <-k.alone:
			// What espcrypt said just before it stopped still counts.
			for more := true; more; {
				select {
				case o := <-k.orders:
					if o.Do == "mounted" {
						drive = o.Drive
					}
				default:
					more = false
				}
			}
			k.dismount(device, drive)
			open = false
		}
	}
	last := news{Is: "closed"}
	if err := detach(); err != nil {
		last.Detach = err.Error()
	}
	if k.gone() {
		disk.patience.Store(int64(orphanPatience))
	}
	err = disk.Close()
	end()
	if !k.lost.Load() {
		if rerr := k.release(link); err == nil {
			err = rerr
		}
	}
	link.Close()
	if err != nil {
		last.Text = err.Error()
	} else {
		_ = os.Remove(k.job.Held)
	}
	alone := k.gone()
	k.say(last)
	if alone {
		note, _ := json.Marshal(lastWords{Name: k.job.Name, Error: last.Text})
		_ = os.MkdirAll(filepath.Dir(k.job.Note), 0o700)
		_ = os.WriteFile(k.job.Note, note, 0o600)
	}
	k.finish()
	return 0
}

// lastWords is what a keeper leaves for the next espcrypt.
type lastWords struct {
	Name  string `json:"name"`
	Error string `json:"error"`
}

func (k *keeper) release(link *Link) error {
	wait := 30 * time.Second
	if k.gone() {
		wait = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return link.Release(ctx)
}

// dismount makes VeraCrypt let go of the vault: first in the normal way, so
// that programs finish what they write, then by force, because without espcrypt
// nobody can lock it any more.
func (k *keeper) dismount(device, drive string) {
	info := veracrypt.Detect()
	vaults := &vault.Manager{}
	try := func(force bool) bool {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		if drive == "" {
			return vaults.Release(ctx, device) == nil
		}
		if !driveThere(drive) {
			return true
		}
		_, _ = veracrypt.Dismount(ctx, info, drive, force)
		return !driveThere(drive)
	}
	for i := range 8 {
		if try(i >= 4) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if drive != "" && !driveThere(drive) && strings.ContainsRune(drive, os.PathSeparator) {
		_ = os.Remove(drive) // the empty folder it was mounted on
	}
}

func driveThere(drive string) bool {
	return drive != "" && vault.StillMounted(vault.Vault{Letter: drive, MountDir: drive})
}

// guard locks the vaults on this computer once espcrypt is gone. Never by
// force: their files are here, so an open one loses nothing.
func (k *keeper) guard() {
	<-k.alone
	vaults := vault.NewManager(func() (vault.KeyStore, error) { return nil, errors.New("no espvault") })
	left := map[string]bool{}
	for _, v := range vaults.Registry() {
		if v.Server == "" && (v.Letter != "" || v.MountDir != "") && vault.StillMounted(v) {
			left[v.ID] = true
		}
	}
	for end := time.Now().Add(time.Minute); len(left) > 0 && time.Now().Before(end); time.Sleep(3 * time.Second) {
		for id := range left {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			if vaults.Lock(ctx, id) == nil {
				delete(left, id)
			}
			cancel()
		}
	}
}

// watcher is the side of espcrypt: what it knows of a keeper.
type watcher struct {
	in    *os.File
	talk  sync.Mutex
	ready chan news // ready or failed
	done  chan news // closed
	gone  chan struct{}
	last  atomic.Pointer[news] // moved
	ended atomic.Bool          // it was told to close
	pid   int
}

func startKeeper(j keeperJob, log func(level, format string, args ...any), taken func()) (*watcher, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	line, err := json.Marshal(j)
	if err != nil {
		return nil, err
	}
	defer clear(line)
	theirIn, in, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	out, theirOut, err := os.Pipe()
	if err != nil {
		_, _ = theirIn.Close(), in.Close()
		return nil, err
	}
	cmd := ownProcess(exec.Command(exe, keeperFirst))
	cmd.Dir, cmd.Stdin, cmd.Stdout = os.TempDir(), theirIn, theirOut
	err = cmd.Start()
	_, _ = theirIn.Close(), theirOut.Close()
	if err != nil {
		_, _ = in.Close(), out.Close()
		return nil, err
	}
	go func() { _ = cmd.Wait() }()
	w := &watcher{in: in, ready: make(chan news, 1), done: make(chan news, 1), gone: make(chan struct{})}
	go func() {
		defer close(w.gone)
		defer out.Close()
		dec := json.NewDecoder(out)
		for {
			var n news
			if dec.Decode(&n) != nil {
				return
			}
			switch n.Is {
			case "ready", "failed":
				select {
				case w.ready <- n:
				default:
				}
			case "closed":
				w.done <- n
			case "moved":
				w.last.Store(&n)
			case "taken":
				if taken != nil {
					taken()
				}
			case "log":
				log(n.Level, "%s", n.Text)
			}
		}
	}()
	if _, err := in.Write(append(line, '\n')); err != nil {
		w.drop()
		return nil, err
	}
	return w, nil
}

func (w *watcher) tell(o order) {
	w.talk.Lock()
	defer w.talk.Unlock()
	line, _ := json.Marshal(o)
	_, _ = w.in.Write(append(line, '\n'))
}

// drop leaves the keeper alone, which makes it close what it has.
func (w *watcher) drop() {
	w.talk.Lock()
	defer w.talk.Unlock()
	_ = w.in.Close()
}

// close asks the keeper to lock and waits until it did.
func (w *watcher) close() (detach, closing error) {
	w.ended.Store(true)
	w.tell(order{Do: "close"})
	defer w.drop()
	var n news
	select {
	case n = <-w.done:
	case <-w.gone:
		select {
		case n = <-w.done:
		default:
			return nil, errors.New("the part of espcrypt that holds this vault stopped")
		}
	}
	if n.Detach != "" {
		detach = errors.New(n.Detach)
	}
	if n.Text != "" {
		closing = errors.New(n.Text)
	}
	return detach, closing
}

func (w *watcher) moved() news {
	if n := w.last.Load(); n != nil {
		return *n
	}
	return news{Up: true, At: time.Now().UnixMilli()}
}

// keep starts a keeper for this vault. early tells that the vault can still be
// opened without one.
func (g *grip) keep(ctx context.Context, taken func()) (w *watcher, device string, early bool, err error) {
	token := g.lease.Session
	w, err = startKeeper(keeperJob{Session: g.conn.Tuned(g.r.Session(Containers, g.id, token, g.seed)), Name: g.config.Name, Size: g.config.Size,
		Held: g.m.heldFile(token), Note: g.m.noteFile(token), Parent: os.Getpid()}, g.m.logf, taken)
	if err != nil {
		return nil, "", true, err
	}
	var n news
	select {
	case n = <-w.ready:
	case <-w.gone:
		select {
		case n = <-w.ready:
		default:
			w.drop()
			return nil, "", true, errors.New("it stopped at once")
		}
	case <-ctx.Done():
		w.drop()
		select {
		case <-w.gone:
		case <-time.After(20 * time.Second):
		}
		return nil, "", false, ctx.Err()
	}
	if n.Is != "ready" {
		w.drop()
		<-w.gone
		return nil, "", n.Early, errors.New(n.Text)
	}
	w.pid = n.PID
	g.lease.lend(n.PID)
	return w, n.Device, false, nil
}

var guarding struct {
	sync.Mutex
	w *watcher
}

// Guard starts the process that locks the vaults on this computer when
// espcrypt stops without doing so. More than one call does nothing.
func Guard() error {
	guarding.Lock()
	defer guarding.Unlock()
	if w := guarding.w; w != nil {
		select {
		case <-w.gone:
			w.drop()
		default:
			return nil
		}
	}
	w, err := startKeeper(keeperJob{Guard: true, Parent: os.Getpid()}, func(string, string, ...any) {}, nil)
	if err == nil {
		guarding.w = w
	}
	return err
}

// noteFile is where a keeper without espcrypt says how it ended.
func (m *Manager) noteFile(session string) string {
	return filepath.Join(m.WorkDir, "closed", session)
}

// lastTime tells how vaults were closed after espcrypt stopped by itself.
func (d *Drives) lastTime() {
	files, _ := filepath.Glob(d.Servers.noteFile("*"))
	for _, f := range files {
		var n lastWords
		b, err := os.ReadFile(f)
		_ = os.Remove(f)
		if err != nil || json.Unmarshal(b, &n) != nil {
			continue
		}
		if n.Error == "" {
			d.Servers.logf("info", "[Server] espcrypt was stopped while %s was open. It was locked, and everything was saved on the server", n.Name)
			continue
		}
		d.Servers.logf("warn", "[Server] espcrypt was stopped while %s was open. It was locked, but the server did not confirm the last changes: %s", n.Name, n.Error)
		d.notice(n.Name+" may not be fully saved", "espcrypt was stopped while it was open, and the server did not confirm the last changes: "+n.Error)
	}
}
