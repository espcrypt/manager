package veracrypt

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var reaping sync.Mutex

func ask(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	return string(out), err
}

func running(ctx context.Context) ([]process, error) {
	out, err := ask(ctx, "/bin/ps", "-axww", "-o", "pid=", "-o", "ppid=", "-o", "pgid=", "-o", "uid=", "-o", "etime=", "-o", "command=")
	return readProcesses(out), err
}

// look gives what runs and what is open. It fails when one of them is unknown.
func look(ctx context.Context) (scene, error) {
	var processes []process
	var mounts, images string
	var errs [3]error
	var all sync.WaitGroup
	all.Go(func() { processes, errs[0] = running(ctx) })
	all.Go(func() { mounts, errs[1] = ask(ctx, "/sbin/mount") })
	all.Go(func() { images, errs[2] = ask(ctx, "/usr/bin/hdiutil", "info") })
	all.Wait()
	for _, err := range errs {
		if err != nil {
			return scene{}, err
		}
	}
	return newScene(processes, mounts, images), nil
}

// ended waits until the processes are gone, and gives the ones that are not.
func ended(ctx context.Context, list []process, wait time.Duration) []process {
	for end := time.Now().Add(wait); len(list) > 0; {
		now, err := running(ctx)
		if err != nil {
			return nil // without a list nobody can tell who they are now
		}
		list = scene{processes: now}.still(list)
		if time.Now().After(end) {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	return list
}

func signal(list []process, sig syscall.Signal) {
	for _, p := range list {
		_ = syscall.Kill(p.pid, sig)
	}
}

// connected tells whether a server still has a share open somewhere.
func connected(ctx context.Context, p process) bool {
	out, err := ask(ctx, "/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(p.pid), "-iTCP", "-sTCP:ESTABLISHED", "-t")
	// lsof also fails when it finds nothing. Without an answer, leave it alone.
	var none *exec.ExitError
	return strings.TrimSpace(out) != "" || err != nil && (!errors.As(err, &none) || none.ExitCode() != 1)
}

// answers tells whether a share still gives anything.
func answers(dir string) bool {
	got := make(chan bool, 1)
	go func() {
		_, err := os.ReadDir(dir)
		got <- err == nil || errors.Is(err, os.ErrPermission) // not ours to judge
	}()
	select {
	case yes := <-got:
		return yes
	case <-time.After(10 * time.Second):
		return false
	}
}

// CleanupLeftovers takes away the shares whose server is gone and stops the
// servers of vaults that are closed. It returns how many there were.
func CleanupLeftovers(ctx context.Context) int {
	n := 0
	if s, err := look(ctx); err == nil {
		for _, dir := range s.orphans() {
			if answers(dir) {
				continue
			}
			if disk := s.disk(dir); disk != "" {
				_, _ = ask(ctx, "/usr/bin/hdiutil", "detach", disk, "-force")
			}
			if _, err := ask(ctx, "/sbin/umount", "-f", dir); err == nil {
				n++
			}
		}
	}
	return n + endLeftovers(ctx, nil)
}

// endLeftovers does that after a vault was closed; before is how it was then.
func endLeftovers(ctx context.Context, before *scene) int {
	reaping.Lock()
	defer reaping.Unlock()
	now, err := look(ctx)
	if err != nil {
		return 0
	}
	var closed []process
	if before != nil {
		closed = before.closing(now)
	}
	servers, helpers := now.leftovers(os.Getuid(), closed)
	if len(servers) == 0 {
		return 0
	}
	// VeraCrypt 1.26.30 and later stop them, which can take a moment.
	left := ended(ctx, append(servers, helpers...), time.Second)
	servers = scene{processes: left}.still(servers)
	if !now.idle() {
		// Another vault is open. macOS may have gone to this server for it.
		idle := servers[:0]
		for _, p := range servers {
			if !connected(ctx, p) {
				idle = append(idle, p)
			}
		}
		servers = idle
	}
	n := len(servers)
	// Asked nicely, a server also takes back its name on the network. VeraCrypt
	// stops by itself when its server is gone.
	signal(servers, syscall.SIGTERM)
	signal(ended(ctx, servers, 2*time.Second), syscall.SIGKILL)
	signal(ended(ctx, helpers, time.Second), syscall.SIGKILL)
	return n
}

// closeOne runs dismount for a vault and stops what it leaves behind.
func closeOne(ctx context.Context, target string, dismount func() (string, error)) (string, error) {
	before, lookErr := look(ctx)
	out, err := dismount()
	if lookErr != nil {
		return out, err
	}
	ctx = context.WithoutCancel(ctx)
	if dir := realPath(target); err != nil && before.mounted(dir) {
		if now, lookErr := look(ctx); lookErr == nil && !now.mounted(dir) {
			err = nil // it is closed; only its server did not stop in time
		}
	}
	if err == nil {
		endLeftovers(ctx, &before)
	}
	return out, err
}

// anyOpen tells whether VeraCrypt has something open.
func anyOpen(ctx context.Context) bool {
	s, err := look(ctx)
	return err == nil && !s.idle()
}

// fuseTVersion is the version of FUSE-T, or empty when it is not known.
func fuseTVersion() string {
	name, err := os.Readlink("/Library/Application Support/fuse-t/bin/go-nfsv4")
	if err != nil {
		return ""
	}
	_, version, _ := strings.Cut(filepath.Base(name), "go-nfsv4-")
	return version
}
