//go:build darwin

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-git/go-billy/v5"
	"github.com/go-git/go-billy/v5/memfs"
	"github.com/willscott/go-nfs"
	nfshelper "github.com/willscott/go-nfs/helpers"
)

const liveFileName = "vault.hc"

// nfsDisk is a filesystem with one file, whose bytes are the live disk.
type nfsDisk struct {
	billy.Filesystem
	disk *LiveDisk
}

type diskInfo struct{ d *LiveDisk }

// diskTime never changes: a new time on every request makes macOS throw away
// what it has cached of the disk.
var diskTime = time.Now()

func (i diskInfo) Name() string       { return liveFileName }
func (i diskInfo) Size() int64        { return i.d.Size() }
func (i diskInfo) Mode() fs.FileMode  { return 0o600 }
func (i diskInfo) ModTime() time.Time { return diskTime }
func (i diskInfo) IsDir() bool        { return false }
func (i diskInfo) Sys() any {
	return &syscall.Stat_t{Nlink: 1, Ino: 2, Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}
}

func isDiskPath(p string) bool { return strings.Trim(p, "/") == liveFileName }

func (f *nfsDisk) Stat(p string) (os.FileInfo, error) {
	if isDiskPath(p) {
		return diskInfo{f.disk}, nil
	}
	return f.Filesystem.Stat(p)
}
func (f *nfsDisk) Lstat(p string) (os.FileInfo, error) { return f.Stat(p) }
func (f *nfsDisk) ReadDir(p string) ([]os.FileInfo, error) {
	if strings.Trim(p, "/") == "" || p == "." {
		return []os.FileInfo{diskInfo{f.disk}}, nil
	}
	return f.Filesystem.ReadDir(p)
}
func (f *nfsDisk) Open(p string) (billy.File, error) { return f.OpenFile(p, os.O_RDONLY, 0) }
func (f *nfsDisk) OpenFile(p string, flag int, perm os.FileMode) (billy.File, error) {
	if isDiskPath(p) {
		return &nfsFile{disk: f.disk}, nil
	}
	if flag&(os.O_CREATE|os.O_WRONLY|os.O_RDWR|os.O_TRUNC) != 0 {
		return nil, errOneFile
	}
	return f.Filesystem.OpenFile(p, flag, perm)
}

// Requests are handled at the same time, so nothing here may change.
var errOneFile = errors.New("read-only name space")

func (f *nfsDisk) Create(string) (billy.File, error)           { return nil, errOneFile }
func (f *nfsDisk) TempFile(string, string) (billy.File, error) { return nil, errOneFile }
func (f *nfsDisk) MkdirAll(string, os.FileMode) error          { return errOneFile }
func (f *nfsDisk) Rename(string, string) error                 { return errOneFile }
func (f *nfsDisk) Remove(string) error                         { return errOneFile }
func (f *nfsDisk) Symlink(string, string) error                { return errOneFile }

type nfsFile struct {
	disk *LiveDisk
	mu   sync.Mutex
	pos  int64
}

func (f *nfsFile) Name() string { return liveFileName }
func (f *nfsFile) ReadAt(p []byte, off int64) (int, error) {
	if off >= f.disk.Size() {
		return 0, io.EOF
	}
	short := false
	if end := off + int64(len(p)); end > f.disk.Size() {
		p = p[:f.disk.Size()-off]
		short = true
	}
	n, err := f.disk.ReadAt(p, off)
	if err == nil && short {
		err = io.EOF
	}
	return n, err
}
func (f *nfsFile) WriteAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > f.disk.Size() {
		return 0, errors.New("no space left on the vault")
	}
	return f.disk.WriteAt(p, off)
}
func (f *nfsFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.ReadAt(p, f.pos)
	f.pos += int64(n)
	return n, err
}
func (f *nfsFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.WriteAt(p, f.pos)
	f.pos += int64(n)
	return n, err
}
func (f *nfsFile) Seek(off int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch whence {
	case io.SeekCurrent:
		off += f.pos
	case io.SeekEnd:
		off += f.disk.Size()
	}
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	f.pos = off
	return off, nil
}

// Close does not save: the share opens and closes the file for every block.
// macOS asks for that with COMMIT, which calls Sync.
func (f *nfsFile) Close() error              { return nil }
func (f *nfsFile) Sync() error               { return f.disk.Flush() }
func (f *nfsFile) Lock() error               { return nil }
func (f *nfsFile) Unlock() error             { return nil }
func (f *nfsFile) Truncate(size int64) error { return nil }

// attachDisk serves the live disk as one file on a local NFS share (127.0.0.1
// only) and mounts it, which macOS can do without anything installed.
func attachDisk(ctx context.Context, id, name string, disk *LiveDisk, log func(string, ...any)) (string, func() error, error) {
	root := memfs.New()
	if f, err := root.Create(liveFileName); err == nil {
		_ = f.Close()
	}
	handler := nfshelper.NewCachingHandler(nfshelper.NewNullAuthHandler(&nfsDisk{Filesystem: root, disk: disk}), 256)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	// One at a time, every block would wait for the network and hold up the rest.
	srv := &nfs.Server{Handler: handler, ConcurrentHandlers: 64}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ln) }()
	stop := func() {
		_ = srv.Close()
		_ = ln.Close()
		<-done
	}
	dir, err := liveTempDir()
	if err != nil {
		stop()
		return "", nil, err
	}
	// nobrowse keeps this inner share out of Finder; only the vault itself shows.
	// Blocks of 256 KB, which is what VeraCrypt asks for: macOS takes 32 KB by
	// itself, and has everything saved on the server after every 256 blocks.
	// Nobody else changes the file, so its size and time need no new look before
	// every read. A slow server gets 30 seconds to answer.
	opts := fmt.Sprintf("vers=3,tcp,port=%d,mountport=%d,rsize=262144,wsize=262144,nolocks,noresvport,soft,intr,dumbtimer,timeo=300,actimeo=3600,nobrowse", port, port)
	mount := exec.CommandContext(ctx, "/sbin/mount_nfs", "-o", opts, "127.0.0.1:/", dir)
	out, err := mount.CombinedOutput()
	if err != nil {
		// A normal user may not mount; ask for the administrator once.
		script := fmt.Sprintf("do shell script %s with administrator privileges", strconv.Quote("/sbin/mount_nfs -o "+opts+" 127.0.0.1:/ "+dir))
		if o2, err2 := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).CombinedOutput(); err2 != nil {
			stop()
			_ = os.Remove(dir)
			return "", nil, fmt.Errorf("mounting the live disk failed: %s %s", strings.TrimSpace(string(out)), strings.TrimSpace(string(o2)))
		}
	}
	detach := func() error {
		var err error
		for range 10 {
			if err = exec.Command("/sbin/umount", dir).Run(); err == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if err != nil {
			err = exec.Command("/sbin/umount", "-f", dir).Run()
		}
		stop()
		if err == nil {
			_ = os.Remove(dir)
		}
		return err
	}
	return dir + "/" + liveFileName, detach, nil
}

// dropLiveDir takes away the mount of an espcrypt that is gone.
func dropLiveDir(dir string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "/sbin/umount", "-f", dir).Run()
}
