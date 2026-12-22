// go-fuse does not compile for 32-bit processors.

//go:build linux && (amd64 || arm64 || riscv64 || ppc64le || s390x || loong64)

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

const liveFileName = "vault.hc"

// diskRoot is a FUSE directory holding one file whose bytes are the live
// disk. VeraCrypt mounts that file like any container, while every read and
// write goes to the server block by block.
type diskRoot struct {
	fs.Inode
	disk *LiveDisk
}

func (r *diskRoot) OnAdd(ctx context.Context) {
	f := &diskFile{disk: r.disk}
	r.AddChild(liveFileName, r.NewPersistentInode(ctx, f, fs.StableAttr{Mode: syscall.S_IFREG}), true)
}

var _ = (fs.NodeOnAdder)((*diskRoot)(nil))

type diskFile struct {
	fs.Inode
	disk *LiveDisk
}

var (
	_ = (fs.NodeGetattrer)((*diskFile)(nil))
	_ = (fs.NodeSetattrer)((*diskFile)(nil))
	_ = (fs.NodeOpener)((*diskFile)(nil))
	_ = (fs.NodeReader)((*diskFile)(nil))
	_ = (fs.NodeWriter)((*diskFile)(nil))
	_ = (fs.NodeFlusher)((*diskFile)(nil))
	_ = (fs.NodeFsyncer)((*diskFile)(nil))
)

func (f *diskFile) attr(out *fuse.Attr) {
	out.Mode = 0o600 | syscall.S_IFREG
	out.Size = uint64(f.disk.Size())
	out.Uid, out.Gid = uint32(os.Getuid()), uint32(os.Getgid())
	out.Blksize = 4096
	out.Blocks = out.Size / 512
}

func (f *diskFile) Getattr(ctx context.Context, h fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	f.attr(&out.Attr)
	return 0
}

// The size and mode of a live disk do not change.
func (f *diskFile) Setattr(ctx context.Context, h fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	f.attr(&out.Attr)
	return 0
}

func (f *diskFile) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	return nil, fuse.FOPEN_DIRECT_IO, 0
}

func (f *diskFile) Read(ctx context.Context, h fs.FileHandle, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	if off >= f.disk.Size() {
		return fuse.ReadResultData(nil), 0
	}
	if end := off + int64(len(dest)); end > f.disk.Size() {
		dest = dest[:f.disk.Size()-off]
	}
	n, err := f.disk.ReadAt(dest, off)
	if err != nil {
		return nil, syscall.EIO
	}
	return fuse.ReadResultData(dest[:n]), 0
}

func (f *diskFile) Write(ctx context.Context, h fs.FileHandle, data []byte, off int64) (uint32, syscall.Errno) {
	if off+int64(len(data)) > f.disk.Size() {
		return 0, syscall.ENOSPC
	}
	n, err := f.disk.WriteAt(data, off)
	if err != nil {
		return 0, syscall.EIO
	}
	return uint32(n), 0
}

func (f *diskFile) Flush(ctx context.Context, h fs.FileHandle) syscall.Errno {
	if err := f.disk.Flush(); err != nil {
		return syscall.EIO
	}
	return 0
}

func (f *diskFile) Fsync(ctx context.Context, h fs.FileHandle, flags uint32) syscall.Errno {
	return f.Flush(ctx, h)
}

// attachDisk mounts a FUSE directory with the live disk as one file and returns
// the path of that file.
func attachDisk(ctx context.Context, id, name string, disk *LiveDisk, log func(string, ...any)) (string, func() error, error) {
	if _, err := exec.LookPath("fusermount3"); err != nil {
		if _, err := exec.LookPath("fusermount"); err != nil {
			return "", nil, errors.New("FUSE is not installed (fusermount not found)")
		}
	}
	dir, err := liveTempDir()
	if err != nil {
		return "", nil, err
	}
	server, err := fs.Mount(dir, &diskRoot{disk: disk}, &fs.Options{
		MountOptions: fuse.MountOptions{
			FsName: "espcrypt-" + id,
			Name:   "espcrypt",
			// VeraCrypt runs as root to set up the loop device, so root must
			// be allowed into this mount; that needs user_allow_other in
			// /etc/fuse.conf unless espcrypt itself runs as root.
			AllowOther: os.Geteuid() != 0,
			MaxWrite:   1 << 20,
		},
	})
	if err != nil {
		_ = os.Remove(dir)
		if os.Geteuid() != 0 {
			return "", nil, fmt.Errorf("%w (add user_allow_other to /etc/fuse.conf to let VeraCrypt use it)", err)
		}
		return "", nil, err
	}
	detach := func() error {
		var err error
		for range 10 {
			if err = server.Unmount(); err == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if err != nil {
			// Still busy: let the kernel finish it when the last user is gone.
			_ = exec.Command("fusermount3", "-u", "-z", dir).Run()
		}
		server.Wait()
		_ = os.Remove(dir)
		return err
	}
	return filepath.Join(dir, liveFileName), detach, nil
}

// dropLiveDir takes away the mount of an espcrypt that is gone.
func dropLiveDir(dir string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, "fusermount3", "-u", "-z", dir).Run() != nil {
		_ = exec.CommandContext(ctx, "fusermount", "-u", "-z", dir).Run()
	}
}
