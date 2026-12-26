use super::{Attached, FILE, folder};
use crate::proc::{self, Ctx, run};
use crate::server::live::LiveDisk;
use anyhow::{Result, anyhow, bail};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, KernelConfig, LockOwner, MountOption,
    OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request, SessionACL, TimeOrNow, WriteFlags,
};
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const TTL: Duration = Duration::from_secs(3600);
const DISK: INodeNo = INodeNo(2);

/// A folder with one file, whose bytes are the live disk. VeraCrypt mounts that
/// file like any container, while every read and write goes to the server block
/// by block.
struct Folder {
    disk: Arc<LiveDisk>,
    made: SystemTime,
}

impl Folder {
    fn attr(&self, node: INodeNo) -> FileAttr {
        let file = node == DISK;
        let size = if file { self.disk.size() } else { 0 };
        FileAttr {
            ino: node,
            size,
            blocks: size / 512,
            atime: self.made,
            mtime: self.made,
            ctime: self.made,
            crtime: self.made,
            kind: if file { FileType::RegularFile } else { FileType::Directory },
            perm: if file { 0o600 } else { 0o700 },
            nlink: if file { 1 } else { 2 },
            // SAFETY: these only tell who runs this.
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn save(&self, reply: ReplyEmpty) {
        match self.disk.flush() {
            Ok(()) => reply.ok(),
            Err(_) => reply.error(Errno::EIO),
        }
    }
}

impl Filesystem for Folder {
    fn init(&mut self, _: &Request, c: &mut KernelConfig) -> std::io::Result<()> {
        let _ = c.set_max_write(1 << 20);
        Ok(())
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if parent == INodeNo::ROOT && name == FILE {
            reply.entry(&TTL, &self.attr(DISK), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _: &Request, node: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        reply.attr(&TTL, &self.attr(node));
    }

    /// The size and mode of a live disk do not change.
    #[rustfmt::skip]
    fn setattr(
        &self, _: &Request, node: INodeNo, _: Option<u32>, _: Option<u32>, _: Option<u32>, _: Option<u64>, _: Option<TimeOrNow>,
        _: Option<TimeOrNow>, _: Option<SystemTime>, _: Option<FileHandle>, _: Option<SystemTime>, _: Option<SystemTime>,
        _: Option<SystemTime>, _: Option<fuser::BsdFileFlags>, reply: ReplyAttr,
    ) {
        reply.attr(&TTL, &self.attr(node));
    }

    fn open(&self, _: &Request, _: INodeNo, _: OpenFlags, reply: ReplyOpen) {
        reply.opened(FileHandle(0), FopenFlags::FOPEN_DIRECT_IO);
    }

    #[rustfmt::skip]
    fn read(
        &self, _: &Request, _: INodeNo, _: FileHandle, at: u64, len: u32, _: OpenFlags, _: Option<LockOwner>, reply: ReplyData,
    ) {
        let mut b = vec![0; self.disk.size().saturating_sub(at).min(len.into()) as usize];
        match self.disk.read_at(&mut b, at) {
            _ if b.is_empty() => reply.data(&[]),
            Ok(()) => reply.data(&b),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    #[rustfmt::skip]
    fn write(
        &self, _: &Request, _: INodeNo, _: FileHandle, at: u64, data: &[u8], _: WriteFlags, _: OpenFlags, _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        if at + data.len() as u64 > self.disk.size() {
            return reply.error(Errno::ENOSPC);
        }
        match self.disk.write_at(data, at) {
            Ok(()) => reply.written(data.len() as u32),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        self.save(reply);
    }

    fn fsync(&self, _: &Request, _: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        self.save(reply);
    }

    fn readdir(&self, _: &Request, _: INodeNo, _: FileHandle, from: u64, mut reply: ReplyDirectory) {
        let all = [(INodeNo::ROOT, FileType::Directory, "."), (INodeNo::ROOT, FileType::Directory, ".."), (DISK, FileType::RegularFile, FILE)];
        for (i, (node, kind, name)) in all.into_iter().enumerate().skip(from as usize) {
            if reply.add(node, i as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}

fn unmount(dir: &Path, later: bool) -> Result<()> {
    let tool = proc::find("fusermount3").or_else(|| proc::find("fusermount"));
    let mut cmd = Command::new(tool.ok_or_else(|| anyhow!("FUSE is not installed (fusermount not found)"))?);
    cmd.arg("-u");
    if later {
        cmd.arg("-z");
    }
    run(&Ctx::new().within(Duration::from_secs(10)), cmd.arg(dir), None)?.text().map(drop)
}

/// Mounts a folder with the live disk as one file.
pub fn attach(_ctx: &Ctx, id: &str, _name: &str, disk: &Arc<LiveDisk>, _log: impl Fn(String) + Send + Sync + 'static) -> Result<Attached> {
    if proc::find("fusermount3").or_else(|| proc::find("fusermount")).is_none() {
        bail!("FUSE is not installed (fusermount not found)");
    }
    let dir = folder()?;
    // SAFETY: this only tells who runs this.
    let admin = unsafe { libc::geteuid() } == 0;
    let mut c = Config::default();
    c.mount_options = vec![MountOption::FSName(format!("espcrypt-{id}")), MountOption::Subtype("espcrypt".into())];
    // VeraCrypt runs as root to set up the loop device, so root must be allowed
    // in here; that needs user_allow_other in /etc/fuse.conf unless espcrypt
    // itself runs as root.
    c.acl = if admin { SessionACL::Owner } else { SessionACL::RootAndOwner };
    // One at a time, every block would wait for the network and hold up the
    // rest.
    c.n_threads = Some(16);
    c.clone_fd = true;
    let session = match fuser::spawn_mount(Folder { disk: disk.clone(), made: SystemTime::now() }, &dir, &c) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir(&dir);
            if admin {
                return Err(e.into());
            }
            bail!("{e} (add user_allow_other to /etc/fuse.conf to let VeraCrypt use it)");
        }
    };
    let device = dir.join(FILE).to_string_lossy().into_owned();
    let detach = move || {
        let mut r = unmount(&dir, false);
        for _ in 0..9 {
            if r.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
            r = unmount(&dir, false);
        }
        if r.is_err() {
            // Still busy: let the system finish it when the last user is gone.
            let _ = unmount(&dir, true);
        }
        let start = Instant::now();
        while !session.guard.is_finished() && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(session);
        let _ = std::fs::remove_dir(&dir);
        r
    };
    Ok(Attached { device, detach: Box::new(detach) })
}

/// Takes away the mount of an espcrypt that is gone.
pub fn drop_folder(dir: &Path) {
    let _ = unmount(dir, true);
}
