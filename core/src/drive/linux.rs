//! FUSE shows the disk as one file, a loop device makes a disk of that file,
//! and that one is mounted. The last two need an administrator, so a helper
//! that is started with sudo does them, and lets go again when this process is
//! gone. It never sees a password or a key.

use super::{Ask, Log, file_system, folder, is_mount_point, retry};
use crate::linuxsys::admin;
use crate::proc::{self, Ctx};
use crate::veracrypt::{Disk, Volume};
use anyhow::{Context, Result, bail};
use fuser::{
    BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, KernelConfig, LockOwner,
    OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request, Session, SessionACL,
    TimeOrNow, WriteFlags,
};
use serde::{Deserialize, Serialize};
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{BufRead, BufReader, Error, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const HELP: &str = "--espcrypt-disk-helper";
/// The same, but it goes on after sudo is done.
const HELP_ON: &str = "--espcrypt-disk-helper-on";

const TTL: Duration = Duration::from_secs(3600);
const NODE: INodeNo = INodeNo(2);
const FILE: &str = "disk";

/// A folder with one file, whose bytes are the disk.
struct Folder {
    v: Volume,
    made: SystemTime,
}

impl Folder {
    fn attr(&self, node: INodeNo) -> FileAttr {
        let file = node == NODE;
        let size = if file { self.v.size } else { 0 };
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
        match self.v.flush() {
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
            reply.entry(&TTL, &self.attr(NODE), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _: &Request, node: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        reply.attr(&TTL, &self.attr(node));
    }

    /// The size and mode of a disk do not change.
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
        let mut b = vec![0; self.v.size.saturating_sub(at).min(len.into()) as usize];
        match self.v.read_at(&mut b, at) {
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
        if at + data.len() as u64 > self.v.size {
            return reply.error(Errno::ENOSPC);
        }
        match self.v.write_at(data, at) {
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
        let all = [(INodeNo::ROOT, FileType::Directory, "."), (INodeNo::ROOT, FileType::Directory, ".."), (NODE, FileType::RegularFile, FILE)];
        for (i, (node, kind, name)) in all.into_iter().enumerate().skip(from as usize) {
            if reply.add(node, i as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}

/// What the helper is to do.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Job {
    /// Where the folder with the file comes.
    dir: PathBuf,
    target: PathBuf,
    /// Who gets the files.
    user: u32,
    group: u32,
    read_only: bool,
    /// The file system in it, or the one that it gets first.
    kind: String,
    format: String,
    name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "is", rename_all = "lowercase")]
enum Reply {
    Open,
    Busy,
    Closed,
    Failed { text: String },
}

#[derive(Serialize, Deserialize)]
struct Close {
    force: bool,
}

fn say(to: &mut impl Write, x: &impl Serialize) -> Result<()> {
    Ok(to.write_all((serde_json::to_string(x)? + "\n").as_bytes())?)
}

fn hear<T: for<'a> Deserialize<'a>>(from: &mut impl BufRead) -> Result<Option<T>> {
    let mut line = String::new();
    if from.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&line)?))
}

fn check(code: libc::c_int) -> Result<libc::c_int> {
    if code < 0 { Err(Error::last_os_error().into()) } else { Ok(code) }
}

/// Room for one open file in a message.
#[repr(C, align(8))]
struct Room([u8; 64]);

fn message(byte: &mut u8, room: &mut Room, f: impl FnOnce(&mut libc::msghdr) -> isize) -> Result<()> {
    let mut part = libc::iovec { iov_base: (byte as *mut u8).cast(), iov_len: 1 };
    // SAFETY: all zeros is a valid message.
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    (m.msg_iov, m.msg_iovlen) = (&mut part, 1);
    (m.msg_control, m.msg_controllen) = (room.0.as_mut_ptr().cast(), room.0.len() as _);
    if f(&mut m) != 1 {
        bail!("the helper for drives stopped: {}", Error::last_os_error());
    }
    Ok(())
}

/// Sends one byte with an open file.
fn send_file(to: &UnixStream, f: &File) -> Result<()> {
    let (mut byte, mut room) = (b'+', Room([0; 64]));
    message(&mut byte, &mut room, |m| {
        const LEN: u32 = size_of::<libc::c_int>() as u32;
        // SAFETY: the room is larger than one open file needs, and aligned.
        unsafe {
            m.msg_controllen = libc::CMSG_SPACE(LEN) as _;
            let c = libc::CMSG_FIRSTHDR(m);
            ((*c).cmsg_level, (*c).cmsg_type, (*c).cmsg_len) = (libc::SOL_SOCKET, libc::SCM_RIGHTS, libc::CMSG_LEN(LEN) as _);
            libc::CMSG_DATA(c).cast::<libc::c_int>().write_unaligned(f.as_raw_fd());
            libc::sendmsg(to.as_raw_fd(), m, libc::MSG_NOSIGNAL)
        }
    })
}

/// None when the helper sent something else, which it says next.
fn take_file(from: &UnixStream) -> Result<Option<OwnedFd>> {
    let (mut byte, mut room, mut got) = (0, Room([0; 64]), None);
    message(&mut byte, &mut room, |m| {
        // SAFETY: everything m points to lives until after this, and what comes
        // out belongs to nobody yet.
        unsafe {
            let n = libc::recvmsg(from.as_raw_fd(), m, libc::MSG_CMSG_CLOEXEC);
            let c = libc::CMSG_FIRSTHDR(m);
            if n == 1 && !c.is_null() && (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                got = Some(OwnedFd::from_raw_fd(libc::CMSG_DATA(c).cast::<libc::c_int>().read_unaligned()));
            }
            n
        }
    })?;
    Ok(got.filter(|_| byte == b'+'))
}

/// The user at the other end.
fn who(s: &UnixStream) -> Result<u32> {
    let mut c = libc::ucred { pid: 0, uid: u32::MAX, gid: 0 };
    let mut n = size_of_val(&c) as libc::socklen_t;
    // SAFETY: c is n bytes.
    check(unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut c).cast(), &mut n) })?;
    Ok(c.uid)
}

pub struct Held {
    helper: BufReader<UnixStream>,
    session: Option<BackgroundSession>,
    dir: PathBuf,
}

/// Starts the helper and waits until it is there.
fn helper(ctx: &Ctx, dir: &Path) -> Result<UnixStream> {
    let door = dir.join("helper");
    let listener = UnixListener::bind(&door)?;
    listener.set_nonblocking(true)?;
    let me = std::env::current_exe()?;
    admin(ctx, &[], &me.to_string_lossy(), &[HELP, &door.to_string_lossy()])?;
    let began = Instant::now();
    loop {
        match listener.accept() {
            Ok((s, _)) if who(&s)? == 0 => {
                s.set_nonblocking(false)?;
                let _ = std::fs::remove_file(&door);
                return Ok(s);
            }
            Ok(_) => {}
            Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => return Err(e.into()),
            Err(_) => {}
        }
        if began.elapsed() > Duration::from_secs(20) || !ctx.sleep(Duration::from_millis(20)) {
            bail!("the helper for drives did not start");
        }
    }
}

pub fn open(ctx: &Ctx, v: Volume, ask: &Ask, _: Log) -> Result<(String, Held)> {
    let kind = file_system(&v)?.unwrap_or_default();
    if kind.is_empty() && ask.format.is_empty() {
        bail!("espcrypt does not know the file system in this vault");
    }
    let dir = folder()?;
    let failed = |e: anyhow::Error| {
        let _ = std::fs::remove_dir_all(&dir);
        e
    };
    let read_only = v.read_only;
    let start = || -> Result<Held> {
        std::fs::create_dir(dir.join(FILE))?;
        let mut s = helper(ctx, &dir)?;
        // SAFETY: these only tell who runs this.
        let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
        let (target, name) = (ask.target.clone().into(), ask.name.clone());
        say(&mut s, &Job { dir: dir.join(FILE), target, user, group, read_only, kind: kind.into(), format: ask.format.clone(), name })?;
        let fuse = take_file(&s)?;
        let mut helper = BufReader::new(s);
        let Some(fuse) = fuse else {
            match hear(&mut helper)? {
                Some(Reply::Failed { text }) => bail!("Linux could not open the vault as a drive: {text}"),
                _ => bail!("the helper for drives stopped"),
            }
        };
        let mut c = Config::default();
        // One at a time, every block would wait for the network and hold up the
        // rest.
        c.n_threads = Some(16);
        let session = Session::from_fd(Folder { v, made: SystemTime::now() }, fuse, SessionACL::All, c)?.spawn()?;
        Ok(Held { helper, session: Some(session), dir: dir.clone() })
    };
    let mut held = start().map_err(failed)?;
    match hear(&mut held.helper) {
        Ok(Some(Reply::Open)) => Ok((ask.target.clone(), held)),
        other => {
            held.end();
            match other {
                Ok(Some(Reply::Failed { text })) => bail!("Linux could not open the vault as a drive: {text}"),
                Err(e) => Err(e),
                _ => bail!("the helper for drives stopped"),
            }
        }
    }
}

impl Held {
    pub fn close(&mut self, target: &str, force: bool) -> Result<bool> {
        let told = say(self.helper.get_mut(), &Close { force }).and_then(|()| hear(&mut self.helper));
        match told {
            Ok(Some(Reply::Busy)) => return Ok(false),
            Ok(Some(Reply::Failed { text })) => bail!("{text}"),
            Ok(Some(_)) => {}
            // The helper lets go of everything before it ends.
            _ if force || !is_mount_point(target) => {}
            Ok(None) => bail!("the helper for drives stopped"),
            Err(e) => return Err(e),
        }
        self.end();
        Ok(true)
    }

    fn end(&mut self) {
        let _ = self.helper.get_ref().shutdown(std::net::Shutdown::Both);
        if let Some(s) = self.session.take() {
            let start = Instant::now();
            while !s.guard.is_finished() && start.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The helper of an espcrypt that is gone lets go by itself; it gets a moment.
pub fn drop_folder(dir: &Path) {
    let disk = dir.join(FILE);
    let _ = retry(9, || Ok(!is_mount_point(&disk.to_string_lossy())));
}

pub use super::is_mount_point as there;

pub fn is_helper(args: &[String]) -> bool {
    args.first().is_some_and(|a| a == HELP || a == HELP_ON)
}

/// The helper itself, as administrator.
pub fn run_helper(args: &[String]) -> i32 {
    let [how, door] = args else { return 1 };
    if how == HELP {
        // sudo ends everything it started when its terminal goes away, so go on
        // in a session of our own.
        let run = || {
            let mut cmd = Command::new(std::env::current_exe()?);
            cmd.args([HELP_ON, door]).current_dir("/").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            // SAFETY: setsid may be called between fork and exec.
            unsafe {
                cmd.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
            cmd.spawn()
        };
        return i32::from(run().is_err());
    }
    i32::from(help(Path::new(door)).is_err())
}

fn help(door: &Path) -> Result<()> {
    let s = UnixStream::connect(door)?;
    let mut from = BufReader::new(s.try_clone()?);
    let mut s = s;
    let Some(job) = hear::<Job>(&mut from)? else { return Ok(()) };
    let failed = |s: &mut UnixStream, e: anyhow::Error| say(s, &Reply::Failed { text: format!("{e:#}") });
    let fuse = match fuse(&job) {
        Ok(f) => f,
        Err(e) => {
            s.write_all(b"-")?;
            return failed(&mut s, e);
        }
    };
    let sent = send_file(&s, &fuse);
    drop(fuse);
    let mut mounted = Mounted { job, disk: None };
    sent?;
    if let Err(e) = mounted.start() {
        mounted.stop(true)?;
        return failed(&mut s, e);
    }
    say(&mut s, &Reply::Open)?;
    // Without an order the process that decrypts is gone: Mounted lets go.
    while let Some(Close { force }) = hear(&mut from)? {
        match mounted.stop(force) {
            Ok(true) => return say(&mut s, &Reply::Closed),
            Ok(false) => say(&mut s, &Reply::Busy)?,
            Err(e) => failed(&mut s, e)?,
        }
    }
    Ok(())
}

fn path(p: &Path) -> Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    Ok(CString::new(p.as_os_str().as_bytes())?)
}

/// Mounts the folder with the file, and gives where its requests come from.
fn fuse(j: &Job) -> Result<File> {
    let open = || File::options().read(true).write(true).open("/dev/fuse");
    let f = open().or_else(|_| {
        let _ = Command::new("modprobe").arg("fuse").status();
        open()
    });
    let f = f.context("FUSE is not in this system")?;
    let how = format!("fd={},rootmode=40000,user_id={},group_id={},allow_other,default_permissions", f.as_raw_fd(), j.user, j.group);
    let (dir, how) = (path(&j.dir)?, CString::new(how)?);
    // SAFETY: all texts end with a zero.
    check(unsafe { libc::mount(c"espcrypt".as_ptr(), dir.as_ptr(), c"fuse.espcrypt".as_ptr(), libc::MS_NOSUID | libc::MS_NODEV, how.as_ptr().cast()) })?;
    Ok(f)
}

/// False when a program still uses it.
fn unmount(dir: &Path, later: bool) -> Result<bool> {
    let p = path(dir)?;
    // SAFETY: the path ends with a zero.
    if unsafe { libc::umount2(p.as_ptr(), if later { libc::MNT_DETACH } else { 0 }) } == 0 {
        return Ok(true);
    }
    match Error::last_os_error() {
        e if e.raw_os_error() == Some(libc::EBUSY) => Ok(false),
        // It was not mounted any more.
        e if e.raw_os_error() == Some(libc::EINVAL) => Ok(true),
        e => Err(e.into()),
    }
}

/// How the system describes a loop device.
#[repr(C)]
struct LoopInfo {
    before: [u64; 5],
    numbers: [u32; 3],
    flags: u32,
    names: [[u8; 64]; 2],
    after: [u64; 6],
}

/// Makes a disk of a file, which is gone again when nobody uses it.
fn make_disk(file: &Path, read_only: bool) -> Result<(File, String)> {
    const SET_FILE: u32 = 0x4C00;
    const SET_STATUS: u32 = 0x4C04;
    const GET_FREE: u32 = 0x4C82;
    const AUTOCLEAR: u32 = 4;
    let rw = |p: &Path| File::options().read(true).write(!read_only).open(p);
    let all = File::options().read(true).write(true).open("/dev/loop-control").context("this system has no loop devices")?;
    let file = rw(file)?;
    for _ in 0..20 {
        // SAFETY: this one takes nothing.
        let n = check(unsafe { libc::ioctl(all.as_raw_fd(), GET_FREE as _) })?;
        let name = format!("/dev/loop{n}");
        // The device file of a new one can be a moment late.
        let mut disk = None;
        let _ = retry(9, || Ok(rw(Path::new(&name)).map(|d| disk = Some(d)).is_ok()));
        let disk = disk.with_context(|| format!("{name} does not open"))?;
        // SAFETY: both are open.
        if unsafe { libc::ioctl(disk.as_raw_fd(), SET_FILE as _, file.as_raw_fd()) } < 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() == Some(libc::EBUSY) {
                continue; // another program took it
            }
            return Err(e.into());
        }
        let info = LoopInfo { before: [0; 5], numbers: [0; 3], flags: AUTOCLEAR, names: [[0; 64]; 2], after: [0; 6] };
        // SAFETY: info is what this one wants.
        check(unsafe { libc::ioctl(disk.as_raw_fd(), SET_STATUS as _, &raw const info) })?;
        return Ok((disk, name));
    }
    bail!("no loop device is free")
}

fn tool(name: &str, args: &[&str]) -> Result<()> {
    let mut cmd = Command::new(name);
    cmd.args(args).env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    proc::run(&Ctx::new().within(Duration::from_secs(600)), &mut cmd, None)?.text().map(drop)
}

/// Lets go when it is dropped.
struct Mounted {
    job: Job,
    disk: Option<File>,
}

impl Mounted {
    fn start(&mut self) -> Result<()> {
        let j = &self.job;
        let (disk, name) = make_disk(&j.dir.join(FILE), j.read_only)?;
        self.disk = Some(disk);
        let target = j.target.to_string_lossy();
        let owner = format!("{}:{}", j.user, j.group);
        let label = if j.name.trim().is_empty() { "Vault" } else { j.name.trim() };
        let cut = |most: usize| label.chars().filter(|c| c.is_ascii_alphanumeric() || " -_".contains(*c)).take(most).collect::<String>();
        let made = match j.format.as_str() {
            "" => Ok(j.kind.as_str()),
            "Ext4" => tool("mkfs.ext4", &["-q", "-F", "-L", &cut(16), "-E", &format!("root_owner={owner}"), &name]).map(|()| "ext4"),
            "FAT" => tool("mkfs.vfat", &["-n", &cut(11).to_uppercase(), &name]).map(|()| "vfat"),
            "NTFS" => tool("mkfs.ntfs", &["-Q", "-F", "-L", &cut(32), &name]).map(|()| "ntfs"),
            k => bail!("espcrypt cannot make the file system {k:?} here"),
        };
        let kind = made.context("making the file system failed; its tools may not be installed")?;
        // These do not know who a file belongs to.
        let mut options = "nosuid,nodev".to_string();
        if ["exfat", "vfat", "ntfs"].contains(&kind) {
            options += &format!(",uid={},gid={},umask=077", j.user, j.group);
        }
        if j.read_only {
            options += ",ro";
        }
        let kinds: &[&str] = if kind == "ntfs" { &["ntfs3", "ntfs-3g", "ntfs"] } else { &[kind] };
        let mut out = Ok(());
        for k in kinds {
            out = tool("mount", &["-t", k, "-o", &options, &name, &target]);
            if out.is_ok() {
                break;
            }
        }
        out.with_context(|| format!("mounting {kind} failed"))
    }

    fn stop(&mut self, force: bool) -> Result<bool> {
        if self.disk.is_some() {
            if !retry(3, || unmount(&self.job.target, false))? {
                if !force {
                    return Ok(false);
                }
                // Gone for new programs now, and for the others when they stop.
                // SAFETY: takes nothing.
                unsafe { libc::sync() };
                unmount(&self.job.target, true)?;
            }
            self.disk = None;
        }
        if !retry(9, || unmount(&self.job.dir, false))? {
            unmount(&self.job.dir, true)?;
        }
        Ok(true)
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = self.stop(true);
    }
}

pub fn remove_helper() -> Result<()> {
    Ok(())
}
