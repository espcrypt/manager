use super::*;
use crate::proc::Ctx;
use crate::util::{base, clean_path, ext, is_link, safe_file_name, set_modified, stem, unix, unix_now};
use anyhow::Context;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Seek;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};
use walkdir::WalkDir;

/// Gets bytes done and in total; the total can be a guess.
pub type Progress<'a> = &'a mut dyn FnMut(u64, u64);

/// The files of something at one moment, to see whether it changed.
type Stamps = BTreeMap<PathBuf, Stamp>;

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Stamp {
    Folder,
    Link,
    File(u64, SystemTime),
}

fn stamps(src: &Path) -> Result<(Stamps, u64)> {
    let (mut out, mut size) = (Stamps::new(), 0);
    for e in WalkDir::new(src) {
        let e = e?;
        let m = e.metadata()?;
        let s = match () {
            () if is_link(e.path()) => Stamp::Link,
            () if m.is_dir() => Stamp::Folder,
            () if m.is_file() => {
                size += m.len();
                Stamp::File(m.len(), m.modified()?)
            }
            () => bail!("{} is not a normal file and cannot be encrypted", e.path().display()),
        };
        out.insert(e.into_path(), s);
    }
    Ok((out, size))
}

/// Something that was encrypted and read back.
pub struct Sealed {
    /// The new file.
    pub path: PathBuf,
    src: PathBuf,
    was: Stamps,
}

impl Sealed {
    /// Deletes what was encrypted, but only when it is still exactly what is in
    /// the encrypted file.
    pub fn remove_source(&self) -> Result<()> {
        if stamps(&self.src)?.0 != self.was {
            bail!("{} was changed in the meantime, so it is still there", name(&self.src));
        }
        remove(&self.src)
    }
}

fn remove(p: &Path) -> Result<()> {
    Ok(if p.is_dir() && !is_link(p) { fs::remove_dir_all(p) } else { fs::remove_file(p) }?)
}

pub(super) fn name(p: &Path) -> String {
    p.file_name().unwrap_or(p.as_os_str()).to_string_lossy().into_owned()
}

/// Counts what goes by, tells it, and stops when the work is cancelled.
struct Count<'a> {
    ctx: Ctx,
    done: u64,
    total: u64,
    tell: Option<Progress<'a>>,
    last: Instant,
}

impl Count<'_> {
    fn add(&mut self, n: usize) -> io::Result<()> {
        self.ctx.check().map_err(io::Error::other)?;
        self.done += n as u64;
        if let Some(tell) = &mut self.tell
            && self.last.elapsed() > Duration::from_millis(100)
        {
            self.last = Instant::now();
            tell(self.done.min(self.total), self.total);
        }
        Ok(())
    }
}

/// Counts and hashes what is written to it.
struct Tee<'a, 'b, W> {
    to: W,
    hash: Sha256,
    count: &'a mut Count<'b>,
}

impl<W: Write> Write for Tee<'_, '_, W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.to.write_all(b)?;
        self.hash.update(b);
        self.count.add(b.len())?;
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

/// Like Tee, for what is read from it.
struct Counted<'a, 'b, R>(R, &'a mut Count<'b>);

impl<R: Read> Read for Counted<'_, '_, R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(b)?;
        self.1.add(n)?;
        Ok(n)
    }
}

pub(super) struct Hash(pub Sha256);

impl Write for Hash {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Copies in large pieces.
pub(super) fn copy(from: &mut impl Read, to: &mut impl Write) -> io::Result<u64> {
    let (mut buf, mut done) = (vec![0; 1 << 20], 0);
    loop {
        match from.read(&mut buf) {
            Ok(0) => return Ok(done),
            Ok(n) => {
                to.write_all(&buf[..n])?;
                done += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Tells whether something is a folder and how large it is; counting a large
/// folder stops after limit.
pub fn look(src: &Path, limit: Duration) -> Result<(bool, u64)> {
    let m = check(src)?;
    if !m.is_dir() {
        return Ok((false, m.len()));
    }
    let end = Instant::now() + limit;
    let files = WalkDir::new(src).into_iter().take_while(|_| Instant::now() < end).flatten();
    Ok((true, files.filter(|e| e.file_type().is_file()).filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()))
}

/// Refuses what should not be encrypted as a whole.
fn check(src: &Path) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(src)?;
    let name = name(src);
    if is_link(src) {
        bail!("{name} is a link; choose the file itself");
    }
    if ext(&name).eq_ignore_ascii_case(EXT) {
        bail!("{name} is encrypted already");
    }
    if m.is_dir() {
        if src.parent().is_none() {
            bail!("a whole drive cannot be encrypted like this; use a vault");
        }
        let own = [dirs::home_dir(), dirs::config_dir(), std::env::current_exe().ok()];
        if own.iter().flatten().any(|o| o.starts_with(src)) {
            bail!("{name} has things in it that your computer needs; choose a folder in it");
        }
    } else if !m.is_file() {
        bail!("{name} is not a normal file");
    }
    Ok(m)
}

fn absolute(p: &Path) -> Result<PathBuf> {
    Ok(PathBuf::from(clean_path(&std::path::absolute(p)?.to_string_lossy())))
}

fn part(dir: &Path) -> Result<tempfile::NamedTempFile> {
    Ok(tempfile::Builder::new().prefix(".espcrypt-").suffix(".part").tempfile_in(dir)?)
}

/// Makes name.ef32 next to a file or folder. It reads the new file back before
/// it gets that name, so what is there is always whole.
pub fn encrypt(ctx: &Ctx, k: &Key, src: &Path, progress: Option<Progress>) -> Result<Sealed> {
    let src = absolute(src)?;
    let m = check(&src)?;
    let dir = src.parent().unwrap_or(&src);
    let about = About { name: name(&src), modified: unix(m.modified()?), folder: m.is_dir(), size: 0 };
    let (tmp, was) = k.seal_to(ctx, &src, dir, about, progress)?;
    let path = place_file(for_all(tmp), &dir.join(name(&src) + EXT))?;
    Ok(Sealed { path, src, was })
}

impl Key {
    pub(super) fn seal_to(
        &self, ctx: &Ctx, src: &Path, dir: &Path, about: About, progress: Option<Progress>,
    ) -> Result<(tempfile::NamedTempFile, Stamps)> {
        let (was, size) = stamps(src)?;
        let about = About { size, ..about };
        let mut tmp = part(dir)?;
        let mut count = Count { ctx: ctx.clone(), done: 0, total: size * 2, tell: progress, last: Instant::now() };
        let mut to = Tee { to: self.seal(tmp.as_file_mut(), &about)?, hash: Sha256::new(), count: &mut count };
        if about.folder {
            pack(&mut to, src)?;
        } else {
            copy(&mut File::open(src)?, &mut to)?;
        }
        let hash = to.hash.finalize();
        to.to.finish()?;
        let f = tmp.as_file_mut();
        f.sync_all()?;
        f.rewind()?;
        let (_, mut back) = self.open(&mut *f)?;
        let mut again = Tee { to: io::sink(), hash: Sha256::new(), count: &mut count };
        copy(&mut back, &mut again)?;
        if again.hash.finalize() != hash {
            bail!("the encrypted file could not be read back; nothing was changed");
        }
        Ok((tmp, was))
    }
}

/// Others may read what is encrypted, as every normal file. What is decrypted
/// stays of this user alone.
pub(super) fn for_all(tmp: tempfile::NamedTempFile) -> tempfile::NamedTempFile {
    #[cfg(unix)]
    let _ = tmp.as_file().set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o644));
    tmp
}

/// Gives a file its name, or that name with a number when it is taken.
pub(super) fn place_file(tmp: tempfile::NamedTempFile, want: &Path) -> Result<PathBuf> {
    let mut tmp = tmp;
    loop {
        let path = free(want)?;
        match tmp.persist_noclobber(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => tmp = e.file,
            Err(e) => return Err(e.error.into()),
        }
    }
}

fn free(want: &Path) -> Result<PathBuf> {
    let whole = name(want);
    let (mut first, mut end) = (stem(&whole).to_string(), ext(&whole).to_string());
    if end.eq_ignore_ascii_case(EXT) {
        // report.pdf.ef32 becomes report (2).pdf.ef32
        end = ext(&first).to_string() + &end;
        first = stem(&first).to_string();
    }
    if first.is_empty() {
        (first, end) = (whole.clone(), String::new());
    }
    for n in 1..1000 {
        let path = if n == 1 { want.to_path_buf() } else { want.with_file_name(format!("{first} ({n}){end}")) };
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(path),
            r => drop(r?),
        }
    }
    bail!("there are too many files called {whole}")
}

fn pack(to: &mut impl Write, src: &Path) -> Result<()> {
    let mut w = tar::Builder::new(to);
    for e in WalkDir::new(src).min_depth(1).sort_by_file_name() {
        let e = e?;
        let (path, m) = (e.path(), e.metadata()?);
        let inside = path.strip_prefix(src)?;
        let mut h = tar::Header::new_gnu();
        h.set_mtime(m.modified().map(unix).unwrap_or(0).max(0) as u64);
        #[cfg(unix)]
        h.set_mode(std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
        #[cfg(windows)]
        h.set_mode(if m.is_dir() { 0o777 } else { 0o666 });
        if is_link(path) {
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            let link = fs::read_link(path)?.to_string_lossy().replace('\\', if cfg!(windows) { "/" } else { "\\" });
            w.append_link(&mut h, inside, link)?;
        } else if m.is_dir() {
            h.set_entry_type(tar::EntryType::Directory);
            h.set_size(0);
            w.append_data(&mut h, inside, io::empty())?;
        } else {
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(m.len());
            // Exactly as many bytes as the header says.
            let mut f = File::open(path)?;
            let mut exact = (&mut f).take(m.len());
            w.append_data(&mut h, inside, &mut exact)?;
            if exact.limit() != 0 || f.read(&mut [0])? != 0 {
                bail!("{} was changed while it was being encrypted; try again", inside.display());
            }
        }
    }
    w.finish()?;
    Ok(())
}

/// Follows a user who renamed the encrypted file. What kind of file it is comes
/// only from what was encrypted.
fn name_now(path: &Path, about: &About) -> String {
    let own = name(path);
    let now = stem(&own);
    let same = about.folder || ext(now).eq_ignore_ascii_case(ext(&about.name));
    if !now.is_empty() && ext(&own).eq_ignore_ascii_case(EXT) && same { now.into() } else { about.name.clone() }
}

/// Puts what is in a file in dir, under its own name.
pub fn decrypt(ctx: &Ctx, k: &Key, path: &Path, dir: &Path, progress: Option<Progress>) -> Result<PathBuf> {
    let (about, body) = k.open(File::open(path)?)?;
    let name = safe_file_name(base(&name_now(path, &about).replace('\\', if cfg!(windows) { "/" } else { "\\" })));
    let mut count = Count { ctx: ctx.clone(), done: 0, total: about.size, tell: progress, last: Instant::now() };
    let mut from = Counted(body, &mut count);
    if about.folder {
        let tmp = tempfile::Builder::new().prefix(".espcrypt-").suffix(".part").tempdir_in(dir)?;
        unpack(&mut from, tmp.path())?;
        // The end counts too.
        copy(&mut from, &mut io::sink())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755));
        }
        let out = free(&dir.join(name))?;
        fs::rename(tmp.path(), &out)?;
        let _ = tmp.keep();
        set_modified(&out, about.modified);
        return Ok(out);
    }
    let mut tmp = part(dir)?;
    copy(&mut from, tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    let out = place_file(tmp, &dir.join(name))?;
    set_modified(&out, about.modified);
    Ok(out)
}

/// Whether the way from dir to something in it goes through a link. It looks
/// at the first part first, so it never follows one.
fn through_link(dir: &Path, to: &Path) -> bool {
    let mut at = dir.to_path_buf();
    to.strip_prefix(dir).unwrap_or(to).components().any(|c| {
        at.push(c);
        is_link(&at)
    })
}

/// Another person may have made this file, so nothing comes outside dir. The
/// links come last: then there is none yet that a file could go through.
fn unpack(from: &mut impl Read, dir: &Path) -> Result<()> {
    let mut folders = Vec::new();
    let mut links = Vec::new();
    let mut r = tar::Archive::new(from);
    for e in r.entries()? {
        let mut e = e?;
        let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        let parts: Vec<String> = name.trim_end_matches('/').split('/').map(safe_file_name).collect();
        let inside: PathBuf = parts.iter().collect();
        let to = dir.join(&inside);
        let at = e.header().mtime().unwrap_or(0) as i64;
        match e.header().entry_type() {
            tar::EntryType::Directory => {
                fs::create_dir_all(&to)?;
                folders.push((to, at));
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let mut open = fs::OpenOptions::new();
                open.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut open, e.header().mode().unwrap_or(0) & 0o777 | 0o600);
                copy(&mut e, &mut open.open(&to)?)?;
                set_modified(&to, at);
            }
            tar::EntryType::Symlink => {
                let link = e.link_name_bytes().map(|l| String::from_utf8_lossy(&l).into_owned()).unwrap_or_default();
                links.push((name, link, to));
            }
            _ => bail!(Bad::Damaged),
        }
    }
    for (name, link, to) in links {
        if to.parent().is_none_or(|p| through_link(dir, p)) {
            bail!(Bad::Damaged);
        }
        symlink(&link, &to, dir).with_context(|| format!("the link {name} could not be made"))?;
    }
    for (f, at) in folders.into_iter().rev() {
        set_modified(&f, at);
    }
    Ok(())
}

#[cfg(unix)]
fn symlink(link: &str, at: &Path, _: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(link, at)
}

/// Windows has other links to folders than to files. Looking at what a link
/// goes to can make Windows sign in to a computer that the maker of the file
/// chose, so that is only done on this computer.
#[cfg(windows)]
fn goes_to_folder(link: &Path, at: &Path, dir: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Prefix};
    match link.components().next() {
        Some(Component::Prefix(p)) => matches!(p.kind(), Prefix::Disk(_)) && link.is_dir(),
        Some(Component::RootDir) | None => false,
        _ => {
            let mut to = at.with_file_name("");
            for c in link.components() {
                match c {
                    Component::ParentDir if to == dir || !to.pop() => return false,
                    Component::Normal(n) => to.push(n),
                    _ => {}
                }
            }
            to.starts_with(dir)
                && to.parent().is_some_and(|p| to == dir || !through_link(dir, p))
                && fs::symlink_metadata(&to).is_ok_and(|m| m.file_attributes() & 0x10 != 0)
        }
    }
}

#[cfg(windows)]
fn symlink(link: &str, at: &Path, dir: &Path) -> io::Result<()> {
    let link = link.replace('/', "\\");
    let folder = goes_to_folder(link.as_ref(), at, dir);
    if folder { std::os::windows::fs::symlink_dir(link, at) } else { std::os::windows::fs::symlink_file(link, at) }
}

/// The name of a copy next to a file that somebody else changed too.
pub(super) fn conflict(path: &Path) -> PathBuf {
    let own = name(path);
    let first = stem(&own);
    let now = crate::time::minute_dotted(unix_now());
    path.with_file_name(format!("{} ({now}){}{EXT}", stem(first), ext(first)))
}
