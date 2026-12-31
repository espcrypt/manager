//! Files on a server.

use super::ssh::Client;
use anyhow::{Context, Result, anyhow, bail};
use futures_util::future::{join_all, try_join_all};
use russh_sftp::client::error::Error as Wrong;
use russh_sftp::client::rawsession::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode};
use std::rc::Rc;
use wasm_bindgen_futures::spawn_local;

/// What espcrypt has for itself in the folder with its vaults.
pub const OWN: &str = ".espcrypt";
pub const OURS: &str = "espcrypt keeps the vaults of this server here; use the page Vaults";

pub struct Files {
    raw: RawSftpSession,
    /// The largest block of one request.
    block: usize,
    posix: bool,
    sync: bool,
    _client: Rc<Client>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Meta {
    pub size: u64,
    pub modified: i64,
    pub dir: bool,
    pub link: bool,
}

impl From<FileAttributes> for Meta {
    fn from(a: FileAttributes) -> Meta {
        let kind = a.permissions.unwrap_or_default() & 0o170000;
        Meta { size: a.size.unwrap_or_default(), modified: a.mtime.unwrap_or_default().into(), dir: kind == 0o040000, link: kind == 0o120000 }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("it is no longer there")]
struct NotThere;

pub fn not_there(e: &anyhow::Error) -> bool {
    e.is::<NotThere>()
}

fn say(e: Wrong) -> anyhow::Error {
    match e {
        Wrong::Status(s) => match s.status_code {
            StatusCode::NoSuchFile => NotThere.into(),
            StatusCode::PermissionDenied => anyhow!("you have no permission for this"),
            c if s.error_message.is_empty() || s.error_message == "Failure" => anyhow!("the server could not do this ({c})"),
            _ => anyhow!("{}", s.error_message),
        },
        Wrong::Limited(s) => anyhow!("{s}"),
        _ => anyhow!("the connection to the server is gone"),
    }
}

fn path(p: &str) -> &[u8] {
    p.as_bytes()
}

impl Files {
    pub async fn over(client: &Rc<Client>) -> Result<Rc<Files>> {
        let pipe = client.subsystem("sftp").await?;
        let mut raw = RawSftpSession::new_with_config(pipe, russh_sftp::client::Config { max_packet_len: 1 << 20, request_timeout_secs: 120, ..Default::default() });
        let v = raw.init().await.map_err(say)?;
        let can = |n: &str| v.extensions.contains_key(n);
        let mut block = 32 << 10;
        if can("limits@openssh.com")
            && let Ok(l) = raw.limits().await
        {
            let most = |n: u64| if n == 0 { 32 << 10 } else { n as usize };
            block = most(l.max_read_len).min(most(l.max_write_len)).clamp(4 << 10, 255 << 10);
            raw.set_limits(l.into());
        }
        Ok(Rc::new(Files { posix: can("posix-rename@openssh.com"), sync: can("fsync@openssh.com"), raw, block, _client: client.clone() }))
    }

    pub async fn stat(&self, p: &str) -> Result<Meta> {
        Ok(self.raw.stat(path(p)).await.map_err(say)?.attrs.into())
    }

    pub async fn lstat(&self, p: &str) -> Result<Meta> {
        Ok(self.raw.lstat(path(p)).await.map_err(say)?.attrs.into())
    }

    /// The folder that somebody begins in.
    pub async fn home(&self) -> Result<String> {
        self.real(".").await
    }

    /// The path of something without any links in it.
    pub async fn real(&self, p: &str) -> Result<String> {
        let n = self.raw.realpath(path(p)).await.map_err(say)?;
        n.files.first().map(|f| f.filename.to_string_lossy().into_owned()).context("the server did not say where that is")
    }

    pub async fn list(&self, p: &str) -> Result<Vec<(String, Meta)>> {
        let h = self.raw.opendir(path(p)).await.map_err(say)?.handle;
        let mut out = Vec::new();
        let r = loop {
            match self.raw.readdir(h.clone()).await {
                Ok(n) => {
                    let names = n.files.into_iter().map(|f| (f.filename.to_string_lossy().into_owned(), f.attrs.into()));
                    // A name with a slash would be a path to another folder.
                    out.extend(names.filter(|(n, _)| !["", ".", ".."].contains(&n.as_str()) && !n.contains('/')));
                }
                Err(Wrong::Status(s)) if s.status_code == StatusCode::Eof => break Ok(()),
                Err(e) => break Err(say(e)),
            }
        };
        let _ = self.raw.close(h).await;
        r.map(|()| out)
    }

    pub async fn mkdir(&self, p: &str) -> Result<()> {
        self.raw.mkdir(path(p), FileAttributes::empty()).await.map(drop).map_err(say)
    }

    pub async fn remove(&self, p: &str) -> Result<()> {
        self.raw.remove(path(p)).await.map(drop).map_err(say)
    }

    pub async fn rmdir(&self, p: &str) -> Result<()> {
        self.raw.rmdir(path(p)).await.map(drop).map_err(say)
    }

    /// Deletes a folder and what is in it, but nothing at all when espcrypt has
    /// its vaults somewhere in there. A link is deleted, not what it goes to.
    pub async fn remove_all(&self, p: &str) -> Result<()> {
        // Folders first to last, so that they are deleted last to first.
        let (mut folders, mut files, mut at) = (vec![p.to_string()], Vec::new(), 0);
        while at < folders.len() {
            let here = folders[at].clone();
            at += 1;
            for (name, m) in self.list(&here).await? {
                if name == OWN {
                    bail!(OURS);
                }
                let p = format!("{here}/{name}");
                if m.dir { folders.push(p) } else { files.push(p) }
            }
        }
        for f in &files {
            self.remove(f).await?;
        }
        for f in folders.iter().rev() {
            self.rmdir(f).await?;
        }
        Ok(())
    }

    /// Fails when there is something with the new name.
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        // The oldest version of the protocol does not say what happens then.
        if self.lstat(to).await.is_ok() {
            bail!("something with this name is there already");
        }
        self.raw.rename(path(from), path(to)).await.map(drop).map_err(say)
    }

    async fn replace(&self, from: &str, to: &str) -> Result<()> {
        if self.posix {
            return self.raw.posix_rename(path(from), path(to)).await.map(drop).map_err(say);
        }
        self.raw.rename(path(from), path(to)).await.map(drop).map_err(say)
    }

    async fn chmod(&self, p: &str, mode: u32) -> Result<()> {
        self.raw.setstat(path(p), FileAttributes { permissions: Some(mode), ..FileAttributes::empty() }).await.map(drop).map_err(say)
    }

    pub async fn open(self: &Rc<Self>, p: &str) -> Result<OpenFile> {
        self.open_as(p, OpenFlags::READ).await
    }

    /// Opens a file that is there, to change parts of it.
    pub async fn open_to_write(self: &Rc<Self>, p: &str) -> Result<OpenFile> {
        self.open_as(p, OpenFlags::WRITE).await
    }

    pub fn gone(&self) -> bool {
        self._client.gone()
    }

    /// Makes a new file; it may not be there yet.
    pub async fn create(self: &Rc<Self>, p: &str) -> Result<OpenFile> {
        self.open_as(p, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE).await
    }

    async fn open_as(self: &Rc<Self>, p: &str, how: OpenFlags) -> Result<OpenFile> {
        let handle = self.raw.open(path(p), how, FileAttributes::empty()).await.map_err(say)?.handle;
        Ok(OpenFile { files: self.clone(), handle })
    }

    /// The whole of a small file.
    pub async fn read(self: &Rc<Self>, p: &str, most: usize) -> Result<Vec<u8>> {
        let f = self.open(p).await?;
        let size = f.stat().await?.size;
        if size > most as u64 {
            bail!("the file is too large");
        }
        f.read_at(0, size as usize).await
    }

    /// Writes a small file next to its place and then puts it there.
    pub async fn write(self: &Rc<Self>, tmp: &str, target: &str, data: &[u8], mode: u32) -> Result<()> {
        let go = async {
            let f = self.create(tmp).await?;
            f.write_at(0, data).await?;
            f.close().await?;
            self.chmod(tmp, mode).await?;
            self.replace(tmp, target).await
        };
        let r = go.await;
        if r.is_err() {
            let _ = self.remove(tmp).await;
        }
        r
    }
}

/// An open file on the server.
pub struct OpenFile {
    files: Rc<Files>,
    handle: SftpHandle,
}

impl OpenFile {
    pub async fn stat(&self) -> Result<Meta> {
        Ok(self.files.raw.fstat(self.handle.clone()).await.map_err(say)?.attrs.into())
    }

    async fn part(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < len {
            match self.files.raw.read(self.handle.clone(), at + out.len() as u64, (len - out.len()).min(self.files.block) as u32).await {
                Ok(d) if d.data.is_empty() => break,
                Ok(d) if out.is_empty() => out = d.data,
                Ok(d) => out.extend_from_slice(&d.data),
                Err(Wrong::Status(s)) if s.status_code == StatusCode::Eof => break,
                Err(e) => return Err(say(e)),
            }
        }
        Ok(out)
    }

    /// Up to len bytes; fewer only at the end. All of it is asked for at once.
    pub async fn read_at(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        let block = self.files.block;
        let parts = (0..len.div_ceil(block)).map(|i| self.part(at + (i * block) as u64, block.min(len - i * block)));
        let mut got = try_join_all(parts).await?;
        Ok(if got.len() == 1 { got.remove(0) } else { got.concat() })
    }

    pub async fn write_at(&self, at: u64, data: &[u8]) -> Result<()> {
        let put = |(i, d): (usize, &[u8])| self.files.raw.write(self.handle.clone(), at + (i * self.files.block) as u64, d.to_vec());
        for r in join_all(data.chunks(self.files.block).enumerate().map(put)).await {
            r.map_err(say)?;
        }
        Ok(())
    }

    /// Has the server put on its disk what it got so far, when it knows how.
    pub async fn sync(&self) -> Result<()> {
        if self.files.sync {
            self.files.raw.fsync(self.handle.clone()).await.map_err(say)?;
        }
        Ok(())
    }

    /// Closes it, and tells whether all was written.
    pub async fn close(mut self) -> Result<()> {
        let handle = std::mem::take(&mut self.handle);
        self.files.raw.close(handle).await.map(drop).map_err(say)
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        let h = std::mem::take(&mut self.handle);
        if !h.as_bytes().is_empty() {
            let f = self.files.clone();
            spawn_local(async move { drop(f.raw.close(h).await) });
        }
    }
}
