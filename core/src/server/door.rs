//! A door on this computer to a disk that this program looks after itself, for
//! QEMU. It speaks just enough NBD for that.

use super::nbd::{Do, REPLY, REQUEST};
use super::old_image::offer;
use super::session::{Bridge, Later};
use super::ssh::Stream;
use anyhow::Result;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, split};

/// QEMU never reads or writes a part of this.
pub const UNIT: usize = 512;

/// What is behind the door. Each of these can wait.
pub trait Behind: Send + Sync + 'static {
    fn size(&self) -> u64;
    fn read(&self, out: &mut [u8], at: u64) -> Result<()>;
    fn write(&self, data: &[u8], at: u64) -> Result<()>;
    fn save(&self) -> Result<()>;
}

pub fn door(disk: Arc<impl Behind>, export: &str) -> Result<Bridge> {
    let export = export.to_string();
    let dial = move || -> Later<Result<Stream>> {
        let (here, there) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve(disk.clone(), there, export.clone()));
        Box::pin(async move { Ok(Box::new(here) as Stream) })
    };
    Bridge::new(Arc::new(dial))
}

async fn serve(disk: Arc<impl Behind>, mut c: DuplexStream, export: String) -> Result<()> {
    // It can save.
    if !offer(&mut c, &export, disk.size(), 5).await? {
        return Ok(());
    }
    let (mut from, to) = split(c);
    let to = Arc::new(tokio::sync::Mutex::new(to));
    loop {
        let magic = from.read_u32().await?;
        let (_, kind) = (from.read_u16().await?, from.read_u16().await?);
        let (handle, at, len) = (from.read_u64().await?, from.read_u64().await?, from.read_u32().await? as usize);
        if magic != REQUEST || kind == Do::Leave as u16 || len > 64 << 20 {
            return Ok(());
        }
        let mut data = vec![0; if kind == Do::Flush as u16 { 0 } else { len }];
        if kind == Do::Write as u16 {
            from.read_exact(&mut data).await?;
        }
        let (disk, to) = (disk.clone(), to.clone());
        tokio::spawn(async move {
            // It can wait for the disk here, or for the server.
            let r = tokio::task::spawn_blocking(move || answer(&*disk, kind, at, data)).await;
            let (code, data) = match r {
                Ok(Ok(data)) => (0u32, data),
                Ok(Err(e)) if e.is::<Unknown>() => (22, vec![]),
                _ => (5, vec![]),
            };
            let head = [&REPLY.to_be_bytes()[..], &code.to_be_bytes(), &handle.to_be_bytes()].concat();
            to.lock().await.write_all(&[head, data].concat()).await
        });
    }
}

fn answer(disk: &impl Behind, kind: u16, at: u64, mut data: Vec<u8>) -> Result<Vec<u8>> {
    let end = at.checked_add(data.len() as u64);
    if !at.is_multiple_of(UNIT as u64) || !data.len().is_multiple_of(UNIT) || end.is_none_or(|end| end > disk.size()) {
        return Err(Unknown.into());
    }
    match kind {
        k if k == Do::Read as u16 => disk.read(&mut data, at).map(|()| data),
        k if k == Do::Write as u16 => disk.write(&data, at).map(|()| vec![]),
        k if k == Do::Flush as u16 => disk.save().map(|()| vec![]),
        _ => Err(Unknown.into()),
    }
}

/// Something that this disk does not do.
#[derive(Debug, thiserror::Error)]
#[error("this request is not known")]
struct Unknown;
