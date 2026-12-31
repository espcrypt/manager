//! What is in a VeraCrypt vault, as a disk of its own.

use crate::files::{Later, Source};
use crate::port::object;
use crate::shared::veracrypt::{BadHeader, Header, ROOM, SIZE, SMALLEST, Secret, Try, bad_header, places};
use crate::wait::{said, sleep};
use anyhow::{Result, anyhow, bail};
use espcrypt_ciphers::{UNIT, Xts};
use futures_util::future::try_join_all;
use js_sys::{Array, Uint8Array};
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

pub struct Volume {
    disk: Rc<dyn Source>,
    cipher: Rc<Xts>,
    start: u64,
    size: u64,
}

impl Volume {
    /// Opens it with the first of these that fits. hash and encryption are those
    /// of the vault, when they are known; otherwise all are tried, which takes
    /// long. told hears how much of that is done.
    pub async fn open(disk: Rc<dyn Source>, secrets: &[Secret], hash: &str, encryption: &str, told: &dyn Fn(usize, usize)) -> Result<Volume> {
        let size = disk.size();
        if size < SMALLEST {
            bail!("this file is too small to be a vault");
        }
        let ends = try_join_all(places(size).map(|at| disk.read(at, SIZE))).await?;
        let mut raw = Vec::new();
        for (at, b) in places(size).into_iter().zip(ends) {
            let Ok(b) = b.try_into() else { bail!("this file is not complete") };
            raw.push((at % ROOM, b));
        }
        let ways: Vec<_> = Try::all(&raw, hash, encryption).into_iter().flat_map(|t| secrets.iter().map(move |s| (t.clone(), s))).collect();
        // The places of a header differ only in their salt, and the browser does
        // some at the same time.
        let mut done = 0;
        for some in ways.chunks(places(size).len() * secrets.len().max(1)) {
            told(done, ways.len());
            done += some.len();
            let keys = try_join_all(some.iter().map(|(t, s)| fast_key(s, t.hash, t.salt(), t.key_len()))).await?;
            for ((t, s), key) in some.iter().zip(keys) {
                let got = match key {
                    Some(key) => t.with_key(size, &key),
                    None => {
                        // The page can show something in between.
                        sleep(8).await;
                        t.run(size, s, &AtomicBool::new(false))
                    }
                };
                match got {
                    Err(e) if bad_header(&e) => {}
                    Err(e) => return Err(e),
                    Ok(h) => return Volume::of(disk, &h),
                }
            }
        }
        Err(BadHeader.into())
    }

    fn of(disk: Rc<dyn Source>, h: &Header) -> Result<Volume> {
        Ok(Volume { disk, cipher: Rc::new(h.cipher()?), start: h.start(), size: h.size() })
    }
}

/// The key of a header, made by the browser itself: that is many times faster,
/// and the page goes on meanwhile. It only knows the hashes that are used most.
async fn fast_key(s: &Secret, hash: &str, salt: &[u8], len: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let hash = match hash {
        "sha512" => "SHA-512",
        "sha256" => "SHA-256",
        _ => return Ok(None),
    };
    // Only on a page that nobody could change on the way.
    let Some(subtle) = web_sys::window().and_then(|w| w.crypto().ok()).map(|c| c.subtle()).filter(|s| !s.is_undefined()) else { return Ok(None) };
    let secret = s.mix();
    let go = async {
        let raw = Uint8Array::from(&secret[..]);
        let key = subtle.import_key_with_str("raw", &raw, "PBKDF2", false, &Array::of1(&"deriveBits".into()))?;
        raw.fill(0, 0, raw.length());
        let key = JsFuture::from(key).await?;
        let how = object(&[("name", "PBKDF2".into()), ("hash", hash.into()), ("salt", Uint8Array::from(salt).into()), ("iterations", s.rounds().into())]);
        let bits = JsFuture::from(subtle.derive_bits_with_object(how.unchecked_ref(), key.unchecked_ref(), len as u32 * 8)?).await?;
        Ok::<_, JsValue>(Zeroizing::new(Uint8Array::new(&bits).to_vec()))
    };
    go.await.map(Some).map_err(|e| anyhow!(said(&e)))
}

/// The same with any hash, also when that takes long.
pub async fn key_of(s: &Secret, hash: &str, salt: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(key) = fast_key(s, hash, salt, len).await? {
        return Ok(key);
    }
    sleep(8).await;
    s.key(hash, salt, len, &AtomicBool::new(false))
}

impl Source for Volume {
    fn name(&self) -> String {
        self.disk.name()
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, from: u64, size: usize) -> Later<Vec<u8>> {
        let end = (from + size as u64).min(self.size);
        let unit = UNIT as u64;
        // A sector is decrypted with its number in the file, as a whole.
        let first = (self.start + from) / unit * unit;
        let last = (self.start + end).next_multiple_of(unit);
        let (skip, len) = ((self.start + from - first) as usize, end.saturating_sub(from) as usize);
        let (disk, cipher) = (self.disk.clone(), self.cipher.clone());
        Box::pin(async move {
            if len == 0 {
                return Ok(Vec::new());
            }
            let mut b = disk.read(first, (last - first) as usize).await?;
            if b.len() as u64 != last - first {
                bail!("the vault is shorter than it says");
            }
            cipher.decrypt(first / unit, &mut b);
            b.drain(..skip);
            b.truncate(len);
            Ok(b)
        })
    }

    fn write(&self, at: u64, mut data: Vec<u8>) -> Later<()> {
        let unit = UNIT as u64;
        let (disk, cipher, first) = (self.disk.clone(), self.cipher.clone(), self.start + at);
        let good = first % unit == 0 && data.len() as u64 % unit == 0 && at.checked_add(data.len() as u64).is_some_and(|e| e <= self.size);
        Box::pin(async move {
            if !good {
                bail!("this does not fit in the vault");
            }
            cipher.encrypt(first / unit, &mut data);
            disk.write(first, data).await
        })
    }

    fn flush(&self) -> Later<()> {
        self.disk.flush()
    }
}
