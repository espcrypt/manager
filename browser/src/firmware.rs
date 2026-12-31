//! The newest firmware. It comes from the site of this page, which passes on the
//! release on GitHub, and is only used when its signature is right.

use crate::wait::said;
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_shared::board::Status;
use espcrypt_shared::firmware as fw;
use js_sys::Uint8Array;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Response, window};

/// The answer to a question of this page. With it nothing goes along that
/// tells who asks.
pub async fn get(url: &str) -> Result<Vec<u8>> {
    let how = web_sys::RequestInit::new();
    how.set_credentials(web_sys::RequestCredentials::Omit);
    let w = window().context("no page")?;
    let answer = JsFuture::from(w.fetch_with_str_and_init(url, &how)).await.map_err(|e| anyhow!("no internet: {}", said(&e)))?;
    let r: Response = answer.unchecked_into();
    if !r.ok() {
        bail!("the server answered {}", r.status());
    }
    let b = JsFuture::from(r.array_buffer().map_err(|e| anyhow!(said(&e)))?).await.map_err(|e| anyhow!("no internet: {}", said(&e)))?;
    Ok(Uint8Array::new(&b).to_vec())
}

/// What is in the newest release.
#[derive(Clone, Default)]
pub struct Newest {
    sums: BTreeMap<String, String>,
}

impl Newest {
    pub async fn look() -> Result<Newest> {
        let sums = fw::parse_sums(&String::from_utf8_lossy(&get("/firmware/SHA256SUMS").await?));
        if sums.is_empty() {
            bail!("the release has no SHA256SUMS");
        }
        Ok(Newest { sums })
    }

    pub fn has(&self, name: &str) -> bool {
        self.sums.contains_key(name)
    }

    pub async fn file(&self, name: &str) -> Result<Vec<u8>> {
        let sum = self.sums.get(name).with_context(|| format!("the release lacks {name}"))?;
        let b = get(&format!("/firmware/{name}")).await?;
        if hex::encode(Sha256::digest(&b)) != *sum {
            bail!("{name} does not match SHA256SUMS");
        }
        fw::check_signature(name, &b)?;
        Ok(b)
    }

    fn name(&self, chip: &str, firmware: &str, wide: bool, kind: &str) -> Option<String> {
        fw::file_name(chip, firmware, wide, kind).filter(|n| self.has(n))
    }

    /// The update for a board. One in its recovery tells no firmware: it is the
    /// one that belongs on the chip.
    pub async fn update_for(&self, st: &Status) -> Result<Vec<u8>> {
        let kind = if st.recovery && st.firmware.is_empty() { fw::default_for(&st.chip) } else { fw::of(st) };
        let name = self.name(&st.chip, kind, st.wide(), "ota").or_else(|| self.name(&st.chip, kind, false, "ota"));
        let b = self.file(&name.with_context(|| format!("there is no build for {}.", st.chip))?).await?;
        fits(st, &b)?;
        Ok(b)
    }

    /// What goes on a board that has nothing yet.
    pub async fn factory_for(&self, chip: &str) -> Result<Vec<u8>> {
        let kind = fw::default_for(chip);
        let name = self.name(chip, kind, true, "factory").or_else(|| self.name(chip, kind, false, "factory"));
        self.file(&name.with_context(|| format!("there is no build for {chip}."))?).await
    }

    pub async fn secure_bootloader(&self, chip: &str) -> Result<Vec<u8>> {
        let b = self.file(&(fw::chip_file(chip) + "-secure-bootloader.bin")).await?;
        fw::check_bootloader(&b, chip)?;
        Ok(b)
    }
}

/// Whether an update can go on this board.
pub fn fits(st: &Status, image: &[u8]) -> Result<()> {
    fw::check_image(image, &st.chip)?;
    if !fw::has_app_descriptor(image) {
        return Err(fw::not_bootable(&format!("The update for {}", st.chip)));
    }
    fw::reads(st, image)
}

/// The answer of somebody else's server, whatever it is.
pub async fn ask_public(url: &str, headers: &[(&str, &str)]) -> Result<(u16, Vec<u8>)> {
    let how = web_sys::RequestInit::new();
    how.set_credentials(web_sys::RequestCredentials::Omit);
    how.set_referrer_policy(web_sys::ReferrerPolicy::NoReferrer);
    let h = web_sys::Headers::new().map_err(|e| anyhow!(said(&e)))?;
    for (name, value) in headers {
        h.set(name, value).map_err(|e| anyhow!(said(&e)))?;
    }
    how.set_headers(&h);
    let w = window().context("no page")?;
    let r: Response = JsFuture::from(w.fetch_with_str_and_init(url, &how)).await.map_err(|e| anyhow!("no internet: {}", said(&e)))?.unchecked_into();
    let b = JsFuture::from(r.array_buffer().map_err(|e| anyhow!(said(&e)))?).await.map_err(|e| anyhow!("no internet: {}", said(&e)))?;
    Ok((r.status(), Uint8Array::new(&b).to_vec()))
}
