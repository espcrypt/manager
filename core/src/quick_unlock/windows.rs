use super::Cancelled;
use crate::proc::{Ctx, run_secret};
use crate::util::{b64, base64_text, from_json, hidden, random, unb64, write_file};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit};
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub const NAME: &str = "Windows Hello";

#[derive(Serialize, Deserialize)]
struct Sealed {
    #[serde(with = "base64_text")]
    challenge: Vec<u8>,
    #[serde(with = "base64_text")]
    nonce: Vec<u8>,
    #[serde(rename = "box", with = "base64_text")]
    sealed: Vec<u8>,
}

/// Runs the script. Fed through stdin, PowerShell reads it as typed input: it
/// drops a multi-line block and all that follows it, and still exits with 0.
fn powershell(mode: &str, challenge: &[u8]) -> Result<String> {
    let script = include_str!("hello.ps1").replace('\r', "");
    let encoded = b64(script.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>());
    let ctx = Ctx::new().within(Duration::from_secs(120));
    let mut cmd = hidden("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded]);
    cmd.env("ESPCRYPT_MODE", mode).env("ESPCRYPT_CHALLENGE", b64(challenge));
    let out = match run_secret(&ctx, &mut cmd, &[]) {
        Err(_) if ctx.done() => bail!("Windows Hello was not answered in time"),
        r => r.map_err(|_| anyhow!("Windows Hello is not available"))?,
    };
    match (out.status.code(), out.err.trim()) {
        (Some(0), _) => Ok(out.out.trim().into()),
        (Some(3), _) => bail!(Cancelled),
        (_, "") => bail!("Windows Hello is not available"),
        (_, why) => bail!(why.to_string()),
    }
}

pub fn available() -> bool {
    static KNOWN: OnceLock<bool> = OnceLock::new();
    *KNOWN.get_or_init(|| powershell("available", &[]).is_ok())
}

/// Windows leaves its question behind the other windows when the program that
/// asks is not in front, such as when the browser extension wants to unlock.
fn bring_forward(answered: Arc<AtomicBool>) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, GetForegroundWindow, IsWindowVisible, SetForegroundWindow};
    std::thread::spawn(move || {
        for _ in 0..75 {
            std::thread::sleep(Duration::from_millis(200));
            if answered.load(SeqCst) {
                return;
            }
            // SAFETY: calls on a window that is gone do nothing.
            unsafe {
                let h = FindWindowW(windows_sys::core::w!("Credential Dialog Xaml Host"), std::ptr::null());
                if !h.is_null() && IsWindowVisible(h) != 0 {
                    if GetForegroundWindow() != h {
                        SetForegroundWindow(h);
                    }
                    return;
                }
            }
        }
    });
}

/// The key is made from what Windows Hello signs, which is always the same for
/// the same challenge.
fn cipher(challenge: &[u8]) -> Result<Aes256Gcm> {
    let answered = Arc::new(AtomicBool::new(false));
    bring_forward(answered.clone());
    let signed = powershell("sign", challenge);
    answered.store(true, SeqCst);
    let signature = unb64(&signed?).ok().filter(|s| s.len() >= 64);
    let signature = signature.ok_or_else(|| anyhow!("Windows Hello gave no usable signature"))?;
    Ok(Aes256Gcm::new(&sha2::Sha256::digest(signature).0.into()))
}

pub fn seal(path: &Path, secret: &[u8]) -> Result<()> {
    let (challenge, nonce) = (random::<32>(), random::<12>());
    let sealed = cipher(&challenge)?.encrypt(&nonce.into(), secret).map_err(|e| anyhow!("{e}"))?;
    let all = Sealed { challenge: challenge.into(), nonce: nonce.into(), sealed };
    write_file(path, &serde_json::to_vec(&all)?)
}

pub fn open(path: &Path, _reason: &str) -> Result<Vec<u8>> {
    let all: Sealed = from_json(&std::fs::read(path)?).map_err(|_| anyhow!("the saved passphrase is damaged"))?;
    let nonce: [u8; 12] = all.nonce[..].try_into().map_err(|_| anyhow!("the saved passphrase is damaged"))?;
    cipher(&all.challenge)?.decrypt(&nonce.into(), &all.sealed[..]).map_err(|_| {
        // Windows Hello was set up again since, so its key is another one.
        let _ = std::fs::remove_file(path);
        anyhow!("Windows Hello has changed on this computer; type the passphrase once")
    })
}
