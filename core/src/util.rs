use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn b64(b: impl AsRef<[u8]>) -> String {
    STANDARD.encode(b)
}

pub fn b64_raw(b: impl AsRef<[u8]>) -> String {
    STANDARD_NO_PAD.encode(b)
}

pub fn b64_url(b: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// Go also skips line ends in base64; so do the files made by it.
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    let s: String = s.chars().filter(|c| *c != '\n' && *c != '\r').collect();
    STANDARD.decode(s).map_err(|_| anyhow!("illegal base64 data"))
}

pub fn unb64_url(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| anyhow!("illegal base64 data"))
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    fill_random(&mut b);
    b
}

pub fn fill_random(b: &mut [u8]) {
    getrandom::fill(b).expect("the system gives no random numbers");
}

pub fn unix_now() -> i64 {
    unix(SystemTime::now())
}

pub fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

pub fn from_unix(s: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(s.max(0) as u64)
}

pub fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// Without a trailing or leading null: Go leaves a field alone when the JSON
/// says null, serde calls that a mistake.
pub fn drop_nulls(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(m) => {
            m.retain(|_, v| !v.is_null());
            m.values_mut().for_each(drop_nulls);
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(drop_nulls),
        _ => {}
    }
}

pub fn from_json<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {
    let mut v: serde_json::Value = serde_json::from_slice(b)?;
    drop_nulls(&mut v);
    Ok(serde_json::from_value(v)?)
}

pub fn zero(v: &i64) -> bool {
    *v == 0
}

pub fn no(v: &bool) -> bool {
    !v
}
