//! Web requests.

use anyhow::{Result, anyhow, bail};
use std::io::Read;
use std::time::Duration;

fn agent(timeout: Duration, redirects: u32) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .timeout_connect(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .max_redirects(redirects)
        .max_redirects_will_error(false)
        .user_agent("espcrypt-app")
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
        .build()
        .new_agent()
}

/// Gets a page of at most max bytes.
pub fn get(url: &str, timeout: Duration, max: u64) -> Result<Vec<u8>> {
    let mut r = agent(timeout, 10).get(url).call()?;
    if r.status() != 200 {
        bail!("{url}: {}", r.status());
    }
    Ok(r.body_mut().with_config().limit(max).read_to_vec()?)
}

/// Gets a page whatever its status is, and gives that status.
pub fn with_headers(url: &str, headers: &[(&str, &str)], timeout: Duration, max: u64) -> Result<(u16, Vec<u8>)> {
    let mut r = headers.iter().fold(agent(timeout, 10).get(url), |r, (k, v)| r.header(*k, *v)).call()?;
    Ok((r.status().as_u16(), r.body_mut().with_config().limit(max).read_to_vec()?))
}

pub fn post(url: &str, kind: &str, body: &[u8], timeout: Duration, max: u64) -> Result<Vec<u8>> {
    let mut r = agent(timeout, 10).post(url).content_type(kind).send(body)?;
    if r.status() != 200 {
        bail!("{url}: {}", r.status());
    }
    Ok(r.body_mut().with_config().limit(max).read_to_vec()?)
}

pub fn get_json<T: serde::de::DeserializeOwned>(url: &str, timeout: Duration) -> Result<T> {
    crate::util::from_json(&get(url, timeout, 16 << 20)?)
}

/// Gets something large; got is called with the bytes so far and the total.
pub fn stream(url: &str, timeout: Duration, mut to: impl std::io::Write, mut got: impl FnMut(u64, u64) -> Result<()>) -> Result<u64> {
    let r = agent(timeout, 10).get(url).call()?;
    if r.status() != 200 {
        bail!("{url}: {}", r.status());
    }
    let total = r.body().content_length().unwrap_or(0);
    let mut body = r.into_body().into_with_config().limit(u64::MAX).reader();
    let (mut buf, mut done) = (vec![0u8; 128 << 10], 0);
    loop {
        let n = body.read(&mut buf)?;
        if n == 0 {
            return Ok(done);
        }
        to.write_all(&buf[..n])?;
        done += n as u64;
        got(done, total)?;
    }
}

/// Where a page sends you, without going there.
pub fn redirect(url: &str, timeout: Duration) -> Result<String> {
    let r = agent(timeout, 0).head(url).call()?;
    let to = r.headers().get("location").and_then(|l| l.to_str().ok()).map(str::to_string);
    to.ok_or_else(|| anyhow!("unexpected answer {} from {url}", r.status()))
}
