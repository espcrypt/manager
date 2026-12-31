//! Passkeys for websites, as the browser itself makes and uses them, but on the
//! espvault (WebAuthn on one side, CTAP on the other).

use crate::api;
use crate::backend::Backend;
use crate::cbor::{Cbor, map};
use crate::site::registrable;
use anyhow::{Context, Result};
use espcrypt_shared::util::{b64_url, unb64_url};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Of the ids that an espvault makes.
const LENGTH: usize = 33;

/// Websites use the kind of base64 without + / and =, but not all of them.
fn unurl(text: &str) -> Result<Vec<u8>> {
    let text: String = text.trim_end_matches('=').chars().map(|c| match c {
        '+' => '-',
        '/' => '_',
        c => c,
    }).collect();
    unb64_url(&text)
}

pub fn id_of(text: &str) -> String {
    unurl(text).map(hex::encode).unwrap_or_default()
}

pub fn id_for(text: &str) -> String {
    b64_url(hex::decode(text).unwrap_or_default())
}

pub fn is_ours(id: &str) -> bool {
    unurl(id).is_ok_and(|id| id.len() == LENGTH)
}

/// Whether a website may use the passkeys of this name: its own one, or the one
/// of the site that it is a part of. What is not sure is for the browser, which
/// knows all names under which anybody can have a site.
pub fn may_use(rp: &str, origin: &str) -> bool {
    let Some(u) = api::parsed(origin) else { return false };
    let host = u.hostname();
    let here = host == "localhost" || host.ends_with(".localhost");
    if rp.is_empty() || (u.protocol() != "https:" && !here) || host.contains(':') || host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    let own = registrable(&host);
    rp == host || (host.ends_with(&format!(".{rp}")) && (rp == own || rp.ends_with(&format!(".{own}"))))
}

/// What a website asks. Not everything is there each time.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Question {
    pub rp_id: String,
    rp_name: String,
    user: User,
    challenge: String,
    exclude: Vec<String>,
    id: String,
    uv: String,
    attestation: String,
    attachment: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct User {
    id: String,
    name: String,
    display_name: String,
}

impl Question {
    /// The id of a question for a new one is only its number.
    pub fn read(v: Value) -> Question {
        api::lenient(v)
    }

    /// What the website gets to check: that this was for its question, on its
    /// page.
    fn client(&self, kind: &str, origin: &str) -> Result<(String, Vec<u8>)> {
        // In the order that websites expect.
        let text = |s: &str| Value::from(s).to_string();
        let challenge = b64_url(unurl(&self.challenge).context("This question of the website is not valid")?);
        let data = format!(r#"{{"type":{},"challenge":{},"origin":{},"crossOrigin":false}}"#, text(kind), text(&challenge), text(origin));
        let hash = Sha256::digest(data.as_bytes()).to_vec();
        Ok((b64_url(data), hash))
    }

    fn must(&self) -> Option<(&'static str, Cbor)> {
        (self.uv == "required").then(|| ("uv", true.into()))
    }
}

fn listed(ids: &[String]) -> Vec<Cbor> {
    let ids = ids.iter().filter_map(|i| unurl(i).ok()).filter(|i| i.len() == LENGTH);
    ids.map(|id| map([("id", id.into()), ("type", "public-key".into())])).collect()
}

/// What the espvault says when it does not do it. again: somebody can try again.
/// native: the browser may be able to do it.
fn refused(code: u8) -> Value {
    let again = |text: &str| json!({ "again": text });
    match code {
        0x19 => json!({ "error": { "name": "InvalidStateError", "message": "There is already a passkey for this account on this espvault" } }),
        0x26 | 0x2b | 0x2c | 0x2e | 0x35 | 0x36 => json!({ "native": true }),
        0x27 => again("Your espvault got no yes."),
        0x2f => again("Your espvault got no yes in time."),
        0x28 => again("There is no room for another passkey on this espvault. Delete one in the espcrypt app."),
        n => again(&format!("The espvault refused it ({n}).")),
    }
}

/// Gives a question to the espvault: its answer, or one of the above.
async fn put(b: &Backend, site: &str, kind: u8, question: Cbor) -> Result<Result<Cbor, Value>> {
    let reply = b.passkey(site, &[vec![kind], question.encode()].concat()).await?;
    let (code, data) = reply.split_first().context("The espvault gave an answer that is not complete")?;
    if *code != 0 { Ok(Err(refused(*code))) } else { Cbor::decode(data).map(Ok) }
}

pub async fn make(b: &Backend, origin: &str, q: &Question) -> Result<Value> {
    let (client, hash) = q.client("webauthn.create", origin)?;
    let name = if q.rp_name.is_empty() { &q.rp_id } else { &q.rp_name };
    let user = unurl(&q.user.id).context("This question of the website is not valid")?;
    let mut parts = vec![
        (1, hash.into()),
        (2, map([("id", q.rp_id.as_str().into()), ("name", name.as_str().into())])),
        (3, map([("id", user.into()), ("name", q.user.name.as_str().into()), ("displayName", q.user.display_name.as_str().into())])),
        (4, vec![map([("alg", (-7).into()), ("type", "public-key".into())])].into()),
    ];
    let known = listed(&q.exclude);
    if !known.is_empty() {
        parts.push((5, known.into()));
    }
    parts.push((7, map([("rk", true.into())].into_iter().chain(q.must()))));
    let ok = match put(b, &q.rp_id, 1, map(parts)).await? {
        Ok(ok) => ok,
        Err(no) => return Ok(no),
    };
    let auth = ok.bytes(2)?;
    let short = "The espvault gave an answer that is not complete";
    let size = usize::from(auth.get(53..55).map(|s| u16::from_be_bytes([s[0], s[1]])).context(short)?);
    let id = auth.get(55..55 + size).context(short)?;
    let key = Cbor::decode(&auth[55 + size..])?;
    // A website that wants to know who made it gets the signature with the key
    // itself: an espvault has no certificate of a maker.
    let signed = matches!(q.attestation.as_str(), "direct" | "indirect" | "enterprise");
    let (fmt, statement) = if signed { (ok.get(1), ok.get(3)) } else { (None, None) };
    let attestation = map([
        ("fmt", fmt.cloned().unwrap_or_else(|| "none".into())),
        ("attStmt", statement.cloned().unwrap_or(Cbor::Map(Vec::new()))),
        ("authData", auth.to_vec().into()),
    ]);
    // The public key as others read it: that it is one of P-256, and the point.
    let start = hex::decode("3059301306072a8648ce3d020106082a8648ce3d03010703420004")?;
    let public = [&start[..], key.bytes(-2)?, key.bytes(-3)?].concat();
    Ok(json!({ "result": {
        "id": b64_url(id), "client": client, "auth": b64_url(auth), "attestation": b64_url(attestation.encode()), "key": b64_url(public),
        "attachment": if q.attachment == "cross-platform" { "cross-platform" } else { "platform" },
        // It also works as a security key, in a browser without this extension.
        "transports": ["internal", "usb"],
    } }))
}

pub async fn sign(b: &Backend, origin: &str, q: &Question) -> Result<Value> {
    let (client, hash) = q.client("webauthn.get", origin)?;
    let mut parts = vec![(1, q.rp_id.as_str().into()), (2, hash.into()), (3, listed(std::slice::from_ref(&q.id)).into())];
    if let Some(must) = q.must() {
        parts.push((5, map([must])));
    }
    let ok = match put(b, &q.rp_id, 2, map(parts)).await? {
        Ok(ok) => ok,
        Err(no) => return Ok(no),
    };
    let user = ok.get(4).and_then(|u| u.bytes("id").ok()).map(b64_url).unwrap_or_default();
    Ok(json!({ "result": { "id": q.id, "client": client, "auth": b64_url(ok.bytes(2)?), "signature": b64_url(ok.bytes(3)?), "user": user, "attachment": "platform" } }))
}
