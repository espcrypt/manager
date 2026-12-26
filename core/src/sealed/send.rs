//! A file for somebody else starts with "espsend2", the id of the receive code
//! (16 bytes), an X25519 public key that was made for this file alone (32) and
//! an ML-KEM-1024 capsule (1568). What follows is a file as any other.
//!
//! Its key comes from two exchanges with the public keys in the receive code:
//! X25519, and ML-KEM-1024 (FIPS 203), which a quantum computer cannot break
//! either. Whoever wants in has to break both. Only the espvault that made the
//! code has the other halves, and it never gives them out.

use super::*;
use crate::board::Device;
use crate::util::b64_url;
use ml_kem::{Encapsulate, MlKem1024};
use sha2::{Digest, Sha256};

pub(super) const MAGIC: &[u8] = b"espsend2";
const ID: usize = 16;
/// An X25519 key and a key or capsule of ML-KEM-1024.
const PUBLIC: usize = 32 + 1568;
pub(super) const PREFIX: usize = MAGIC.len() + ID + PUBLIC;

const VERSION: u8 = 2;
const MARK: &str = "ESPCODE-";
const NOT_WHOLE: &str = "this is not a whole receive code; ask for it again and copy all of it";

/// What somebody who wants to receive something gives away. It cannot open
/// anything.
#[derive(Clone, Debug, PartialEq)]
pub struct Code {
    id: Vec<u8>,
    public: Vec<u8>,
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let raw = [&[VERSION][..], &self.id, &self.public].concat();
        let sum = Sha256::digest(&raw);
        write!(f, "{MARK}{}", b64_url([&raw[..], &sum[..4]].concat()))
    }
}

impl Code {
    pub fn new(id: &[u8], public: &[u8]) -> Result<Code> {
        if id.len() != ID || public.len() != PUBLIC {
            bail!("your espvault gave a wrong receive code");
        }
        Ok(Code { id: id.into(), public: public.into() })
    }

    /// Finds a code in a text. Chat programs break long lines and put their own
    /// words around them.
    pub fn read(text: &str) -> Result<Code> {
        let joined: String = text.chars().filter(|c| !c.is_whitespace() && !"\u{200b}\u{feff}".contains(*c)).collect();
        let at = joined.find(MARK).ok_or_else(|| anyhow!(NOT_WHOLE))? + MARK.len();
        let letters = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        let code = &joined[at..];
        let code = &code[..code.find(|c| !letters(c)).unwrap_or(code.len())];
        let version = code.get(..4).and_then(|c| crate::util::unb64_url(c).ok()).map_or(VERSION, |b| b[0]);
        if version != VERSION {
            let (what, to_do) = if version < VERSION { ("an older", "ask for a new one") } else { ("a newer", "update the app first") };
            bail!("this receive code is from {what} espcrypt; {to_do}");
        }
        // Words that came right after it were joined to it.
        let size = 1 + ID + PUBLIC + 4;
        let raw = code.get(..(size * 4).div_ceil(3)).and_then(|c| crate::util::unb64_url(c).ok());
        let raw = raw.filter(|r| r.len() == size && Sha256::digest(&r[..size - 4])[..4] == r[size - 4..]);
        let raw = raw.ok_or_else(|| anyhow!(NOT_WHOLE))?;
        Code::new(&raw[1..1 + ID], &raw[1 + ID..size - 4])
    }

    pub fn id(&self) -> String {
        hex::encode(&self.id)
    }

    /// A number that both sides can compare over the phone. It is slow to
    /// compute, so nobody can look for another code with the same number.
    pub fn check(&self) -> String {
        let mut sum = [0; 8];
        let both = [&self.id[..], &self.public].concat();
        espcrypt_ciphers::pbkdf2_sha256(&both, b"espcrypt send v2|check", 600_000, &mut sum);
        let n = format!("{:012}", u64::from_be_bytes(sum) % 1_000_000_000_000);
        format!("{} {} {}", &n[..4], &n[4..8], &n[8..])
    }

    /// The key for one file to the owner of the code. Who makes it can use it
    /// only until it is forgotten.
    pub fn key(&self) -> Result<Key> {
        let (first, second) = self.public.split_at(32);
        let first: [u8; 32] = first.try_into()?;
        let kem = ml_kem::EncapsulationKey::<MlKem1024>::new(second.try_into()?).map_err(|_| anyhow!(NOT_WHOLE))?;
        let own = x25519_dalek::StaticSecret::from(random::<32>());
        let shared = own.diffie_hellman(&first.into());
        if !shared.was_contributory() {
            bail!(NOT_WHOLE);
        }
        let (capsule, kem_shared) = kem.encapsulate();
        let sender = [x25519_dalek::PublicKey::from(&own).as_bytes(), &capsule[..]].concat();
        let salt = Sha256::digest([&self.id[..], &sender, &self.public].concat());
        let both = Zeroizing::new([&shared.as_bytes()[..], &kem_shared[..]].concat());
        let mut k = Key::new(hkdf(&both, &salt, "espcrypt send v2|file").to_vec())?;
        k.prefix = [MAGIC, &self.id, &sender].concat();
        Ok(k)
    }
}

impl Header {
    fn sent_to(&self) -> Option<&[u8]> {
        self.prefix.get(MAGIC.len()..MAGIC.len() + ID)
    }
}

/// The id of the receive code that a file was made with; none for a file of an
/// espvault itself.
pub fn sent_to(path: &Path) -> Result<Option<String>> {
    Ok(Header::of(path)?.sent_to().map(hex::encode))
}

/// Asks an espvault for the key of a file that was sent to it.
pub fn received_key(d: &Device, path: &Path) -> Result<Key> {
    let h = Header::of(path)?;
    let id = h.sent_to().ok_or(Bad::Other)?;
    let mut k = Key::new(d.receive_key(id, &h.prefix[MAGIC.len() + ID..])?)?;
    if k.id != h.id() {
        bail!(Bad::Sent);
    }
    k.prefix = h.prefix;
    Ok(k)
}
