//! AES-256-GCM on data in its place.

use aes::Aes256;
use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::{AesGcm, KeyInit, aead::AeadInOut};

pub const TAG: usize = 16;

/// The data was changed, or is of another key. Nothing was decrypted.
#[derive(Clone, Copy, Debug)]
pub struct Wrong;

macro_rules! gcm {
    ($(#[$doc:meta])* $name:ident, $size:ident, $nonce:literal) => {
        $(#[$doc])*
        pub struct $name(AesGcm<Aes256, $size>);

        impl $name {
            pub fn new(key: &[u8; 32]) -> $name {
                $name(AesGcm::new(key.into()))
            }

            /// Encrypts the data and gives what shows later that it is whole.
            #[inline(never)]
            pub fn seal(&self, nonce: &[u8; $nonce], with: &[u8], data: &mut [u8]) -> [u8; TAG] {
                self.0.encrypt_inout_detached(nonce.into(), with, data.into()).expect("less than 64 GB").into()
            }

            #[inline(never)]
            pub fn open(&self, nonce: &[u8; $nonce], with: &[u8], data: &mut [u8], tag: &[u8; TAG]) -> Result<(), Wrong> {
                self.0.decrypt_inout_detached(nonce.into(), with, data.into(), tag.into()).map_err(|_| Wrong)
            }

            /// The data with its tag behind it.
            pub fn seal_vec(&self, nonce: &[u8; $nonce], with: &[u8], data: &mut Vec<u8>) {
                let tag = self.seal(nonce, with, data);
                data.extend(tag);
            }

            pub fn open_vec(&self, nonce: &[u8; $nonce], with: &[u8], data: &mut Vec<u8>) -> Result<(), Wrong> {
                let (body, tag) = data.split_last_chunk_mut::<TAG>().ok_or(Wrong)?;
                self.open(nonce, with, body, tag)?;
                data.truncate(data.len() - TAG);
                Ok(())
            }
        }
    };
}

gcm!(Gcm, U12, 12);
gcm!(
    /// With the long nonce of gocryptfs.
    LongGcm, U16, 16
);
