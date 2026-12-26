//! What HTTPS is encrypted with: ring, and in front of it a key exchange that
//! a quantum computer cannot undo later either (X25519MLKEM768).

use ml_kem::kem::{Ciphertext, Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use rustls::crypto::ring::{self, kx_group::X25519};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use std::sync::{Arc, LazyLock};

/// The lengths of the ML-KEM part: the key of the client, the answer of the
/// server. The 32 bytes of X25519 come after it.
const KEY: usize = 1184;
const ANSWER: usize = 1088;

const BAD: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
        // Old only because it has no key exchange like the one here.
        #[allow(deprecated)]
        let mut p = ring::default_provider();
        p.kx_groups.insert(0, &Both);
        Arc::new(p)
    });
    PROVIDER.clone()
}

#[derive(Debug)]
struct Both;

/// The two secrets as one.
fn joined(kem: &[u8], x: &SharedSecret) -> SharedSecret {
    [kem, x.secret_bytes()].concat().into()
}

impl SupportedKxGroup for Both {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x = X25519.start()?;
        let (kem, public) = MlKem768::generate_keypair();
        let share = [&public.to_bytes()[..], x.pub_key()].concat();
        Ok(Box::new(Started { kem, x, share }))
    }

    fn start_and_complete(&self, client: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (kem, x) = client.split_at_checked(KEY).ok_or(BAD)?;
        let kem = EncapsulationKey::<MlKem768>::new(kem.try_into().map_err(|_| BAD)?).map_err(|_| BAD)?;
        let x = X25519.start_and_complete(x)?;
        let (answer, secret) = kem.encapsulate();
        Ok(CompletedKeyExchange { group: self.name(), pub_key: [&answer[..], &x.pub_key].concat(), secret: joined(&secret, &x.secret) })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Started {
    kem: DecapsulationKey<MlKem768>,
    x: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, Error> {
        let (answer, x) = server.split_at_checked(ANSWER).ok_or(BAD)?;
        let answer: &Ciphertext<MlKem768> = answer.try_into().map_err(|_| BAD)?;
        let x = self.x.complete(x)?;
        Ok(joined(&self.kem.decapsulate(answer), &x))
    }

    /// A server that knows only X25519 can use that half at once.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.x.group(), self.x.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, Error> {
        self.x.complete(server)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
