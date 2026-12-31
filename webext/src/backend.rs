//! The way to the espvault: through the app, or without it.

use crate::api;
use crate::app::App;
use crate::direct::Direct;
use crate::settings::Settings;
use crate::state::{Code, State, View};
use anyhow::{Result, bail};
use espcrypt_shared::passkey::Credential;
use espcrypt_shared::passwords::Account;

pub enum Backend {
    App(App),
    Direct(Direct),
}

use Backend as B;

/// The same for both.
macro_rules! both {
    ($me:expr, $b:ident => $what:expr) => {
        match $me {
            B::App($b) => $what,
            B::Direct($b) => $what,
        }
    };
}

impl Backend {
    pub async fn pick(s: Settings) -> Backend {
        // Safari has no USB, also not to pair for Wi-Fi.
        if api::safari() || s.mode == "manager" {
            return B::App(App::default());
        }
        if s.mode != "direct" {
            let app = App::default();
            if app.installed().await {
                return B::App(app);
            }
        }
        B::Direct(Direct::new(s))
    }

    /// The app is there and listens.
    pub fn alive(&self) -> bool {
        matches!(self, B::App(a) if a.alive())
    }

    pub fn same_kind(&self, o: &Backend) -> bool {
        matches!((self, o), (B::App(_), B::App(_)) | (B::Direct(_), B::Direct(_)))
    }

    pub fn close(&self) {
        both!(self, b => b.close())
    }

    pub async fn state(&self) -> State {
        both!(self, b => b.state().await)
    }

    pub async fn unlock(&self, pin: &str, board: &str) -> Result<()> {
        match self {
            B::App(a) => a.unlock(pin, board).await,
            B::Direct(d) => d.unlock(pin).await,
        }
    }

    pub async fn lock(&self) -> Result<()> {
        match self {
            B::App(a) => a.lock().await,
            B::Direct(d) => {
                d.lock().await;
                Ok(())
            }
        }
    }

    fn app(&self, or: &str) -> Result<&App> {
        match self {
            B::App(a) => Ok(a),
            B::Direct(_) => bail!("{or}"),
        }
    }

    pub async fn approve(&self) -> Result<()> {
        self.app("Unlock it with the passphrase")?.approve().await
    }

    pub async fn choose(&self, board: &str) -> Result<()> {
        self.app("The espcrypt app is not used")?.choose(board).await
    }

    pub async fn show(&self) -> Result<()> {
        self.app("The espcrypt app is not used")?.show().await
    }

    pub async fn list(&self) -> Result<Vec<View>> {
        both!(self, b => b.list().await)
    }

    pub async fn reveal(&self, id: i64) -> Result<Account> {
        both!(self, b => b.reveal(id).await)
    }

    pub async fn code(&self, id: i64) -> Result<Code> {
        both!(self, b => b.code(id).await)
    }

    /// Every code at once: they are in the list.
    pub async fn codes(&self) -> Result<Vec<Code>> {
        let all = self.list().await?;
        Ok(all.into_iter().filter(|a| a.has_totp).map(|a| Code { id: a.id, code: a.code, remaining: a.remaining, period: a.period }).collect())
    }

    /// Whether the app did it.
    pub async fn copy(&self, id: i64, field: &str) -> Result<bool> {
        match self {
            B::App(a) => a.copy(id, field).await,
            B::Direct(_) => Ok(false),
        }
    }

    pub async fn save(&self, a: Account) -> Result<i64> {
        both!(self, b => b.save(a).await)
    }

    pub async fn remove(&self, id: i64) -> Result<()> {
        both!(self, b => b.remove(id).await)
    }

    pub async fn passkeys(&self) -> Result<Vec<Credential>> {
        both!(self, b => b.passkeys().await)
    }

    pub async fn passkey_count(&self, site: &str, ids: &[String]) -> Result<usize> {
        match self {
            B::App(a) => a.passkey_count(site, ids).await,
            B::Direct(d) => Ok(d.passkeys().await?.iter().filter(|c| c.rp_id == site && (ids.is_empty() || ids.contains(&c.id))).count()),
        }
    }

    pub async fn passkey(&self, site: &str, question: &[u8]) -> Result<Vec<u8>> {
        match self {
            B::App(a) => a.passkey(site, question).await,
            B::Direct(d) => d.passkey(question).await,
        }
    }

    pub async fn random(&self, size: usize) -> Result<Vec<u8>> {
        both!(self, b => b.random(size).await)
    }
}
