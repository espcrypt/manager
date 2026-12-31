//! The languages of the page. The texts are those of the app; what only the page
//! says is in a file of its own.

use crate::firmware::get;
use anyhow::{Context, Result};
use espcrypt_shared::i18n;

pub use i18n::LANGUAGES;

/// Goes over to a language, with its texts from that folder of the site.
pub async fn load(language: &str, folder: &str) -> Result<()> {
    let at = LANGUAGES.iter().position(|(l, _)| *l == language).context("no such language")?;
    if at > 0 {
        let (screen, app) = futures_util::future::join(
            get(&format!("{folder}/screen.{language}.json")),
            get(&format!("{folder}/app.{language}.json")),
        )
        .await;
        i18n::put(at, i18n::Texts::new(serde_json::from_slice(&app?)?, serde_json::from_slice(&screen?)?));
    }
    i18n::set(at);
    Ok(())
}
