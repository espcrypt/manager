//! The SD cards in espvaults with a screen.

use super::*;
use crate::board::{CardError, CardSpace};
use crate::server::{Fail, card_place};

/// A card on the pages.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CardView {
    /// For the pages with files.
    pub place: String,
    /// The board it is in.
    pub board: String,
    /// "USB", "Wi-Fi" or "Bluetooth".
    pub way: &'static str,
    pub space: CardSpace,
    /// Why it cannot be used, such as a card that is not FAT32.
    pub error: String,
    /// Nothing is wrong with it: there is no card, or the board is locked.
    pub calm: bool,
}

impl App {
    /// The card in the chosen board, when that has a screen: those are the ones
    /// with a place for one.
    pub fn cards(&self) -> Vec<CardView> {
        let all = self.active().into_iter().filter_map(|e| e.status(15).ok().filter(|s| s.screen).map(|s| (e, s)));
        all.map(|(e, s)| {
            let space = match s {
                s if !s.card => Err(CardError::Unknown.into()),
                s if !s.unlocked => Err(CardError::Locked.into()),
                _ => e.device.card_space(),
            };
            let mut c = CardView { place: card_place(&e.key()), board: e.id.clone(), way: e.way(), ..Default::default() };
            match space {
                Ok(space) => c.space = space,
                Err(x) => {
                    c.calm = matches!(x.downcast_ref(), Some(CardError::NoCard | CardError::Unknown | CardError::Locked));
                    c.error = match x.downcast_ref() {
                        Some(CardError::Locked) => "unlock this espvault to use its SD card".into(),
                        _ => crate::errors::text(&x),
                    };
                }
            }
            c
        })
        .collect()
    }

    /// How much is free on the card at a place.
    pub fn card_space(&self, place: &str) -> Result<CardSpace> {
        let serial = server::card_of(place).unwrap_or_default();
        let e = self.entries().into_iter().find(|e| e.key().eq_ignore_ascii_case(serial)).ok_or(Fail::NoBoard)?;
        e.device.card_space()
    }
}
