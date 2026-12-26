//! What a sheet has to know.

use crate::desk::Desk;
use crate::kit::Foot;
use egui::Ui;

/// What files are for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Handed {
    Dropped,
    Encrypt,
    Decrypt,
}

pub trait Pane: Send {
    fn title(&self) -> String;

    fn body(&mut self, ui: &mut Ui, d: &Desk);

    /// The buttons at the bottom.
    fn foot(&mut self, _: &mut Foot, _: &Desk) {}

    fn has_foot(&self) -> bool {
        true
    }

    /// Enter was pressed.
    fn enter(&mut self, _: &Desk) {}

    /// Not while something goes on that cannot be left.
    fn can_close(&self) -> bool {
        true
    }

    fn closed(&mut self, _: &Desk) {}

    /// It shows a password or another secret.
    fn private(&self) -> bool {
        false
    }

    /// Files were dropped on it, or handed in from outside. Gives them back
    /// when it does not take them.
    fn files(&mut self, _: &Desk, _: Handed, paths: Vec<String>) -> Option<Vec<String>> {
        Some(paths)
    }
}
