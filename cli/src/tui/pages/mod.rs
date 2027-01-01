//! The pages, and what they share.

mod backup;
mod boards;
mod firmware;
mod home;
mod items;
mod keys;
mod led;
mod logins;
mod mirror;
mod passkeys;
mod remote;
mod settings;
mod vaults;
mod wireless;

use super::input::{Field, Form};
use super::snap::{Board, short};
use super::style::dim;
use super::{Model, Row};
use anyhow::Result;
use espcrypt_core::app::App;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Page {
    Home,
    Vaults,
    Servers,
    Machines,
    Logins,
    Codes,
    Static,
    Ssh,
    Keys,
    Keyfiles,
    Passkeys,
    Boards,
    Wireless,
    Mirror,
    Backup,
    Led,
    Firmware,
    Settings,
    Activity,
}

pub struct About {
    pub page: Page,
    pub icon: &'static str,
    pub name: &'static str,
    pub intro: &'static str,
}

const fn about(page: Page, icon: &'static str, name: &'static str, intro: &'static str) -> About {
    About { page, icon, name, intro }
}

/// In the order of the menu, and of Page.
pub const PAGES: [About; 19] = [
    about(Page::Home, "◆", "Home", "Status at a glance and the next steps."),
    about(
        Page::Vaults,
        "■",
        "Vaults",
        "VeraCrypt vaults whose keyfile lives on a board. enter open · c close · C close all · r rename · p password · k new keyfile · e expand · t to the new version · d remove from list · i details · s show file · n new · o open file",
    ),
    about(
        Page::Servers,
        "▤",
        "Servers",
        "Your own Linux servers, over SSH. enter vaults · t test · f files · g get · p put · o open a vault · v new vault · e rename · a address · x remove · n new",
    ),
    about(
        Page::Machines,
        "▣",
        "Machines",
        "Virtual machines on encrypted drives. enter start/stop · i settings · e change · h ssh command · S start with SSH · v use a vault · m move to a server · d install again · x delete · n new · o open file",
    ),
    about(
        Page::Logins,
        "*",
        "Passwords",
        "Your logins on the unlocked boards. enter copy password · c copy code · u copy username · i show · s show with secrets · e edit · x delete · n new · m import · k check",
    ),
    about(
        Page::Codes,
        "#",
        "Codes",
        "2FA codes and passwords; espcrypt on an ESP32-S3 types them when you press BOOT. enter copy · e edit · x delete · t add 2FA · a add password · m import 2FA file",
    ),
    about(Page::Static, "¤", "Static keys", "API keys, licence keys and other text on the unlocked boards. enter copy · i show · r rename · x delete · n new"),
    about(
        Page::Ssh,
        "▲",
        "SSH keys",
        "Keys that never leave the board. enter show · c copy · a add to a server · r rename · x delete · n new. The agent lets ssh use them.",
    ),
    about(
        Page::Keys,
        "§",
        "Keys & certs",
        "Keys for certificates, signing and PGP. enter public key · c certificate · g CSR · f self-signed certificate · s sign a file · w sign a program · h use for SSH · a add to a server · r rename · x delete · n new",
    ),
    about(Page::Keyfiles, "◇", "Keyfiles", "VeraCrypt keyfiles on the unlocked boards. r rename · e export · x delete · n new · m import file"),
    about(
        Page::Passkeys,
        "✦",
        "Passkeys",
        "Passkeys (FIDO2) on your security keys. p PIN · t BOOT press on/off · w blink · R erase all · x delete passkey",
    ),
    about(
        Page::Boards,
        "●",
        "Boards",
        "espvaults on USB, and paired boards over the air. enter unlock/lock · i details · p change passphrase · o passphrase on/off · b BOOT before dangerous steps on/off · h health · u update firmware (USB) · R search the air again",
    ),
    about(
        Page::Wireless,
        "≈",
        "Wireless",
        "Vaults and SSH without a cable. enter read settings · m mode (off, Wi-Fi, Bluetooth) · p pair (USB) · x unpair or remove a computer · N new name",
    ),
    about(
        Page::Mirror,
        "⇄",
        "Mirror",
        "Two boards that hold the same data. While this window is open and the app is not, they are kept the same by themselves.",
    ),
    about(Page::Backup, "↺", "Backup", "Save a board to a file, or put a backup back: all of it, or the entries you choose."),
    about(Page::Led, "○", "LED", "How bright the LED is in each state. + and - change it · enter type a percentage"),
    about(
        Page::Firmware,
        "↯",
        "Firmware",
        "Install the signed espcrypt firmware over USB (new board, or reinstall keeping the data). i reads the chip. Updates for a running board: Boards, u.",
    ),
    about(Page::Settings, "⚙", "Settings", "Updates, and the espcrypt app's settings (quit the app first: it writes its own back)."),
    about(Page::Activity, "≡", "Activity", "What happened in this session."),
];

impl Model {
    pub fn rows(&self) -> Vec<Row> {
        self.rows_of(self.page)
    }

    pub fn rows_of(&self, page: Page) -> Vec<Row> {
        match page {
            Page::Home => self.home_rows(),
            Page::Vaults => self.vault_rows(),
            Page::Servers => self.server_rows(),
            Page::Machines => self.machine_rows(),
            Page::Logins => self.login_rows(),
            Page::Codes => self.code_rows(),
            Page::Static => self.static_rows(),
            Page::Ssh => self.ssh_rows(),
            Page::Keys => self.key_rows(),
            Page::Keyfiles => self.keyfile_rows(),
            Page::Passkeys => self.passkey_rows(),
            Page::Boards => self.board_rows(),
            Page::Wireless => self.wireless_rows(),
            Page::Mirror => self.mirror_rows(),
            Page::Backup => self.backup_rows(),
            Page::Led => self.led_rows(),
            Page::Firmware => self.firmware_rows(),
            Page::Settings => self.settings_rows(),
            Page::Activity => vec![],
        }
    }

    /// The letters of a page itself, on any row.
    pub fn page_key(&self, key: char) -> Option<super::Act> {
        let f: fn(&mut Model) = match (self.page, key) {
            (Page::Vaults, 'n') => Model::new_vault,
            (Page::Vaults, 'o') => Model::open_vault_file,
            (Page::Vaults, 'C') => Model::close_all,
            (Page::Servers, 'n') => Model::add_server,
            (Page::Machines, 'n') => Model::new_machine,
            (Page::Machines, 'o') => Model::open_machine,
            (Page::Logins, 'n') => Model::new_login,
            (Page::Logins, 'm') => Model::import_logins,
            (Page::Logins, 'k') => |m| m.check_logins(false),
            (Page::Codes, 'a') => Model::add_password,
            (Page::Codes, 't') => Model::add_code,
            (Page::Codes, 'm') => Model::import_codes,
            (Page::Static, 'n') => Model::new_static_key,
            (Page::Ssh, 'n') => Model::new_ssh_key,
            (Page::Keys, 'n') => Model::new_key,
            (Page::Keyfiles, 'n') => Model::new_keyfile,
            (Page::Keyfiles, 'm') => Model::import_keyfile,
            _ => return None,
        };
        Some(std::rc::Rc::new(f))
    }

    /// A row that says there is nothing here.
    fn nothing(&self, what: &str, detail: &str) -> Row {
        let detail = if self.snap.unlocked().is_empty() { "unlock a board first" } else { detail };
        Row::new(what, detail).styled(dim())
    }

    /// Goes on with a board that is unlocked, and first asks to unlock one.
    fn need_unlocked(&mut self, next: impl FnOnce(&mut Model) + 'static) {
        if !self.snap.unlocked().is_empty() {
            return next(self);
        }
        match self.snap.boards.first().map(|b| b.id.clone()) {
            Some(id) => self.unlock_board(&id, next),
            None => self.fail("Connect an espvault first"),
        }
    }

    /// Goes on with one of these boards, and asks which when there are more.
    fn pick_board(&mut self, boards: Vec<Board>, none: &str, next: impl FnOnce(&mut Model, &str) + 'static) {
        match &boards[..] {
            [] => self.fail(none),
            [b] => next(self, &b.id),
            _ => self.open(Form::new("Which board?", vec![board_field(&boards)], move |m, v| next(m, &board_named(&boards, &v[0])))),
        }
    }

    /// A form about an unlocked board, which it asks for when there are more.
    /// The first line of the form is what is busy too.
    fn on_a_board(
        &mut self,
        title: &'static str,
        note: impl Into<String>,
        mut fields: Vec<Field>,
        run: impl FnOnce(&Arc<App>, &str, &[String]) -> Result<String> + Send + 'static,
    ) {
        let note = note.into();
        self.need_unlocked(move |m| {
            let boards = m.snap.unlocked();
            if boards.len() > 1 {
                fields.push(board_field(&boards));
            }
            let submit = move |m: &mut Model, v: Vec<String>| {
                let one = boards.first().map(|b| b.id.clone()).unwrap_or_default();
                let id = if boards.len() > 1 { board_named(&boards, &v[v.len() - 1]) } else { one };
                m.run(format!("{title}…"), move |a| run(a, &id, &v));
            };
            m.open(Form::new(title, fields, submit).note(note));
        });
    }

    /// The start of a command about one board, when there are more.
    fn board_flag(&self, id: &str) -> String {
        if self.snap.boards.len() > 1 { format!("--board {} ", serial(id)) } else { String::new() }
    }
}

fn serial(id: &str) -> &str {
    id.split_once(':').map_or(id, |x| x.1)
}

fn board_field(boards: &[Board]) -> Field {
    Field::choice("Board", boards.iter().map(|b| short(&b.id)))
}

fn board_named(boards: &[Board], name: &str) -> String {
    boards.iter().find(|b| short(&b.id) == name).map(|b| b.id.clone()).unwrap_or_default()
}

/// The app with this board as the chosen one, which most of it works on.
fn at<'a>(app: &'a Arc<App>, id: &str) -> Result<&'a Arc<App>> {
    app.choose(id)?;
    Ok(app)
}

fn number(s: &str) -> i64 {
    s.trim().parse().unwrap_or(0)
}

/// The first of two texts that is not empty.
fn or<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.is_empty() { b } else { a }
}
