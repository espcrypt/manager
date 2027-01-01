//! New vaults, and what changes one.

use crate::desk::{Desk, Flag, Res};
use crate::flows::vaults::{At, sure_of};
use crate::flows::{folder_of, name_of, server_title};
use crate::pages::servers::card_board;
use crate::kit::*;
use crate::pane::Pane;
use anyhow::anyhow;
use egui::Ui;
use espcrypt_core::machine::{self, free_gb};
use espcrypt_core::app::{App, CardView};
use espcrypt_core::server::{CARD_SIZES, DriveView, View as Server, card_of};
use espcrypt_core::vault::{self, CreateRequest, Form, KeyfileChoice, View};
use espcrypt_core::{t, time, util, veracrypt};
use parking_lot::Mutex;
use std::sync::Arc;
use zeroize::Zeroizing;

const GB: i64 = 1 << 30;

fn vault_password(ui: &mut Ui, text: &mut String) {
    field(ui, t!("Password of this vault"), |ui| {
        password(text).show(ui);
    });
}

// ---- a new one

pub struct NewVault {
    name: String,
    today: String,
    size: i64,
    gb: i64,
    use_password: bool,
    password: String,
    again: String,
    keyfile: usize,
    server: String,
    path: Arc<Mutex<String>>,
    more: bool,
    encryption: String,
    hash: String,
    filesystem: String,
    pim: String,
    full: bool,
    one_file: bool,
    servers: Res<Vec<Server>>,
    cards: Res<Vec<CardView>>,
    free: Res<Option<i64>>,
    busy: Flag,
}

impl NewVault {
    pub fn new(server: &str) -> NewVault {
        NewVault {
            name: String::new(),
            today: t!("Vault {0}", time::date(util::unix_now())),
            size: 1024,
            gb: 50,
            use_password: false,
            password: String::new(),
            again: String::new(),
            keyfile: 64,
            server: server.into(),
            path: Arc::default(),
            more: false,
            encryption: "AES".into(),
            hash: "sha512".into(),
            filesystem: "exFAT".into(),
            pim: String::new(),
            full: false,
            one_file: false,
            servers: Res::default(),
            cards: Res::default(),
            free: Res::default(),
            busy: Flag::default(),
        }
    }

    /// The SD card that was chosen, instead of a server.
    fn on_card(&self) -> bool {
        card_of(&self.server).is_some()
    }

    fn title(&self) -> &str {
        Some(self.name.trim()).filter(|n| !n.is_empty()).unwrap_or(&self.today)
    }

    fn mb(&self) -> i64 {
        if self.size == 0 { self.gb * 1024 } else { self.size }
    }

    fn good(&self) -> bool {
        !self.use_password || !self.password.is_empty()
    }

    fn save(&self, d: &Desk) {
        if !self.good() {
            return;
        }
        if self.use_password && self.password != self.again {
            return d.failed(&anyhow!("The passwords do not match"));
        }
        let r = CreateRequest {
            name: self.title().into(),
            path: if self.on_card() { format!("{}:/{}{}", self.server, vault::safe_name(self.title()), vault::EXT) } else { self.path.lock().clone() },
            size_mb: self.mb(),
            password: Zeroizing::new(if self.use_password { self.password.clone() } else { String::new() }),
            encryption: self.encryption.clone(),
            hash: self.hash.clone(),
            filesystem: self.filesystem.clone(),
            pim: self.pim.parse().unwrap_or(0),
            full_format: self.full && !self.on_card(),
            one_file: self.one_file && self.server.is_empty(),
            keyfile_size: self.keyfile,
            ..Default::default()
        };
        let server = if self.on_card() { String::new() } else { self.server.clone() };
        self.busy.flow(d, move |d, sheet| {
            if !sure_of(d, &r.password, r.pim, &r.hash) {
                return;
            }
            let there = Some(server.as_str()).filter(|s| !s.is_empty());
            let job = if there.is_some() { "MakeServerVault" } else { "MakeVault" };
            if d.open_and(job, t!("Unlock your espvault to continue."), |a| a.create_vault(there, r.clone())).is_some() {
                d.toast(&match there {
                    Some(_) => t!("Vault “{0}” is on the server. It is in your list, ready to open.", r.name),
                    None => t!("Vault “{0}” is ready and open", r.name),
                });
                if d.sheet_id() == sheet {
                    d.go("vaults");
                }
            }
            d.changed();
        });
    }
}

fn pick(ui: &mut Ui, name: &str, now: &mut String, all: &[&str]) {
    field(ui, name, |ui| {
        let all: Vec<_> = all.iter().map(|s| (s.to_string(), s.to_string())).collect();
        select(ui, now, &all);
    });
}

impl Pane for NewVault {
    fn title(&self) -> String {
        t!("New vault").into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let busy = self.busy.on();
        if busy {
            ui.disable();
        }
        field(ui, t!("Name"), |ui| {
            input(&mut self.name).hint(&self.today).show(ui);
        });
        // A card behind an espvault is slow, so what is on it is small.
        let small = self.on_card();
        if small != CARD_SIZES.contains(&self.size) {
            self.size = if small { CARD_SIZES[1] } else { 1024 };
        }
        field(ui, t!("Size"), |ui| {
            if small {
                seg(ui, &mut self.size, &CARD_SIZES.map(|mb| (mb, format!("{mb} MB"))));
            } else {
                seg(ui, &mut self.size, &[(100, "100 MB".into()), (1024, "1 GB".into()), (5120, "5 GB".into()), (20480, "20 GB".into()), (0, t!("Custom").into())]);
            }
        });
        if self.size == 0 {
            let (server, folder) = (self.server.clone(), folder_of(&self.path.lock()).to_string());
            let free = self.free.see(d, (server.clone(), folder.clone()), 0, move |a| {
                if server.is_empty() {
                    let folder = if folder.is_empty() { vault::default_dir().to_string_lossy().into_owned() } else { folder };
                    return Ok(free_gb(&folder));
                }
                let s = a.check_server(&server)?;
                Ok((s.health.total > 0).then_some(s.health.free / GB))
            });
            // The slider ends where the disk is full, when that is known.
            let free = free.data.and_then(|f| *f);
            size_slider(ui, &mut self.gb, 1, free.map_or(4096, |f| (f - 1).max(1)), t!("Custom size"));
            if let Some(f) = free {
                let f = bytes(f * GB);
                hint(if self.server.is_empty() { t!("{0} is free here.", f) } else { t!("{0} is free on this server.", f) }).show(ui);
            }
        }
        check(ui, &mut self.use_password, t!("Also require a password"));
        if self.use_password {
            password(&mut self.password).hint(t!("Password")).show(ui);
            password(&mut self.again).hint(t!("Repeat password")).show(ui);
        }
        key_length(ui, &mut self.keyfile);
        let mut all = vec![(String::new(), t!("This computer").to_string())];
        if let Some(l) = self.servers.see(d, 0, 0, |a| a.servers.list()).data {
            all.extend(l.iter().map(|s| (s.id.clone(), server_title(s))));
        }
        if let Some(l) = self.cards.see(d, d.see(|s| s.serial()), 0, |a| Ok(a.cards())).data {
            all.extend(l.iter().filter(|c| c.error.is_empty()).map(|c| (c.place.clone(), t!("SD card in {0}", card_board(d, c)))));
        }
        if all.len() > 1 {
            field(ui, t!("Keep it on"), |ui| {
                select(ui, &mut self.server, &all);
            });
            if self.on_card() {
                hint(t!("It stays on the SD card and opens through the espvault, on one computer at a time. That is slow, so it is small and for a few documents: making it takes half a minute to a few minutes, and saving 1 MB 15 seconds to a minute.")).show(ui);
            } else if !self.server.is_empty() {
                hint(t!("It stays on the server and opens live as a drive, on one computer at a time; others see who has it.")).show(ui);
            }
        }
        if self.server.is_empty() {
            ui.horizontal(|ui| {
                let b = button(t!("Change…")).small();
                let wide = ui.available_width() - b.size(ui).x - 8.0;
                let path = self.path.lock().clone();
                let path = if path.is_empty() { format!("Documents/Vaults/{}{}", vault::safe_name(self.title()), vault::EXT) } else { path };
                let (rect, _) = ui.allocate_exact_size(egui::vec2(wide, 28.0), egui::Sense::hover());
                hint(path).one().paint(ui, rect);
                ui.add_space(8.0);
                if b.show(ui) {
                    let (name, path) = (self.title().to_string(), self.path.clone());
                    d.flow(move |d| {
                        if let Some(p) = d.run("", |a| a.choose_vault_file(&name)) {
                            *path.lock() = p;
                        }
                    });
                }
            });
        }
        disclosure(ui, &mut self.more, t!("Advanced options"));
        if self.more {
            halves(ui, |[a, b]| {
                pick(a, t!("Encryption"), &mut self.encryption, &veracrypt::ENCRYPTIONS);
                pick(b, t!("Hash"), &mut self.hash, &veracrypt::HASHES);
            });
            halves(ui, |[a, b]| {
                pick(a, t!("File system"), &mut self.filesystem, veracrypt::FILESYSTEMS);
                field(b, t!("PIM (0 = default)"), |ui| {
                    input(&mut self.pim).hint("0").limit(7).show(ui);
                });
            });
            self.pim.retain(|c| c.is_ascii_digit());
            if self.pim.parse().is_ok_and(|p: i64| p > veracrypt::usual_pim(&self.hash)) {
                hint(t!("This PIM is larger than usual, so the vault opens much slower.")).show(ui);
            }
            if !self.on_card() {
                check(ui, &mut self.full, t!("Full format (slower)"));
            }
            if self.server.is_empty() {
                check(ui, &mut self.one_file, t!("One file, for VeraCrypt"));
                hint(t!("Otherwise the vault is a folder with an index and its parts: then saving on espcrypt.org only writes what changed. VeraCrypt does not open that.")).show(ui);
            }
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let busy = self.busy.on();
        if f.show(button(if busy { t!("Run in background") } else { t!("Cancel") })) {
            self.closed(d);
            d.close_sheet();
        }
        if f.main(if busy { t!("Creating…") } else { t!("Create vault") }, self.good(), busy) {
            self.save(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        self.save(d);
    }

    fn closed(&mut self, d: &Desk) {
        if self.busy.on() {
            d.toast(&t!("Still creating “{0}”. You get a message when it is done.", self.title()));
        }
    }
}

// ---- larger

pub struct Expand {
    v: View,
    least: i64,
    gb: i64,
    password: String,
    free: Res<Option<i64>>,
    busy: Flag,
}

impl Expand {
    pub fn new(v: &View) -> Expand {
        let least = v.size / GB + 1;
        let twice = (v.size * 2 + GB - 1) / GB;
        Expand { v: v.clone(), least, gb: twice.max(least), password: String::new(), free: Res::default(), busy: Flag::default() }
    }

    /// How large it can be. The unknown free space of some drives is found out
    /// while making the vault.
    fn most(&self) -> Option<i64> {
        self.free.now().map(|f| f.map_or(2048.max(self.least * 4), |f| f - 1))
    }

    fn good(&self) -> bool {
        self.most().is_some_and(|m| m >= self.least) && (!self.v.has_password || !self.password.is_empty())
    }

    fn save(&self, d: &Desk) {
        if !self.good() {
            return;
        }
        let (id, name, password, gb) = (self.v.id.clone(), self.v.name.clone(), Zeroizing::new(self.password.clone()), self.gb);
        self.busy.flow(d, move |d, sheet| {
            let _busy = d.busy(&id);
            if d.open_and("LargerVault", &t!("Unlock your espvault to make {0} larger.", name), |a| a.expand_vault(&id, &password, gb * 1024)).is_some() {
                d.toast(&t!("{0} is {1} now", name, bytes(gb * GB)));
            }
            d.close(sheet);
            d.changed();
        });
    }
}

impl Pane for Expand {
    fn title(&self) -> String {
        t!("Expand {0}", self.v.name)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        words(t!("It is {0} now. Your files, keyfile and password stay the same.", bytes(self.v.size))).show(ui);
        let folder = folder_of(&self.v.path).to_string();
        self.free.see(d, 0, 0, move |_| Ok(free_gb(&folder)));
        let Some(most) = self.most() else { return busy(ui, t!("Looking how much space is free…"), 0) };
        if most < self.least {
            return note(ui, Tone::Warn, t!("There is not enough free space here. A larger vault is first made next to this one, so there has to be room for both."));
        }
        if self.busy.on() {
            ui.disable();
        }
        size_slider(ui, &mut self.gb, self.least, most, t!("New size"));
        if self.v.has_password {
            vault_password(ui, &mut self.password);
        }
        hint(t!("A larger vault is made next to this one, every file is copied and compared, and only then it replaces the old one. A large vault takes a while. The recycle bin inside the vault is not copied.")).show(ui);
        note(ui, Tone::Warn, t!("Did you make a hidden volume in this vault with VeraCrypt itself? Then do not expand it: a hidden volume cannot be seen, and is lost."));
        if self.v.mounted {
            hint(t!("The vault is open. It locks while this runs and opens again afterwards, so save and close the files in it first.")).show(ui);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let busy = self.busy.on();
        if f.show(button(if busy { t!("Run in background") } else { t!("Cancel") })) {
            self.closed(d);
            d.close_sheet();
        }
        if f.main(if busy { t!("Expanding…") } else { t!("Expand vault") }, self.good(), busy) {
            self.save(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        self.save(d);
    }

    fn closed(&mut self, d: &Desk) {
        if self.busy.on() {
            d.toast(&t!("Still making {0} larger. You get a message when it is done.", self.v.name));
        }
    }
}

// ---- another keyfile

pub struct Rekey {
    server: String,
    id: String,
    name: String,
    has_password: bool,
    mounted: bool,
    size: usize,
    password: String,
    busy: Flag,
}

impl Rekey {
    pub fn new(v: &View) -> Rekey {
        Rekey::of("", &v.id, &v.name, v.has_password, v.mounted)
    }

    pub fn on_server(s: &At, c: &DriveView) -> Rekey {
        Rekey::of(&s.id, &c.item.id, &c.item.name, c.has_password, c.mounted)
    }

    fn of(server: &str, id: &str, name: &str, has_password: bool, mounted: bool) -> Rekey {
        Rekey { server: server.into(), id: id.into(), name: name.into(), has_password, mounted, size: 64, password: String::new(), busy: Flag::default() }
    }

    fn good(&self) -> bool {
        !self.has_password || !self.password.is_empty()
    }

    fn save(&self, d: &Desk) {
        if !self.good() {
            return;
        }
        let (server, id, name, password, size) = (self.server.clone(), self.id.clone(), self.name.clone(), Zeroizing::new(self.password.clone()), self.size);
        self.busy.flow(d, move |d, sheet| {
            let left = d.open_and("KeyfileVault", &t!("Unlock your espvault to give {0} a new keyfile.", name), |a| {
                if server.is_empty() { a.new_vault_keyfile(&id, &password, size) } else { a.new_server_vault_keyfile(&server, &id, &password, size) }
            });
            d.changed();
            let Some(left) = left else { return };
            d.toast(&match left.filter(|l| !l.is_empty()) {
                Some(l) => t!("{0} has a new keyfile; {1}", name, l),
                None => t!("{0} has a new keyfile, the old one is deleted", name),
            });
            d.close(sheet);
        });
    }
}

impl Pane for Rekey {
    fn title(&self) -> String {
        t!("New keyfile for {0}", self.name)
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        if self.busy.on() {
            ui.disable();
        }
        words(t!("Your espvault makes a new keyfile, the vault starts using it and the old one is deleted. Your files stay as they are.")).show(ui);
        key_length(ui, &mut self.size);
        if self.has_password {
            vault_password(ui, &mut self.password);
        }
        note(ui, Tone::Warn, if self.server.is_empty() {
            t!("A copy of the vault file that you made yourself no longer opens afterwards: it needs the old keyfile.")
        } else {
            t!("A copy of this vault that you or your server made earlier no longer opens afterwards: it needs the old keyfile.")
        });
        if self.mounted {
            hint(t!("The vault is open. It locks for a moment and opens again, so save and close the files in it first.")).show(ui);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(t!("Make new keyfile"), self.good(), self.busy.on()) {
            self.save(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        self.save(d);
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

// ---- another key

/// For a vault that a faulty version of espcrypt made.
pub struct Safer {
    server: String,
    id: String,
    name: String,
    size: i64,
    has_password: bool,
    mounted: bool,
    password: String,
    busy: Flag,
}

impl Safer {
    pub fn new(v: &View) -> Safer {
        Safer { server: String::new(), id: v.id.clone(), name: v.name.clone(), size: v.size, has_password: v.has_password, mounted: v.mounted, password: String::new(), busy: Flag::default() }
    }

    pub fn on_server(s: &At, c: &DriveView) -> Safer {
        let i = &c.item;
        Safer { server: s.id.clone(), id: i.id.clone(), name: i.name.clone(), size: i.size, has_password: c.has_password, mounted: c.mounted, password: String::new(), busy: Flag::default() }
    }

    fn good(&self) -> bool {
        !self.has_password || !self.password.is_empty()
    }

    fn save(&self, d: &Desk) {
        if !self.good() {
            return;
        }
        let (server, id, name, password) = (self.server.clone(), self.id.clone(), self.name.clone(), Zeroizing::new(self.password.clone()));
        self.busy.flow(d, move |d, sheet| {
            let _busy = d.busy(&id);
            let done = d.open_and("SaferVault", &t!("Unlock your espvault to make {0} safe.", name), |a| {
                if server.is_empty() { a.renew_vault(&id, &password) } else { a.renew_server_vault(&server, &id, &password) }
            });
            if done.is_some() {
                d.toast(&t!("{0} is safe now", name));
                d.close(sheet);
            }
            d.changed();
        });
    }
}

impl Pane for Safer {
    fn title(&self) -> String {
        t!("Make {0} safe", self.name)
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        if self.busy.on() {
            ui.disable();
        }
        words(t!("An older version of espcrypt left the key of this vault readable in its file. The vault now gets a new key. Your files, keyfile and password stay the same.")).show(ui);
        if self.has_password {
            vault_password(ui, &mut self.password);
        }
        hint(if self.server.is_empty() {
            t!("All {0} of it is written again next to the old one and checked, and only then it replaces the old one. A large vault takes a while.", bytes(self.size))
        } else {
            t!("All {0} of it comes to this computer and goes back, encrypted all the time. It is checked, and only then it replaces the old one. Over a slow connection that takes long.", bytes(self.size))
        }).show(ui);
        note(ui, Tone::Warn, t!("Copies from before, such as backups, still open with the old key. Delete those yourself."));
        note(ui, Tone::Warn, t!("Did you make a hidden volume in this vault with VeraCrypt itself? Then do not do this: a hidden volume cannot be seen, and is lost."));
        if self.mounted {
            hint(t!("The vault is open. It locks while this runs and opens again afterwards, so save and close the files in it first.")).show(ui);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let busy = self.busy.on();
        if f.show(button(if busy { t!("Run in background") } else { t!("Cancel") })) {
            self.closed(d);
            d.close_sheet();
        }
        if f.main(if busy { t!("Making it safe…") } else { t!("Make safe") }, self.good(), busy) {
            self.save(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        self.save(d);
    }

    fn closed(&mut self, d: &Desk) {
        if self.busy.on() {
            d.toast(&t!("Still making {0} safe. You get a message when it is done.", self.name));
        }
    }
}

// ---- the new version

/// Makes a vault of the new version of an old one, or one file of a vault.
pub struct Transfer {
    v: View,
    folder: bool,
    password: String,
    /// That is known, as somebody just opened the vault with it.
    known: bool,
    /// Nobody asked for this, so it can also be not asked again.
    offered: bool,
    never: bool,
    busy: Flag,
}

impl Transfer {
    pub fn new(v: &View) -> Transfer {
        Transfer { v: v.clone(), folder: true, password: String::new(), known: false, offered: false, never: false, busy: Flag::default() }
    }

    pub fn to_file(v: &View) -> Transfer {
        Transfer { folder: false, ..Transfer::new(v) }
    }

    /// For an old vault that was just opened.
    pub fn offer(v: &View, password: &str) -> Transfer {
        Transfer { password: password.into(), known: !password.is_empty(), offered: true, ..Transfer::new(v) }
    }

    /// Only to open it again afterwards.
    fn asks(&self) -> bool {
        self.v.mounted && self.v.has_password
    }

    /// Goes away without doing it.
    fn leave(&self, d: &Desk) {
        if self.never && !self.busy.on() {
            let id = self.v.id.clone();
            d.flow(move |d| {
                d.run("", |a| a.vaults.stays(&id));
                d.changed();
            });
        }
    }

    fn good(&self) -> bool {
        !self.asks() || !self.password.is_empty()
    }

    fn save(&self, d: &Desk) {
        if !self.good() {
            return;
        }
        let (id, name, password, folder) = (self.v.id.clone(), self.v.name.clone(), Zeroizing::new(self.password.clone()), self.folder);
        self.busy.flow(d, move |d, sheet| {
            let _busy = d.busy(&id);
            let work = |a: &App| if folder { a.transfer_vault(&id, &password) } else { a.vault_to_file(&id, &password) };
            if d.open_and("TransferVault", t!("Unlock your espvault to continue."), work).is_some() {
                d.toast(&if folder { t!("{0} is a vault of the new version now", name) } else { t!("{0} is one file now", name) });
                d.close(sheet);
            }
            d.changed();
        });
    }
}

impl Pane for Transfer {
    fn title(&self) -> String {
        if self.folder { t!("Transfer {0} to the new version", self.v.name) } else { t!("Make {0} one file", self.v.name) }
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        if self.busy.on() {
            ui.disable();
        }
        if self.offered {
            words(t!("{0} is open. It is a vault of the old version, which keeps working.", self.v.name)).show(ui);
        }
        words(if self.folder && self.v.form == Form::Text {
            t!("This vault is in parts already, as app 0.0.181 made it. In the new version it is a folder with the name of the vault and an index in it. The encryption, your files, keyfile and password stay the same.")
        } else if self.folder {
            t!("A vault of the new version is a folder with an index and its parts. Then saving on espcrypt.org only writes what changed, and no longer the whole vault. The encryption, your files, keyfile and password stay the same.")
        } else {
            t!("The parts become one .hc32 file, which VeraCrypt opens too. Your files, keyfile and password stay the same.")
        })
        .show(ui);
        if self.folder {
            hint(t!("Keep the folder together. VeraCrypt and versions of espcrypt before 0.0.182 do not open it; you can make it one file again at any time.")).show(ui);
        }
        if self.asks() && !self.known {
            vault_password(ui, &mut self.password);
        }
        hint(t!("All {0} of it is written again next to the old one and checked, and only then it replaces the old one. A large vault takes a while.", bytes(self.v.size))).show(ui);
        if self.v.mounted {
            hint(t!("The vault is open. It locks while this runs and opens again afterwards, so save and close the files in it first.")).show(ui);
        }
        if self.offered {
            check(ui, &mut self.never, t!("Do not ask again for this vault"));
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let busy = self.busy.on();
        let no = match (busy, self.offered) {
            (true, _) => t!("Run in background"),
            (false, true) => t!("Not now"),
            (false, false) => t!("Cancel"),
        };
        if f.show(button(no)) {
            self.closed(d);
            d.close_sheet();
        }
        let name = match (busy, self.folder) {
            (true, _) => t!("Writing the vault again…"),
            (false, true) => t!("Transfer to the new version"),
            (false, false) => t!("Make one file"),
        };
        if f.main(name, self.good(), busy) {
            self.save(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        self.save(d);
    }

    fn closed(&mut self, d: &Desk) {
        if self.busy.on() {
            d.toast(&t!("Still writing {0}. You get a message when it is done.", self.v.name));
        }
        self.leave(d);
    }
}

// ---- which keyfile

pub struct Chooser {
    path: String,
    password: Zeroizing<String>,
    machine: bool,
    choices: Vec<KeyfileChoice>,
    pick: i64,
}

impl Chooser {
    pub fn vault(path: &str, password: &str, choices: Vec<KeyfileChoice>) -> Chooser {
        let pick = choices.first().map_or(0, |c| c.id);
        Chooser { path: path.into(), password: Zeroizing::new(password.into()), machine: false, choices, pick }
    }

    pub fn machine(path: &str, choices: Vec<KeyfileChoice>) -> Chooser {
        Chooser { machine: true, ..Chooser::vault(path, "", choices) }
    }
}

impl Pane for Chooser {
    fn title(&self) -> String {
        t!("Which keyfile opens it?").into()
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        hint(name_of(&self.path)).show(ui);
        sheet_list(ui, "choices", 280.0, |g| {
            for c in &self.choices {
                g.item(|ui| {
                    radio(ui, &mut self.pick, c.id, &c.label);
                });
            }
        });
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.cancel() {
            d.close_sheet();
        }
        if f.main(if self.machine { t!("Open machine") } else { t!("Open vault") }, true, false) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        let (path, password, pick) = (self.path.clone(), self.password.clone(), Some(self.pick));
        let is_machine = self.machine || path.to_lowercase().ends_with(machine::EXT);
        d.close_sheet();
        d.flow(move |d| if is_machine { crate::flows::machines::open(d, &path, pick) } else { crate::flows::vaults::try_open(d, &path, &password, pick) });
    }
}
