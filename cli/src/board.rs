//! The commands for a board itself: its passphrase, options, LED and health,
//! what was used on it, secure boot and erasing it.

use crate::common::*;
use crate::link::{close_vaults_of, lock_board, manager};
use crate::settings;
use crate::wireless::{self, pick, pick_usb, unlocked_board, wireless_boards};
use anyhow::{Result, bail};
use espcrypt_core::board::{HardenState, LedSettings, Status, Usage, has_led};
use espcrypt_core::passkey::Passkeys;
use espcrypt_core::proc::Ctx;
use espcrypt_core::{firmware, health as core_health, quick_unlock, slots, static_keys, vault};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub fn status(a: &[String], bs: &Boards) -> Result<()> {
    let sel = selection();
    let all = if sel.host.is_empty() && sel.board.is_empty() && arg(a, 0).is_empty() {
        let ws = wireless_boards(bs, "").unwrap_or_else(|e| {
            say!("Over the air: {e:#}");
            vec![]
        });
        bs.iter().cloned().chain(ws).collect()
    } else {
        vec![pick(bs, arg(a, 0))?]
    };
    if all.is_empty() {
        let busy = "The boards on USB are in use by the app, and no paired board answers over the air.";
        out!("{}", if usb_busy() { busy } else { "No espvault on USB, Wi-Fi or Bluetooth." });
        return Ok(());
    }
    let row = |b: &Arc<Board>| {
        let st = b.st();
        let state = match () {
            _ if !st.initialized => "no passphrase",
            _ if st.unlocked => "unlocked",
            _ => "locked",
        };
        let fw = firmware::display_name(firmware::of(&st));
        format!("{}\t{}\t{state}\t{}\t{fw} {}\t{}", st.device_id, st.chip, st.storage.text(), st.version, b.port)
    };
    table("BOARD\tCHIP\tSTATE\tSTORAGE\tFIRMWARE\tCONNECTION", &all.iter().map(row).collect::<Vec<_>>());
    Ok(())
}

// ---- What it is ----

/// How the board keeps its secrets.
fn chip_key_label(st: &Status) -> String {
    let Some(k) = &st.chip_key else { return "no (firmware before 0.1.52)".into() };
    let label = match k.state.as_str() {
        "absent" => "no",
        "on" => "yes, data sealed with the chip",
        "partial" => "partly: some data is not sealed yet",
        "fault" => "FAULT: sealed data is left alone",
        s => s,
    };
    if k.note.is_empty() { label.into() } else { format!("{label} ({})", k.note) }
}

fn uptime(secs: i64) -> String {
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    match (h, m) {
        (0, 0) => format!("{s}s"),
        (0, _) => format!("{m}m{s}s"),
        _ => format!("{h}h{m}m{s}s"),
    }
}

pub fn details(st: &Status, port: &str) -> String {
    let ssh = st.ssh || st.firmware == "espcrypt" || st.firmware == "vaultkey";
    let mut lines = vec![
        format!("Serial        {}", st.device_id),
        format!("Chip          {}", st.chip),
        format!("Connection    {port}"),
        format!("Firmware      {}", format!("{} {} {}", firmware::display_name(firmware::of(st)), st.version, st.built).trim()),
        format!("Unlocked      {}", yes_no(st.unlocked)),
        format!("Secure boot   {}", yes_no(st.secure_boot)),
        format!("Chip key      {}", chip_key_label(st)),
        format!("Flash enc.    {}", yes_no(st.flash_encrypted)),
        format!("Storage       {}", st.storage.text()),
        format!("Data rev      {}  {}", st.rev, st.container_hash),
        format!("Passkeys      {}", yes_no(st.passkey)),
        format!("SSH keys      {}", yes_no(ssh)),
        format!("Uptime        {}", uptime(st.uptime as i64)),
        format!("Reset reason  {}", st.reset_reason),
        format!("Free heap     {} bytes", st.heap_free),
        format!("Last unlock   {}", or(&st.kdf, "unknown")),
    ];
    if let Some(t) = st.temperature() {
        lines.push(format!("Chip temp.    {t} °C"));
    }
    if let Some(b) = &st.battery {
        lines.push(format!("Battery       {}%{}", b.percent, if b.cable { ", on the cable" } else { "" }));
    }
    if !st.last_crash.is_empty() {
        lines.push(format!("Last crash    {}", st.last_crash));
    }
    lines.join("\n")
}

pub fn info(a: &[String], bs: &Boards) -> Result<()> {
    let b = pick(bs, arg(a, 0))?;
    out!("{}", details(&b.st(), &b.port));
    Ok(())
}

// ---- Passphrase ----

pub fn check_passphrase(p: &str) -> Result<()> {
    if !(4..=64).contains(&p.len()) {
        bail!("a passphrase is 4 to 64 bytes");
    }
    Ok(())
}

pub fn ask_new_passphrase() -> Result<Zeroizing<String>> {
    let pin = new_secret("New passphrase (4 to 64 characters): ", "ESPCRYPT_NEW_PASSPHRASE")?;
    check_passphrase(&pin)?;
    Ok(pin)
}

/// Sets the passphrase of a new board.
pub fn set_up(b: &Board, pin: &str) -> Result<()> {
    let st = b.dev.status()?;
    if st.initialized {
        bail!("this espvault already has a passphrase; change it instead");
    }
    if !st.storage_ready {
        report("Preparing storage…", 0, 0);
        b.dev.initialize_storage()?;
    }
    report("Setting the passphrase…", 0, 0);
    b.dev.setup_pin(pin)
}

pub fn setup(a: &[String], bs: &Boards) -> Result<()> {
    let b = pick(bs, arg(a, 0))?;
    if b.st().initialized {
        bail!("{} already has a passphrase (espcrypt passphrase changes it)", b.label());
    }
    say!("There is no way to recover a passphrase: without it the data on the board is lost.");
    set_up(&b, &ask_new_passphrase()?)?;
    out!("{} is ready", b.label());
    Ok(())
}

pub fn passphrase_command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, a) = sub(a, "on off");
    let b = pick(bs, arg(a, 0))?;
    if !cmd.is_empty() {
        return switch_passphrase(&b, cmd == "on");
    }
    let st = b.st();
    if st.no_passphrase {
        bail!("{} works without a passphrase (espcrypt passphrase on sets one)", b.label());
    }
    if !st.initialized {
        bail!("this board has no passphrase yet: run `espcrypt setup`");
    }
    let old = passphrase(&format!("Current passphrase for {}: ", b.label()))?;
    b.dev.change_pin(&old, &ask_new_passphrase()?)?;
    quick_unlock::forget(&st.device_id);
    out!("Passphrase changed");
    Ok(())
}

/// The second passphrase, that has the board erase itself.
pub fn wipe_code(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, a) = sub(a, "on off");
    let b = pick(bs, arg(a, 0))?;
    ensure_unlocked(&b)?;
    let st = b.dev.status()?;
    if st.no_passphrase {
        bail!("{} works without a passphrase, so nobody types a wipe code either", b.label());
    }
    let Some(on) = st.wipe_code else {
        bail!("firmware {} cannot do this yet; update the firmware first", st.version);
    };
    match cmd {
        "" => {
            out!("The wipe code of {} is {}", b.label(), if on { "on" } else { "off" });
            say!("Set one with `espcrypt wipe-code on`. Who types it to unlock has the board erase itself.");
        }
        "off" if !on => out!("{} has no wipe code", b.label()),
        "off" => {
            let pin = passphrase(&format!("Current passphrase for {}: ", b.label()))?;
            b.dev.set_wipe_code(&pin, None)?;
            out!("{} has no wipe code any more", b.label());
        }
        _ => {
            say!("Who types this code to unlock {} has it erase itself: all of it is written over and gone for good.", b.label());
            let pin = passphrase(&format!("Current passphrase for {}: ", b.label()))?;
            let code = new_secret("Wipe code: ", "ESPCRYPT_WIPE_CODE")?;
            say!("Confirm on the board: {}", if st.screen { "say yes on its screen" } else { "press BOOT, then hold it for 2 seconds" });
            b.dev.set_wipe_code(&pin, Some(&code))?;
            out!("The wipe code of {} is on", b.label());
        }
    }
    Ok(())
}

fn options_ready(b: &Board) -> Result<()> {
    let st = b.st();
    if !st.board_options {
        bail!("firmware {} cannot do this yet (espcrypt update)", st.version);
    }
    if b.remote() {
        bail!("connect the board with USB for this");
    }
    Ok(())
}

fn boot_ask(b: &Board) -> &'static str {
    if b.st().screen { "Answer on the screen of the board…" } else { "Press BOOT on the board, then hold BOOT for 2 seconds…" }
}

fn switch_passphrase(b: &Board, on: bool) -> Result<()> {
    options_ready(b)?;
    let st = b.st();
    if on {
        if !st.no_passphrase {
            bail!("{} has a passphrase already", b.label());
        }
        let pin = ask_new_passphrase()?;
        say!("{}", boot_ask(b));
        b.dev.set_passphrase(true, "", &pin)?;
        out!("{} has a passphrase again", b.label());
        return Ok(());
    }
    if st.no_passphrase {
        bail!("{} has no passphrase already", b.label());
    }
    let pin = if st.initialized { passphrase(&format!("Current passphrase for {}: ", b.label()))? } else { Zeroizing::default() };
    say!("Without a passphrase, everybody who has the board can use what is on it.");
    say!("{}", boot_ask(b));
    b.dev.set_passphrase(false, &pin, "")?;
    quick_unlock::forget(&st.device_id);
    out!("{} works without a passphrase now", b.label());
    Ok(())
}

pub fn confirm(a: &[String], bs: &Boards) -> Result<()> {
    let want = on_off(arg(a, 0)).ok();
    let b = unlocked_board(bs, arg(a, want.is_some() as usize))?;
    if let Some(on) = want {
        options_ready(&b)?;
        if !on {
            say!("{}", boot_ask(&b));
        }
        b.dev.set_board_confirm(on)?;
        b.change(|s| s.skip_confirm = !on);
    }
    out!("{}, asks on the board (BOOT, or its screen) before dangerous steps: {}", b.label(), on_word(!b.st().skip_confirm));
    Ok(())
}

pub fn unlock(a: &[String], bs: &Boards) -> Result<()> {
    let f = parse_flags(a, "", "remember forget all")?;
    if f.has("forget") && f.has("all") {
        quick_unlock::forget_all()?;
        out!("No passphrase is kept on this computer anymore");
        return Ok(());
    }
    let b = pick(bs, f.arg(0))?;
    if f.has("forget") {
        quick_unlock::forget(&b.id());
        out!("The passphrase of {} is no longer kept on this computer", b.label());
        return Ok(());
    }
    if f.has("remember") {
        let name = quick_unlock::NAME;
        if settings::on("noQuickUnlock") || !quick_unlock::available() {
            bail!("{} is not available here, or turned off in the settings", or(name, "quick unlock"));
        }
        let (pin, _) = unlock_asked(&b)?;
        quick_unlock::save(&b.id(), &pin).map_err(|e| e.context(format!("unlocked, but {name} could not be set up")))?;
        out!("{} unlocked; from now on {name} is enough", b.label());
        return Ok(());
    }
    if b.unlocked() {
        out!("{} is already unlocked", b.label());
        return Ok(());
    }
    ensure_unlocked(&b)?;
    out!("{} unlocked", b.label());
    Ok(())
}

pub fn lock(a: &[String], bs: &Boards) -> Result<()> {
    let b = pick(bs, arg(a, 0))?;
    lock_board(&Ctx::new(), &manager(bs), &b)?;
    out!("{} locked", b.label());
    Ok(())
}

// ---- LED ----

pub const LED_STATES: [(&str, &str); 10] = [
    ("locked", "Locked"),
    ("unlocked", "Unlocked"),
    ("noPassphrase", "No passphrase yet"),
    ("unlocking", "Unlocking"),
    ("backupSync", "Backup and sync"),
    ("updating", "Updating firmware"),
    ("bootConfirm", "Waiting for BOOT"),
    ("wireless", "On a charger, Wi-Fi"),
    ("bluetooth", "On a charger, Bluetooth"),
    ("radioOff", "On a charger, wireless off"),
];

/// A percentage, or on or off for a board with an LED of one colour.
fn led_text(s: &LedSettings, id: &str) -> String {
    let percent = (s.level(id) * 100 + 127) / 255;
    if s.adjustable { format!("{percent}%") } else { on_word(percent > 0).into() }
}

pub fn led(a: &[String], bs: &Boards) -> Result<()> {
    let (levels, other): (Vec<&String>, Vec<&String>) = a.iter().partition(|x| x.contains('='));
    let reset = other.iter().any(|x| *x == "reset");
    let sel = other.into_iter().find(|x| *x != "reset").map_or("", String::as_str);
    // What was typed is checked before the board is touched.
    let mut set = BTreeMap::new();
    for l in levels {
        let (name, value) = l.split_once('=').unwrap_or((l, ""));
        let Some(percent) = value.strip_suffix('%').unwrap_or(value).parse::<i64>().ok().filter(|p| (0..=100).contains(p)) else {
            bail!("{name}: give a brightness from 0 to 100");
        };
        let mut found = false;
        for (id, _) in LED_STATES.iter().filter(|(id, _)| same(name, id) || same(name, "all")) {
            set.insert(id.to_string(), (percent * 255 + 50) / 100);
            found = true;
        }
        if !found {
            bail!("no LED state {name:?} (espcrypt led lists them)");
        }
    }
    let b = pick(bs, sel)?;
    if !has_led(&b.st().chip) {
        bail!("this board has no LED to set");
    }
    let mut s = b.dev.led_settings()?;
    if !s.adjustable && !s.switchable {
        bail!("this board has no LED that can be set (or update its firmware)");
    }
    let all = || LED_STATES.iter().filter(|(id, _)| s.has(id));
    if let Some(id) = set.keys().find(|id| !s.has(id)) {
        bail!("this board does not know the LED state {id:?}; update its firmware first");
    }
    if reset {
        for (id, _) in all() {
            set.entry(id.to_string()).or_insert(s.usual(id));
        }
    }
    if !set.is_empty() {
        s = b.dev.set_led_brightness(&set)?;
    }
    let row = |(id, label): &(&str, &str)| format!("{id}\t{label}\t{}", led_text(&s, id));
    table("STATE\tWHEN\tBRIGHTNESS", &LED_STATES.iter().filter(|(id, _)| s.has(id)).map(row).collect::<Vec<_>>());
    Ok(())
}

// ---- Health ----

pub fn health_of(b: &Board) -> Result<core_health::Health> {
    // A few calls, so that there is a connection to say something about.
    for _ in 0..3 {
        let st = b.dev.status()?;
        b.change(|s| *s = st);
    }
    let (st, mirror) = (b.st(), settings::mirror());
    let mine = |id: &str| crate::mirror::serial_of(id).eq_ignore_ascii_case(&st.device_id);
    let sync = (mine(&mirror.main) || mine(&mirror.backup)).then_some(mirror.last_sync.as_str());
    let last = core_health::last_backup(&settings::last_backup(&settings::raw(), &st), sync);
    Ok(core_health::of(&b.label(), &st, b.dev.transport(), &b.dev.link_quality(), last))
}

pub fn health(a: &[String], bs: &Boards) -> Result<()> {
    let v = health_of(&*pick(bs, arg(a, 0))?)?;
    let level = |l| match l {
        core_health::Level::Unknown => "unknown",
        core_health::Level::Ok => "ok",
        core_health::Level::Warn => "warn",
        core_health::Level::Bad => "bad",
    };
    let rows: Vec<String> = v.items.iter().map(|i| format!("{}\t{}\t{}\t{}", i.title, level(i.level), i.value, i.detail)).collect();
    out!("{}", v.label);
    table("WHAT\tSTATE\tNOW\tDETAILS", &rows);
    Ok(())
}

// ---- What was used ----

fn via(v: &str) -> &'static str {
    match v {
        "" => "-",
        v => espcrypt_core::board::way(v),
    }
}

pub fn uses(n: i64) -> String {
    if n > 0 { n.to_string() } else { "never".into() }
}

/// Every key, keyfile, SSH key and passkey with how often and when it was last
/// used.
pub fn usage(_: &[String], bs: &Boards) -> Result<()> {
    let b = unlocked_board(bs, "")?;
    let st = b.st();
    if !st.usage {
        bail!("the board runs firmware {}, which keeps no usage log yet; update it first (espcrypt update)", st.version);
    }
    let mut rows: Vec<(String, String, Usage)> = Vec::new();
    for o in b.dev.list_data_objects()? {
        let kind = match o.app.as_str() {
            slots::APP => continue,
            static_keys::APP => "static key",
            vault::SERVER_APP => "server",
            vault::FILES_APP | vault::SEND_APP => "files",
            _ => "keyfile",
        };
        rows.push((kind.into(), o.label, o.usage));
    }
    if st.ssh {
        rows.extend(b.dev.list_ssh_keys().unwrap_or_default().into_iter().map(|k| ("SSH key".into(), k.label, k.usage)));
    }
    if st.rsa_keys {
        rows.extend(b.dev.list_keys().unwrap_or_default().into_iter().map(|k| (format!("{} key", k.public.name()), k.label, k.usage)));
    }
    if st.passkey {
        for c in Passkeys::Board(b.dev.clone()).list().unwrap_or_default() {
            rows.push(("passkey".into(), format!("{} ({})", c.rp_id, or(&c.user_name, or(&c.display_name, "account"))), c.usage));
        }
    }
    if rows.is_empty() {
        out!("Nothing on the board yet.");
        return Ok(());
    }
    rows.sort_by_key(|r| -r.2.last_used);
    let line = |(kind, name, u): &(String, String, Usage)| format!("{kind}\t{name}\t{}\t{}\t{}", uses(u.uses), ago(u.last_used), via(&u.last_via));
    table("TYPE\tNAME\tUSES\tLAST USED\tVIA", &rows.iter().map(line).collect::<Vec<_>>());
    Ok(())
}

// ---- Secure boot ----

fn chip_key(st: &Status) -> &str {
    st.chip_key.as_ref().map_or("absent", |k| or(&k.state, "absent"))
}

/// Says what the board wants for a dangerous step.
pub fn boot_hint(b: &Board) -> &'static str {
    if b.st().screen {
        "Answer on the screen of the board (within 30 seconds)…"
    } else if b.st().danger_confirm {
        "Press BOOT on the board, then hold BOOT for 2 seconds (within 30 seconds)…"
    } else {
        "Press BOOT on the board within 30 seconds…"
    }
}

fn hardened(st: &Status) -> String {
    format!("chip key {}, secure boot {}", chip_key(st), on_word(st.secure_boot))
}

/// Why this step cannot be taken now.
fn check_step(hs: &HardenState, chip: bool) -> Result<()> {
    if chip && hs.chip_key {
        bail!("the chip key is already on");
    }
    if !chip && hs.secure_boot {
        bail!("secure boot is already on");
    }
    if !chip && !hs.chip_key {
        bail!("turn on the chip key first: espcrypt secure-boot chip-key");
    }
    let blocked = if chip { &hs.chip_key_blocked } else { &hs.secure_boot_blocked };
    if !blocked.is_empty() {
        bail!("{blocked}");
    }
    Ok(())
}

pub fn secure_boot(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "status chip-key enable");
    let b = pick(bs, arg(rest, 0))?;
    let st = b.st();
    out!("{}: {}", b.label(), hardened(&st));
    if cmd.is_empty() || cmd == "status" {
        return Ok(());
    }
    if firmware::secure_boot_chip(&st.chip).is_none() {
        bail!("only the ESP32-S3 and ESP32-C3 have the chip key and secure boot");
    }
    if !st.hardening {
        bail!("firmware {} cannot do this yet (espcrypt update)", st.version);
    }
    if b.remote() {
        bail!("connect the board with USB: this is never done over the air");
    }
    ensure_unlocked(&b)?;
    let chip = cmd == "chip-key";
    check_step(&b.dev.harden_state()?, chip)?;
    let mut image = Vec::new();
    if !chip {
        let (data, release) = firmware::secure_bootloader(&st.chip)?;
        out!("Secure boot bootloader of {release} checked");
        image = data;
    }
    let what = if chip {
        "A random secret is burned into the chip's eFuses; its data is then sealed with it and opens on this chip only."
    } else {
        "The chip will only ever start firmware signed by espcrypt."
    };
    sure_on(None, &format!("{what} This is permanent. Have a recent backup."))?;
    out!("{}", boot_hint(&b));
    if chip { b.dev.burn_chip_key() } else { b.dev.install_secure_bootloader(&image) }?;
    out!("Done; the board restarts. Leave it plugged in…");
    let Some(now) = wait_restarted(&b, Duration::from_secs(90)) else {
        bail!("the board did not come back; unplug it, plug it in again and run espcrypt secure-boot");
    };
    let st = now.st();
    out!("{} is back: {}", now.label(), hardened(&st));
    if chip && chip_key(&st) != "on" || !chip && !st.secure_boot {
        bail!("the step did not take; see espcrypt info");
    }
    Ok(())
}

/// Lets go of a board that restarts and waits until it answers on USB again.
/// The board it gives is closed: only its status counts.
fn wait_restarted(b: &Board, wait: Duration) -> Option<Arc<Board>> {
    b.dev.close();
    std::thread::sleep(Duration::from_secs(2));
    let end = Instant::now() + wait;
    while Instant::now() < end {
        let found = boards().unwrap_or_default();
        close_all(&found);
        if let Some(now) = found.into_iter().find(|n| n.id() == b.id()) {
            return Some(now);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    None
}

// ---- Erasing ----

/// Erases everything on a board, for its next owner. The board does it itself,
/// so it needs no passphrase and also works with secure boot on.
pub fn reset(a: &[String], bs: &Boards) -> Result<()> {
    let b = pick_usb(bs, arg(a, 0))?;
    if b.remote() {
        bail!("a reset only goes over USB: plug the espvault in with a cable");
    }
    let st = b.st();
    if !st.factory_reset {
        bail!("firmware {} cannot do this yet (espcrypt update)", st.version);
    }
    let what = "is erased for good: keyfiles, SSH keys, passwords, codes, passkeys, Wi-Fi and the passphrase. A vault whose keyfile is only on it can never be opened again.";
    sure_on(None, &format!("Everything on {} {what}", b.label()))?;
    close_vaults_of(&Ctx::new(), &manager(bs), &b)?;
    out!("{} (within 30 seconds)…", if b.st().screen { "Hold the button on the screen of the board" } else { "Press BOOT on the board, then hold BOOT for 5 seconds" });
    b.dev.factory_reset()?;
    if let Err(e) = forget(&b) {
        say!("What this computer kept for the board could not be removed: {e:#}");
    }
    out!("The board restarts and erases itself, which can take two minutes. Leave it plugged in…");
    let Some(now) = wait_restarted(&b, Duration::from_secs(180)) else {
        bail!("the board did not come back; unplug it, plug it in again and run espcrypt info");
    };
    if now.st().initialized {
        bail!("the board came back, but it is not empty; run espcrypt reset again");
    }
    out!("{} is empty and ready for its next owner", now.label());
    Ok(())
}

/// Drops what this computer kept to use a board: the passphrase, the Wi-Fi
/// pairing, and the mirror, which would fill it again.
fn forget(b: &Board) -> Result<()> {
    let id = b.id();
    quick_unlock::forget(&id);
    wireless::forget(&id)?;
    let c = settings::mirror();
    if [&c.main, &c.backup].iter().any(|s| crate::mirror::serial_of(s).eq_ignore_ascii_case(&id)) {
        settings::set_mirror(&Default::default())?;
    }
    Ok(())
}

/// The wireless settings of a board in one line.
pub fn radio_line(r: &espcrypt_core::board::Radio) -> String {
    let on = r.on(espcrypt_core::board::WIFI);
    let mut parts = vec![match () {
        _ if on && r.wifi_connected => format!("Wi-Fi on {} ({})", r.network(), r.ip),
        _ if on => "Wi-Fi on, not on the network".into(),
        _ if r.on(espcrypt_core::board::BLUETOOTH) => if r.ble_connected { "Bluetooth on, connected" } else { "Bluetooth on" }.into(),
        _ => "wireless off".into(),
    }];
    if !r.name.is_empty() {
        parts.push(format!("name {}", r.name));
    }
    if !r.clients.is_empty() {
        parts.push(format!("{} paired computer(s)", r.clients.len()));
    }
    if let Some(spare) = r.spare.as_ref().filter(|spare| on && !spare.is_empty()) {
        parts.push(format!("spare network {spare}"));
    }
    if r.safe_mode {
        parts.push("safe mode".into());
    }
    parts.join(" · ")
}
