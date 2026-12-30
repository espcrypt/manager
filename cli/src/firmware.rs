//! Ports, chips and firmware: `espcrypt ports`, `chip`, `firmware`, `install`
//! and `update`.

use crate::common::*;
use crate::link::{close_vaults_of, lock_board, manager};
use crate::wireless::{pick, pick_usb};
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_core::app::{remember_touch_board, touch_board_known};
use espcrypt_core::board::Status;
use espcrypt_core::errors::{Known, is};
use espcrypt_core::esp::{self, PortInfo, Reset};
use espcrypt_core::firmware::{self as fw, Release};
use espcrypt_core::passkey::Passkeys;
use espcrypt_core::proc::Ctx;
use espcrypt_core::util::sleep_ms;
use std::time::{Duration, Instant};

/// The ways into the bootloader.
const RESETS: [(Reset, &str); 4] = [(Reset::Auto, "auto"), (Reset::UsbJtag, "usb"), (Reset::Classic, "uart"), (Reset::Manual, "manual")];

/// The ports that can have an ESP32 on them.
fn ports_with_boards() -> Result<Vec<PortInfo>> {
    Ok(esp::list_ports()?.into_iter().filter(|p| p.vid == "303A" || p.usb_jtag || p.likely || p.vault || p.passkey).collect())
}

pub fn ports() -> Result<()> {
    let list = ports_with_boards()?;
    if list.is_empty() {
        out!("No ESP32 on USB. Hold BOOT while plugging it in if it does not show.");
        return Ok(());
    }
    let what = |p: &PortInfo| match () {
        () if p.vault => "espvault".to_string(),
        () if p.passkey => "security key".into(),
        () => or(&p.product, &p.kind).into(),
    };
    let rows: Vec<String> = list.iter().map(|p| format!("{}\t{}\t{}", p.name, what(p), p.serial)).collect();
    table("PORT\tBOARD\tSERIAL", &rows);
    Ok(())
}

fn port_of(f: &Flags) -> Result<String> {
    if !f.arg(0).is_empty() {
        return Ok(f.arg(0).into());
    }
    match &ports_with_boards()?[..] {
        [p] => Ok(p.name.clone()),
        l => bail!("{} ESP32 boards on USB: name the port (espcrypt ports)", l.len()),
    }
}

fn reset_of(f: &Flags) -> Result<Reset> {
    let want = f.get("reset", "auto");
    RESETS.iter().find(|r| same(r.1, want)).map(|r| r.0).ok_or_else(|| anyhow!("--reset is auto, usb, uart or manual"))
}

pub fn chip(a: &[String]) -> Result<()> {
    let f = parse_flags(a, "reset", "")?;
    let mode = reset_of(&f)?;
    let (port, mode) = fw::leave_passkey(&port_of(&f)?, mode, &esp::quiet)?;
    let mut l = fw::connect(&port, mode, 0, &esp::quiet)?;
    let mut text = format!(
        "Chip           {}\nMAC            {}\nFlash          {} MB (id {:06X})\nSecure boot    {}\nFlash enc.     {}\nSecure DL      {}",
        l.chip,
        l.mac,
        l.flash_len >> 20,
        l.flash_id,
        yes_no(l.secure_boot),
        yes_no(l.flash_encrypted),
        yes_no(l.secure_download)
    );
    if !l.security_known {
        text += "\n(security state unknown)";
    }
    l.hard_reset();
    out!("{text}");
    Ok(())
}

pub fn releases() -> Result<()> {
    let list = fw::list()?;
    if let Some(e) = fw::last_error() {
        say!("Could not check for a newer release: {e}");
    }
    let rows: Vec<String> = list.iter().map(|r| format!("{}\t{}\t{}\t{}", fw::display_name(&r.firmware), r.chip, r.version, r.built)).collect();
    table("FIRMWARE\tCHIP\tVERSION\tBUILT", &rows);
    Ok(())
}

/// The newest release for a board, if it can be installed.
fn latest_for(list: Vec<Release>, st: &Status) -> Option<Release> {
    fw::release_for(&list, &st.chip, st).filter(|r| r.bootable).cloned()
}

fn sending(done: usize, total: usize) {
    report("Uploading signed firmware…", done as i64, total as i64);
}

/// `espcrypt update [image|latest] [board]`: without an image it installs the
/// last release when that is newer.
pub fn update(a: &[String], bs: &Boards) -> Result<()> {
    let file = arg(a, 0);
    let b = match pick_usb(bs, arg(a, 1)) {
        Ok(b) => b,
        Err(e) => {
            // A board whose update broke off waits in its recovery.
            if let Ok((rec, st)) = fw::find_recovery("", touch_board_known(), Duration::ZERO) {
                say!("{} is in its recovery; putting the firmware back. Its data stays.", st.device_id);
                let done = fw::restore(&rec, &st, sending);
                end_report();
                rec.close();
                done?;
                out!("Firmware put back; the board restarts");
                return Ok(());
            }
            pick(bs, arg(a, 1)).ok().filter(|b| b.st().air_updates).ok_or(e)?
        }
    };
    let own = !["", "latest"].contains(&file);
    if file.is_empty() {
        let st = b.st();
        if let Some(r) = latest_for(fw::list()?, &st)
            && !fw::newer(&r.version, &st.version)
        {
            out!("{} already runs {} {} (`espcrypt update latest` installs it again)", b.label(), fw::display_name(&r.firmware), st.version);
            return Ok(());
        }
    }
    let data = if own { Some(read_file(file)?) } else { None };
    let done = send(bs, &b, data);
    end_report();
    out!("{}", done?);
    Ok(())
}

/// Installs a signed update; none is that of the last release.
fn send(bs: &Boards, b: &Board, own: Option<Vec<u8>>) -> Result<String> {
    let st = b.dev.status()?;
    if b.remote() && !st.air_updates {
        bail!("firmware updates only go over USB: plug the espvault in with a cable");
    }
    let name = fw::display_name(fw::of(&st));
    if own.is_none() {
        report("Getting the update…", 0, 0);
    }
    let data = own.or_else(|| fw::update_for(&st));
    let data = data.with_context(|| format!("no {name} update for {} could be downloaded", st.chip))?;
    esp::check_image(&data, &st.chip)?;
    if !fw::has_app_descriptor(&data) {
        return Err(fw::not_bootable(&format!("The {name} update for {}", st.chip)));
    }
    fw::reads(&st, &data)?;
    let built = fw::app_description(&data).1;
    if b.remote() {
        report("Waiting for a yes on the screen of the espvault…", 0, 0);
    }
    let close = || lock_board(&Ctx::new(), &manager(bs), b);
    match fw::update(&b.dev, &st, &data, close, || b.dev.close(), sending) {
        Err(e) if is(&e, Known::NoUpdateReply) => {
            b.dev.close();
            report("Waiting for the board to restart…", 0, 0);
            came_back(b, &built)?;
            Ok(format!("{} runs the update (built {built})", b.label()))
        }
        done => done.map(|()| format!("{} accepted the update (built {built}) and restarts", b.label())),
    }
}

fn came_back(b: &Board, built: &str) -> Result<()> {
    let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let end = Instant::now() + Duration::from_secs(75);
    while Instant::now() < end {
        match b.dev.status() {
            Ok(st) if built.is_empty() || words(&st.built) == words(built) => return Ok(()),
            Ok(_) => bail!("the board came back with its old firmware; the update did not take"),
            Err(_) => b.dev.close(),
        }
        sleep_ms(1000);
    }
    bail!("the board did not come back after the update; unplug and reconnect it")
}

pub fn install(a: &[String]) -> Result<()> {
    let f = parse_flags(a, "firmware file baud reset", "keep no-touch")?;
    let mode = reset_of(&f)?;
    let baud = f.number("baud", 460_800)?;
    let name = match f.val("firmware").to_lowercase().as_str() {
        "" => "",
        "full" => fw::FULL,
        "lite" => fw::LITE,
        "cyd" => fw::CYD,
        _ => bail!("--firmware is full, lite or cyd"),
    };
    let own = if f.has("file") { Some(read_file(f.val("file"))?) } else { None };
    let port = port_of(&f)?;
    let keep = f.has("keep");
    if !keep {
        sure_on(None, &format!("The board on {port} is erased: keyfiles, SSH keys, passkeys and codes on it are lost."))?;
    }
    let bs = boards()?;
    let free = || -> Result<()> {
        if let Some(b) = bs.iter().find(|b| same(&b.port, &port)) {
            close_vaults_of(&Ctx::new(), &manager(&bs), b)?;
        }
        Ok(())
    };
    let done = free();
    close_all(&bs);
    done?;
    let done = flash(&port, mode, baud, name, own, keep, f.has("no-touch"));
    end_report();
    out!("{}", done?);
    Ok(())
}

/// Installs firmware over USB; the port is free.
fn flash(port: &str, mode: Reset, baud: i64, name: &str, own: Option<Vec<u8>>, keep: bool, no_touch: bool) -> Result<String> {
    let log = |s: &str| say!("{s}");
    let (port, mode) = fw::leave_passkey(port, mode, &log)?;
    let mut l = fw::connect(&port, mode, baud.try_into().unwrap_or(0), &log)?;
    let write = |l: &mut esp::Loader| -> Result<String> {
        fw::check_loader(l, keep, own.is_some())?;
        report("Getting the firmware…", 0, 0);
        let (data, name) = fw::factory_for(l, name, own, keep)?;
        let text = format!("Writing {}…", fw::display_name(&name));
        fw::write_factory(l, &data, keep, |n, all| report(&text, n as i64, all as i64))?;
        Ok(name)
    };
    let done = write(&mut l);
    l.hard_reset();
    let (chip, download) = (l.chip.clone(), l.secure_download);
    drop(l);
    let name = done?;
    if download {
        report("Installed. Unplug the board and plug it in again, without BOOT…", 0, 0);
        fw::wait_for_answer(Duration::from_secs(180))?;
    } else if name == fw::CYD {
        report("Waiting for the board to start…", 0, 0);
        fw::wait_on_port(&port, Duration::from_secs(60)).context("written and verified, but")?;
        remember_touch_board()?;
    } else {
        report("Waiting for the board to restart…", 0, 0);
        fw::wait_for_board(Duration::from_secs(20)).context("written and verified, but")?;
    }
    let mut msg = format!("{} installed on the {chip}", fw::display_name(&name));
    if keep {
        msg += "; its data was kept";
    } else if no_touch
        && name == fw::FULL
        && let Err(e) = touch_off()
    {
        msg += &format!("; the BOOT press for passkeys is still on: {e:#}");
    }
    Ok(msg)
}

/// Finds the security key that was just installed and makes its BOOT press
/// optional.
fn touch_off() -> Result<()> {
    for _ in 0..20 {
        sleep_ms(1500);
        for p in esp::list_ports().unwrap_or_default().into_iter().filter(|p| p.passkey) {
            let k = Passkeys::Port(p.name);
            if k.status().is_ok_and(|st| st.credentials == 0 && st.touch == "button") {
                return k.set_touch("auto");
            }
        }
    }
    bail!("the security key did not answer")
}
