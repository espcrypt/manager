//! Firmware over USB.

use crate::common::whole_path;
use super::super::input::{Confirm, Field, Form};
use super::super::snap::{Board, Read, short};
use super::super::style::dim;
use super::super::{Model, Row};
use super::{at, number};
use anyhow::Context;
use espcrypt_core::app::{App, FlashPort};
use espcrypt_core::esp::{PortInfo, Reset};
use espcrypt_core::firmware;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

const BEST: &str = "best for the chip";
const FULL: &str = "Full · S3";
const LITE: &str = "Lite · C3, C6";
const CYD: &str = "Cyd · touch screen";
const RESETS: [(&str, Reset); 4] = [
    ("automatic", Reset::Auto),
    ("native USB", Reset::UsbJtag),
    ("USB-UART", Reset::Classic),
    ("already in download mode", Reset::Manual),
];

/// Has the passkeys of a board that was just erased work without a press, once
/// it is back.
fn press_optional(a: &App) {
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(1500));
        let new = a.passkey_boards().into_iter().find(|k| k.error.is_empty() && k.status.credentials == 0 && k.status.touch == "button");
        if let Some(k) = new {
            if let Err(e) = a.set_passkey_touch(&k.at, "auto") {
                a.log("warn", format!("Passkeys still wait for a BOOT press: {e:#}"));
            }
            return;
        }
    }
}

impl Model {
    /// The version that a board can be updated to.
    pub(super) fn newer_firmware(&self, b: &Board) -> Option<String> {
        let own = |r: &&firmware::Release| r.chip == b.st.chip && r.firmware == firmware::of(&b.st);
        let r = self.releases.iter().find(own)?;
        (r.ota && firmware::newer(&r.version, &b.st.version)).then(|| r.version.clone())
    }

    pub(super) fn firmware_rows(&self) -> Vec<Row> {
        let esp = |p: &&PortInfo| p.vid.eq_ignore_ascii_case("303A") || p.usb_jtag || p.likely || p.vault || p.passkey;
        let row = |p: &PortInfo| {
            let what = match self.snap.boards.iter().find(|b| b.port == p.name) {
                Some(b) => format!("{} · {} {}", b.label(), firmware::display_name(firmware::of(&b.st)), b.st.version),
                None => super::or(&p.product, &p.kind).into(),
            };
            Row::action(format!("Install on {}", p.name), what + " · i chip info", |_| {})
                .with('\n', &Rc::new(p.name.clone()), |m, port| m.flash_form(port))
                .with('i', &Rc::new(p.name.clone()), |m, port| m.chip_info(port))
        };
        let mut out: Vec<Row> = self.snap.ports.iter().filter(esp).map(row).collect();
        if out.is_empty() {
            out.push(Row::new("No ESP32 on USB", "plug the board in; hold BOOT while plugging in if it does not show").styled(dim()));
        }
        let detail = "list the signed firmware that can be installed (downloads it once)";
        out.push(Row::new("Firmware releases", detail).enter(|m| {
            m.work("Checking the firmware releases…", |_| firmware::list(), |m, list| {
                let line = |r: &firmware::Release| {
                    let skip = if r.bootable { "" } else { "  (not bootable, skipped)" };
                    format!("{:<14} {:<9} {:<10} {}{skip}", firmware::display_name(&r.firmware), r.chip, r.version, r.built)
                };
                let mut body = list.iter().map(line).collect::<Vec<_>>().join("\n");
                if let Some(e) = firmware::last_error() {
                    body += &format!("\n\nCould not check for a newer release: {e}");
                }
                let release = list.first().map_or("", |r| &r.release);
                m.info(format!("Firmware release {release}").trim_end(), &body);
            });
        }));
        out
    }

    fn chip_info(&mut self, port: &str) {
        let (title, at) = (format!("Chip on {port}"), FlashPort { port: port.into(), ..Default::default() });
        self.work("Reading the chip (it restarts)…", move |a| a.chip_info(&at), move |m, c| {
            let yes = |on: bool| if on { "yes" } else { "no" };
            let mut body = format!(
                "Chip           {}\nMAC            {}\nFlash          {} MB (id {})\nSecure boot    {}\nFlash enc.     {}\nSecure DL      {}",
                c.chip,
                c.mac,
                c.flash_mb,
                c.flash_id,
                yes(c.secure_boot),
                yes(c.flash_encrypted),
                yes(c.secure_download)
            );
            if !c.security_known {
                body += "\n(security state unknown)";
            }
            m.info(title, &body);
            m.refresh(Read::Changed);
        });
    }

    fn flash_form(&mut self, port: &str) {
        let chip = self.snap.boards.iter().find(|b| b.port == port).map(|b| b.st.chip.clone()).unwrap_or_default();
        let s3 = chip.is_empty() || chip == "ESP32-S3";
        let fields = vec![
            Field::choice("Firmware", [BEST, FULL, LITE, CYD, "file"]),
            Field::text("Factory image (.bin)", "path to a signed factory image").when(|f| f.is(0, "file")),
            Field::yes("Keep the data on the board"),
            Field::yes("Passkeys wait for a BOOT press").when(move |f| f.is(2, "no") && (f.is(0, FULL) || f.is(0, BEST) && s3)),
            Field::choice("Speed", ["460800", "921600", "115200"]),
            Field::choice("Connect", RESETS.map(|r| r.0)),
        ];
        let port = port.to_string();
        let form = Form::new(format!("Install firmware on {port}"), fields, move |m, v| {
            let fw = match v[0].as_str() {
                FULL => firmware::FULL,
                LITE => firmware::LITE,
                CYD => firmware::CYD,
                _ => "",
            };
            let file = (v[0] == "file").then(|| whole_path(&v[1]));
            let (keep, press) = (v[2] == "yes", v[3] == "yes" || [firmware::LITE, firmware::CYD].contains(&fw) || file.is_some());
            let reset = RESETS.iter().find(|r| r.0 == v[5]).map(|r| r.1);
            let at = FlashPort { port: port.clone(), reset, baud: number(&v[4]) as u32 };
            let text = if keep {
                "The firmware is reinstalled; keyfiles, SSH keys, passkeys and codes are kept."
            } else {
                "The board is erased and gets new firmware. Everything on it (keyfiles, SSH keys, passkeys, codes) is lost."
            };
            let install = move |a: &Arc<App>| {
                a.flash(&at, fw, file.as_deref(), keep)?;
                if !keep && !press && s3 {
                    let a = a.clone();
                    std::thread::spawn(move || press_optional(&a));
                }
                Ok("Firmware installed; the board restarts".into())
            };
            let ask = Confirm::new(format!("Install on {port}?"), format!("{text} Vaults that use the board are closed first."), move |m| {
                m.run("Connecting to the ROM bootloader…", install);
            });
            m.ask(if keep { ask } else { ask.typed("ERASE") });
        });
        self.open(form.note("Full: espcrypt with passkeys and codes, for the ESP32-S3. Lite: espcrypt lite, for the ESP32-C3 and C6. Cyd: espcrypt cyd, for the ESP32 board with a touch screen."));
    }

    /// Installs a signed update: the latest release, or a file.
    pub(super) fn update_board(&mut self, id: &str) {
        let fields = vec![
            Field::choice("Update", ["latest release", "file"]),
            Field::text("OTA image (.bin)", "path to a signed OTA image").when(|f| f.is(0, "file")),
        ];
        let title = format!("Update firmware of {}", short(id));
        let id = id.to_string();
        let form = Form::new(title, fields, move |m, v| {
            let file = (v[0] == "file").then(|| whole_path(&v[1]));
            m.run("Getting the update…", move |a| {
                at(a, &id)?.update_board(file.as_deref())?;
                let now = a.entry(&id).context("the board is gone").and_then(|e| e.device.status());
                Ok(now.map_or("The firmware is updated".into(), |s| format!("{} {} runs {}", s.chip, short(&id), s.version)))
            });
        });
        self.open(form.note("A signed update keeps everything on the board. Vaults that use it are closed first."));
    }
}
