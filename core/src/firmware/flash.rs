use super::*;
use crate::board::Device;
use crate::esp::{Loader, Log, Reset, check_factory_image, check_image, list_ports};
use crate::passkey::Passkeys;
use crate::util::sleep_ms;
use std::sync::Arc;

/// The data of a board lives in the NVS partition; an install that keeps it
/// leaves this range alone. It is the nvs entry of the partition table in
/// every factory image.
pub const NVS: std::ops::Range<usize> = 0x9000..0x70000;

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Opens the ROM bootloader of the board on a port, retrying while the port is
/// busy, and switches to a faster baud rate.
pub fn connect<'a>(port: &str, mode: Reset, baud: u32, log: Log<'a>) -> Result<Loader<'a>> {
    if port.is_empty() {
        bail!("choose a serial port");
    }
    let end = Instant::now() + secs(8);
    let mut retried = false;
    let mut l = loop {
        match Loader::connect(port, mode, log) {
            Ok(l) => break l,
            Err(e) if Instant::now() > end => return Err(e),
            Err(e) if crate::errors::text(&e).to_lowercase().contains("busy") => sleep_ms(500),
            Err(e) if retried => return Err(e),
            Err(e) => {
                retried = true;
                log(&format!("{e:#}; retrying"));
                sleep_ms(1000);
            }
        }
    };
    if baud > 115_200
        && let Err(e) = l.change_baud(baud)
    {
        log(&format!("could not set baud rate {baud} ({e:#}), continuing at 115200"));
    }
    Ok(l)
}

/// Restarts a board running the old passkey firmware into its ROM download
/// mode, and gives the port it comes back on. Other boards stay as they are.
pub fn leave_passkey(port: &str, mode: Reset, log: Log) -> Result<(String, Reset)> {
    let before = list_ports().unwrap_or_default();
    if !before.iter().any(|p| p.passkey && p.name.eq_ignore_ascii_case(port)) {
        return Ok((port.into(), mode));
    }
    log(&format!("{port} runs the passkey firmware; restarting it into download mode"));
    Passkeys::Port(port.into()).reboot_to_download().context("could not restart the passkey board into download mode")?;
    let end = Instant::now() + secs(15);
    while Instant::now() < end {
        for p in list_ports().unwrap_or_default() {
            let same = p.name.eq_ignore_ascii_case(port);
            if p.vid == "303A" && !p.passkey && (same || !before.iter().any(|b| b.name.eq_ignore_ascii_case(&p.name))) {
                sleep_ms(500);
                return Ok((p.name, Reset::Manual));
            }
        }
        sleep_ms(300);
    }
    bail!("the passkey board did not come back in download mode; hold BOOT while plugging it in and try again")
}

/// Refuses boards that would not start espcrypt after an install, or that
/// would lose data the user wants to keep.
pub fn check_loader(l: &Loader, keep_data: bool, own_file: bool) -> Result<()> {
    if !l.security_known {
        bail!("could not read ROM security state; refusing to erase or flash this device");
    }
    if l.flash_encrypted {
        bail!("flash encryption is on: this chip cannot be erased or installed again");
    }
    if l.secure_boot && !l.own_keys {
        bail!("secure boot of another maker is on: this chip does not start espcrypt");
    }
    if keep_data && (l.secure_boot || l.chip_key) {
        bail!("this espvault keeps its data sealed with its chip; update it with a signed update from the app, not over USB download mode");
    }
    if l.secure_boot && own_file {
        bail!("secure boot is on: only the firmware of a release can be installed, not a file");
    }
    Ok(())
}

/// The firmware that belongs on a chip.
pub fn default_for(chip: &str) -> &'static str {
    match chip {
        "ESP32-S3" => FULL,
        "ESP32" => CYD,
        _ => LITE,
    }
}

/// The factory image to install: data when given, else the release image of fw
/// ("" picks the one that belongs on the chip). With keep_data it is one that
/// has the layout of what is on the board.
pub fn factory_for(l: &mut Loader, fw: &str, data: Option<Vec<u8>>, keep_data: bool) -> Result<(Vec<u8>, String)> {
    let fw = if fw.is_empty() { default_for(&l.chip) } else { fw };
    let own_file = data.is_some();
    let usual = image(&l.chip, fw, false, "factory");
    let data = match data.or_else(|| image(&l.chip, fw, true, "factory")) {
        Some(d) if keep_data && has_wide_table(&d) && !same_table(l, &d)? => match usual {
            Some(d) if !own_file => d,
            _ => bail!("this firmware does not fit next to what is on this espvault. Install version 0.1.93 first, which makes room for it"),
        },
        Some(d) => d,
        None if usual.is_some() => usual.unwrap_or_default(),
        None if fw == CYD && l.chip != "ESP32" => bail!("espcrypt CYD is for the ESP32 board with a touch screen; this board is an {}", l.chip),
        None if fw != CYD && l.chip == "ESP32" => bail!("this board is an ESP32: it only runs espcrypt CYD, for the board with a touch screen"),
        None if fw == FULL => bail!("{} needs an ESP32-S3; this board is an {}", display_name(fw), l.chip),
        None => bail!("no espcrypt firmware for {} could be downloaded (supported: ESP32, ESP32-C3, ESP32-C6 and ESP32-S3; it needs internet once)", l.chip),
    };
    check_factory_image(&data, &l.chip)?;
    if !factory_bootable(&data) {
        return Err(not_bootable(&format!("The {} factory image for {}", display_name(fw), l.chip)));
    }
    if data.len() > l.flash_len {
        bail!("factory image is {} MB but this board has {} MB flash", data.len().div_ceil(1 << 20), l.flash_len >> 20);
    }
    Ok((data, fw.into()))
}

fn same_table(l: &mut Loader, image: &[u8]) -> Result<bool> {
    let table = image.get(0x8000..0x9000).context("factory image is too small")?;
    Ok(l.flash_md5(0x8000, table.len())? == hex::encode(<md5::Md5 as md5::Digest>::digest(table)))
}

/// Says that the first slot starts, as the firmware writes it. A board without
/// it takes an empty first part of its storage for one that was just erased,
/// and then erases the other parts too.
const CHOSEN: [u8; 32] = {
    let mut entry = [0xFF; 32];
    let (first, sum) = (1u32.to_le_bytes(), 0x4743_989Au32.to_le_bytes());
    let mut i = 0;
    while i < 4 {
        entry[i] = first[i];
        entry[28 + i] = sum[i];
        i += 1;
    }
    entry
};

/// Writes a factory image. With keep_data the NVS partition is left as it is.
/// Without it all of the flash that espcrypt uses is erased.
pub fn write_factory(l: &mut Loader, data: &[u8], keep_data: bool, mut progress: impl FnMut(usize, usize)) -> Result<()> {
    // The bootloader is before the partition table; espcrypt uses 4 MB.
    const TABLE: usize = 0x8000;
    if !keep_data {
        if l.chip_key && !knows_chip_key(data) {
            bail!(TOO_OLD_FOR_SEALED);
        }
        let mut whole = data.to_vec();
        whole.resize(data.len().max(l.flash_len.min(4 << 20)), 0xFF);
        // With secure boot the chip only starts the signed bootloader it has.
        let from = if l.secure_boot { TABLE } else { 0 };
        return l.write_flash(&whole[from..], from, progress);
    }
    if data.len() <= NVS.end {
        bail!("factory image is too small");
    }
    l.write_flash(&data[..NVS.start], 0, |_, _| {})?;
    let mut rest = data[NVS.end..].to_vec();
    rest[..CHOSEN.len()].copy_from_slice(&CHOSEN);
    l.write_flash(&rest, NVS.end, &mut progress)
}

/// Waits until a board answers as an espvault. After an install in secure
/// download mode somebody first has to unplug it.
pub fn wait_for_answer(timeout: Duration) -> Result<()> {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        for p in list_ports().unwrap_or_default() {
            if (p.vault || p.usb_jtag) && Device::usb(p.name).status().is_ok_and(|st| !st.initialized) {
                return Ok(());
            }
        }
        sleep_ms(1000);
    }
    bail!("the firmware is installed, but the board did not start it yet: unplug it and plug it in again, without pressing BOOT")
}

/// Waits until an espcrypt board is back on USB after a flash.
pub fn wait_for_board(timeout: Duration) -> Result<()> {
    let end = Instant::now() + timeout;
    let mut rom = false;
    while Instant::now() < end {
        let ports = list_ports().unwrap_or_default();
        rom |= ports.iter().any(|p| p.usb_jtag);
        if ports.iter().any(|p| p.vault) {
            return Ok(());
        }
        sleep_ms(300);
    }
    if rom {
        bail!("the board stayed in ROM download mode (USB JTAG 303A:1001)");
    }
    bail!("the board did not come back on USB; unplug and reconnect it")
}

/// Waits until the board on a port that stays there answers after a flash.
pub fn wait_on_port(port: &str, timeout: Duration) -> Result<()> {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        sleep_ms(1000);
        if Device::usb(port).status().is_ok() {
            return Ok(());
        }
    }
    bail!("the board does not answer; unplug it and plug it in again")
}

/// The firmware a board runs, for updates.
pub fn of(st: &Status) -> &'static str {
    match st.firmware.as_str() {
        FULL | "vaultkey" => FULL,
        LITE | "vault" => LITE,
        CYD => CYD,
        _ if st.passkey => FULL,
        _ => LITE,
    }
}

/// Sends a signed image to the board. `close` is for what is open with that
/// board, and comes as late as it can: when the board has no room for the
/// update or somebody says no there, everything stays open. One with a recovery
/// is restarted into that first, and left is called: dev is gone then. The
/// recovery writes the firmware and never touches the storage.
pub fn update(
    dev: &Device,
    st: &Status,
    image: &[u8],
    close: impl FnOnce() -> Result<()>,
    left: impl FnOnce(),
    progress: impl FnMut(usize, usize),
) -> Result<()> {
    // Without a cable the board keeps all of it first, and its recovery puts
    // it in place from there.
    if !st.recovery_updates || dev.transport() != "usb" {
        return dev.update_firmware(image, st.air_packed && dev.transport() != "usb", close, progress);
    }
    close()?;
    dev.start_recovery()?;
    left();
    find_recovery(&st.device_id, st.screen, secs(40))?.0.update_firmware(image, false, || Ok(()), progress)
}

/// Waits for a board in its recovery on USB: the one with this id, or any.
/// `screen` also looks at the USB chip of the boards with a touch screen.
pub fn find_recovery(id: &str, screen: bool, timeout: Duration) -> Result<(Arc<Device>, Status)> {
    let end = Instant::now() + timeout;
    loop {
        for p in list_ports().unwrap_or_default().into_iter().filter(|p| p.usb_jtag || screen && p.bridge) {
            let d = Device::usb(p.name);
            if let Ok(st) = d.status()
                && st.recovery
                && (id.is_empty() || st.device_id == id)
            {
                return Ok((d, st));
            }
        }
        if Instant::now() > end {
            bail!("the board did not come back in its recovery; unplug it, plug it in again and try once more. Its data is not touched");
        }
        sleep_ms(500);
    }
}

/// Puts the newest firmware back on a board that is in its recovery.
pub fn restore(dev: &Device, st: &Status, progress: impl FnMut(usize, usize)) -> Result<()> {
    // A recovery tells no firmware: it is the one that belongs on the chip.
    let st = &Status { firmware: default_for(&st.chip).into(), ..st.clone() };
    let img = update_for(st).ok_or_else(|| anyhow!("no {} firmware for {} could be downloaded", display_name(&st.firmware), st.chip))?;
    check_image(&img, &st.chip)?;
    reads(st, &img)?;
    dev.update_firmware(&img, false, || Ok(()), progress)
}
