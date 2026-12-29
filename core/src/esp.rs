//! The ROM loader of an ESP32: serial ports, writing the flash.

use crate::board::supported_chip;
use crate::serial::{Port, WriteTimeout, busy};
use crate::util::sleep_ms;
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use serialport::SerialPortType;
use std::io::Write;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortInfo {
    pub name: String,
    pub vid: String,
    pub pid: String,
    pub serial: String,
    pub product: String,
    pub kind: String,
    /// Something an ESP32 can be behind.
    pub likely: bool,
    pub usb_jtag: bool,
    /// The USB chip of the boards with a touch screen, and of many others.
    pub bridge: bool,
    pub passkey: bool,
    pub vault: bool,
    /// This board has been an espvault on this computer before.
    pub known: bool,
}

const BRIDGES: [(&str, &str); 11] = [
    ("303A:1001", "ESP32 USB-Serial/JTAG (native USB)"),
    ("303A:0002", "ESP32 USB CDC"),
    ("303A:0009", "ESP32-S3 bootloader (USB OTG)"),
    ("303A:4AF1", "espcrypt"),
    ("303A:4AF2", "espcrypt"),
    ("10C4:EA60", "CP210x USB-UART"),
    ("1A86:7523", "CH340 USB-UART"),
    ("1A86:55D3", "CH343 USB-UART"),
    ("1A86:55D4", "CH9102 USB-UART"),
    ("0403:6001", "FTDI USB-UART"),
    ("0403:6010", "FTDI USB-UART (dual)"),
];

pub fn list_ports() -> Result<Vec<PortInfo>> {
    let mut out = Vec::new();
    for p in serialport::available_ports()? {
        let name = p.port_name;
        if name.starts_with("/dev/tty.") || name.to_lowercase().contains("bluetooth") || name.contains("debug-console") {
            continue;
        }
        let mut i = PortInfo { name, kind: "Serial port (not USB)".into(), ..Default::default() };
        if let SerialPortType::UsbPort(u) = p.port_type {
            i.vid = format!("{:04X}", u.vid);
            i.pid = format!("{:04X}", u.pid);
            i.serial = u.serial_number.unwrap_or_default();
            i.product = u.product.unwrap_or_default();
            let id = format!("{}:{}", i.vid, i.pid);
            let known = BRIDGES.iter().find(|(k, _)| *k == id);
            i.kind = known.map_or_else(|| format!("USB serial {id}"), |(_, name)| name.to_string());
            i.likely = known.is_some();
            i.usb_jtag = id == "303A:1001";
            i.bridge = id == "1A86:7523";
            i.vault = id == "303A:4AF2";
            i.passkey = i.vault || id == "303A:4AF1";
        }
        out.push(i);
    }
    out.sort_by_key(|p| if p.likely { 0 } else { 1 + u8::from(p.vid.is_empty()) });
    Ok(out)
}

/// How fast the firmware behind a port talks. Only a port with a USB chip in
/// between has a speed.
pub fn firmware_baud(name: &str) -> u32 {
    let own = |p: PortInfo| p.name.eq_ignore_ascii_case(name) && !p.vid.is_empty() && p.vid != "303A";
    if list_ports().unwrap_or_default().into_iter().any(own) { 460_800 } else { 115_200 }
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().expect("4 bytes")))
}

/// Checks that an app image is for this chip ("" is any supported one).
pub fn check_image(data: &[u8], chip: &str) -> Result<()> {
    if data.len() < 32 || data[0] != 0xE9 {
        bail!("file is not an ESP firmware image (magic 0xE9 missing)");
    }
    let id = u16::from_le_bytes([data[12], data[13]]);
    let want = match chip {
        "ESP32" => Some(0),
        "ESP32-C3" => Some(5),
        "ESP32-S3" => Some(9),
        "ESP32-C6" => Some(13),
        _ => None,
    };
    if want.is_some_and(|want| id != want) {
        bail!("firmware image is for chip id {id}, but the connected device is {chip}");
    }
    if chip.is_empty() && ![0, 5, 9, 13].contains(&id) {
        bail!("firmware image is not for a supported ESP32, ESP32-C3, ESP32-C6 or ESP32-S3 (chip id {id})");
    }
    Ok(())
}

pub fn check_factory_image(data: &[u8], chip: &str) -> Result<()> {
    if data.get(0x8000..0x8002) != Some(&[0xAA, 0x50]) {
        bail!("choose the complete ESP-IDF merged factory image; OTA app images cannot be flashed at offset zero");
    }
    // The first ESP32 has its bootloader one sector further.
    check_image(if data[0] == 0xFF { &data[SECTOR..] } else { data }, chip)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reset {
    #[default]
    Auto,
    Manual,
    UsbJtag,
    Classic,
}

impl Reset {
    pub fn id(self) -> &'static str {
        match self {
            Reset::Auto => "auto",
            Reset::Manual => "manual",
            Reset::UsbJtag => "usbjtag",
            Reset::Classic => "classic",
        }
    }

    pub fn from_id(s: &str) -> Reset {
        [Reset::Manual, Reset::UsbJtag, Reset::Classic].into_iter().find(|r| r.id() == s).unwrap_or_default()
    }
}

const FLASH_BEGIN: u8 = 0x02;
const FLASH_DATA: u8 = 0x03;
const SYNC: u8 = 0x08;
const WRITE_REG: u8 = 0x09;
const READ_REG: u8 = 0x0A;
const SPI_PARAMS: u8 = 0x0B;
const SPI_ATTACH: u8 = 0x0D;
const CHANGE_BAUD: u8 = 0x0F;
const DEFL_BEGIN: u8 = 0x10;
const DEFL_DATA: u8 = 0x11;
const SPI_MD5: u8 = 0x13;
const SECURITY_INFO: u8 = 0x14;

const BLOCK: usize = 0x400;
const SECTOR: usize = 0x1000;
const C6_WDT: u32 = 0x600B_1C00;
/// Of the first ESP32.
const EFUSE: u32 = 0x3FF5_A000;
const WDT_KEY: u32 = 0x50D8_3AA1;

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn erase_time(size: usize) -> Duration {
    secs((size as u64 / (1 << 20) + 1) * 15)
}

fn slip(b: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0];
    for c in b {
        match c {
            0xC0 => out.extend([0xDB, 0xDC]),
            0xDB => out.extend([0xDB, 0xDD]),
            _ => out.push(*c),
        }
    }
    out.push(0xC0);
    out
}

fn unslip(raw: &[u8]) -> Vec<u8> {
    let (mut out, mut it) = (Vec::with_capacity(raw.len()), raw.iter());
    while let Some(c) = it.next() {
        out.push(match c {
            0xDB => match it.next() {
                Some(0xDC) => 0xC0,
                _ => 0xDB,
            },
            _ => *c,
        });
    }
    out
}

pub type Log<'a> = &'a (dyn Fn(&str) + Sync);

pub fn quiet(_: &str) {}

pub struct Loader<'a> {
    port: Port,
    rx: Vec<u8>,
    pub chip: String,
    pub mac: String,
    pub flash_id: u32,
    pub flash_len: usize,
    pub security_known: bool,
    pub secure_boot: bool,
    pub flash_encrypted: bool,
    pub secure_download: bool,
    /// An eFuse key block has the HMAC_UP purpose, so the firmware keeps its
    /// data sealed with the chip.
    pub chip_key: bool,
    /// The eFuse keys are laid out the way espcrypt burns them.
    pub own_keys: bool,
    log: Log<'a>,
    dead: bool,
    /// There is a USB chip between the computer and this chip.
    bridge: bool,
}

fn open(name: &str) -> Result<Port> {
    Port::open(name, false).map_err(|e| {
        let e = if busy(&e) { "Serial port busy".to_string() } else { e.to_string() };
        anyhow!("opening port {name} failed: {e}")
    })
}

/// Starts a board that turned itself off. Only for one behind a USB chip: there
/// the lines of the port go to the reset of the chip.
pub fn wake(name: &str) -> Result<()> {
    let mut port = open(name)?;
    port.dtr(false);
    port.rts(true);
    sleep_ms(100);
    port.rts(false);
    Ok(())
}

/// Gets a board that says nothing back into its firmware. One that waits for
/// new firmware in its ROM loader is restarted out of it. Anything else is
/// only restarted with force. Tells whether the board was restarted.
pub fn revive(name: &str, force: bool, log: Log) -> Result<bool> {
    let mut l = Loader::new(open(name)?, log);
    l.port.forget_input();
    if l.sync(3) {
        if let Err(e) = l.detect() {
            l.reset_into_app();
            return Err(e);
        }
        l.hard_reset();
        return Ok(true);
    }
    if !force {
        // Ends what the sync left in the line the firmware is reading.
        if !l.dead {
            let _ = l.write(b"\n");
        }
        return Ok(false);
    }
    let mut l = if l.dead {
        // This port takes nothing any more; a new one may.
        drop(l);
        Loader::connect(name, Reset::UsbJtag, log)?
    } else {
        l.start(Reset::UsbJtag)?
    };
    l.hard_reset();
    Ok(true)
}

impl<'a> Loader<'a> {
    fn new(port: Port, log: Log<'a>) -> Loader<'a> {
        Loader {
            port,
            rx: Vec::new(),
            chip: String::new(),
            mac: String::new(),
            flash_id: 0,
            flash_len: 0,
            security_known: false,
            secure_boot: false,
            flash_encrypted: false,
            secure_download: false,
            chip_key: false,
            own_keys: false,
            log,
            dead: false,
            bridge: false,
        }
    }

    pub fn connect(name: &str, mode: Reset, log: Log<'a>) -> Result<Loader<'a>> {
        let mut l = Loader::new(open(name)?, log);
        l.bridge = firmware_baud(name) != 115_200;
        l.start(mode)
    }

    fn start(mut self, mode: Reset) -> Result<Loader<'a>> {
        let tries = match mode {
            Reset::Auto if self.bridge => vec![Reset::Classic, Reset::UsbJtag, Reset::Manual],
            Reset::Auto => vec![Reset::UsbJtag, Reset::Classic, Reset::Manual],
            _ => vec![mode],
        };
        let synced = tries.into_iter().any(|m| {
            (self.log)(&format!("Resetting into download mode ({})…", m.id()));
            self.reset(m);
            self.sync(6)
        });
        if !synced {
            // The resets may have left the chip in ROM download mode; boards
            // without a button in reach would stay stuck there.
            self.reset_into_app();
            bail!("no connection to the ROM bootloader. Hold BOOT, tap RESET, release BOOT and try again");
        }
        (self.log)("Connected to bootloader");
        if let Err(e) = self.detect() {
            self.reset_into_app();
            return Err(e);
        }
        Ok(self)
    }

    fn write(&mut self, b: &[u8]) -> Result<()> {
        if self.dead {
            bail!("serial port is gone (the chip reset or was unplugged)");
        }
        self.port.write_all(b, secs(5)).map_err(|e| {
            if e.is::<WriteTimeout>() {
                self.dead = true;
                return anyhow!("serial write timed out (the chip reset or was unplugged)");
            }
            e
        })
    }

    /// Restarts the chip with the boot strap released, so it boots its flashed
    /// firmware and not the ROM loader.
    pub fn reset_into_app(&mut self) {
        if self.dead {
            return;
        }
        self.port.dtr(false);
        self.port.rts(true);
        sleep_ms(200);
        self.port.rts(false);
        self.port.dtr(false);
        sleep_ms(200);
    }

    fn reset(&mut self, mode: Reset) {
        let p = &mut self.port;
        match mode {
            Reset::UsbJtag => {
                p.rts(false);
                p.dtr(false);
                sleep_ms(100);
                p.dtr(true);
                p.rts(false);
                sleep_ms(100);
                p.rts(true);
                p.dtr(false);
                p.rts(true);
                sleep_ms(100);
                p.dtr(false);
                p.rts(false);
            }
            Reset::Classic => {
                p.dtr(false);
                p.rts(true);
                sleep_ms(100);
                p.dtr(true);
                p.rts(false);
                sleep_ms(50);
                p.dtr(false);
            }
            _ => sleep_ms(50),
        }
        sleep_ms(50);
        p.forget_input();
        self.rx.clear();
    }

    fn sync(&mut self, attempts: usize) -> bool {
        let payload = [&[0x07, 0x07, 0x12, 0x20][..], &[0x55; 32]].concat();
        for _ in 0..attempts {
            if self.command(SYNC, &payload, 0, Duration::from_millis(150)).is_ok() {
                for _ in 0..8 {
                    if self.frame(Duration::from_millis(50)).is_err() {
                        break;
                    }
                }
                return true;
            }
        }
        false
    }

    fn frame(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let end = Instant::now() + timeout;
        let mut buf = [0u8; 4096];
        loop {
            while let Some(start) = self.rx.iter().position(|b| *b == 0xC0) {
                let Some(len) = self.rx[start + 1..].iter().position(|b| *b == 0xC0) else { break };
                let raw = self.rx[start + 1..start + 1 + len].to_vec();
                self.rx.drain(..start + 1 + len);
                if !raw.is_empty() {
                    return Ok(unslip(&raw));
                }
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("timeout");
            }
            let n = self.port.read(&mut buf, left.min(Duration::from_millis(100)))?;
            self.rx.extend_from_slice(&buf[..n]);
        }
    }

    fn command(&mut self, op: u8, data: &[u8], check: u32, timeout: Duration) -> Result<(u32, Vec<u8>)> {
        let mut pkt = vec![0, op];
        pkt.extend((data.len() as u16).to_le_bytes());
        pkt.extend(check.to_le_bytes());
        pkt.extend(data);
        self.write(&slip(&pkt))?;
        let end = Instant::now() + timeout;
        loop {
            let f = self.frame(end.saturating_duration_since(Instant::now()))?;
            if f.len() < 8 || f[0] != 1 || f[1] != op {
                continue;
            }
            let (val, body) = (le32(&f, 4), &f[8..]);
            let n = if body.len() < 4 { 2 } else { 4 };
            if body.len() < n {
                return Ok((val, Vec::new()));
            }
            let (out, st) = body.split_at(body.len() - n);
            if st[0] != 0 {
                let why = match st[1] {
                    0x05 => "invalid command".into(),
                    0x06 => "operation failed".into(),
                    0x07 => "invalid checksum".into(),
                    0x08 => "flash write error".into(),
                    0x09 => "flash read error".into(),
                    0x0A => "invalid read length".into(),
                    0x0B => "deflate error".into(),
                    other => format!("error 0x{other:02X}"),
                };
                bail!("bootloader: {why}");
            }
            return Ok((val, out.to_vec()));
        }
    }

    fn read_reg(&mut self, addr: u32) -> Result<u32> {
        Ok(self.command(READ_REG, &words(&[addr]), 0, secs(3))?.0)
    }

    fn write_reg(&mut self, addr: u32, val: u32) -> Result<()> {
        self.write_mask(addr, val, u32::MAX)
    }

    fn write_mask(&mut self, addr: u32, val: u32, mask: u32) -> Result<()> {
        self.command(WRITE_REG, &words(&[addr, val, mask, 0]), 0, secs(3)).map(drop)
    }

    fn detect(&mut self) -> Result<()> {
        if let Ok((_, info)) = self.command(SECURITY_INFO, &[], 0, secs(3))
            && info.len() >= 20
        {
            let flags = le32(&info, 0);
            self.security_known = true;
            self.secure_boot = flags & 1 != 0;
            self.secure_download = flags & 4 != 0;
            self.flash_encrypted = info[4].count_ones() % 2 == 1;
            self.chip_key = info[5..11].iter().any(|p| p & 0x0f == 8);
            self.own_keys = info[5] & 0x0f == 9 && info[6] & 0x0f == 8;
            self.chip = match le32(&info, 12) {
                9 => "ESP32-S3",
                2 => "ESP32-S2",
                5 => "ESP32-C3",
                13 => "ESP32-C6",
                _ => "",
            }
            .into();
        }
        if self.chip.is_empty() {
            let magic = self.read_reg(0x4000_1000).context("chip not recognized")?;
            self.chip = match magic {
                0x00F0_1D83 => "ESP32".into(),
                0x0000_07C6 => "ESP32-S2".into(),
                0x0000_0009 => "ESP32-S3".into(),
                0x6921_506F | 0x1B31_506F => "ESP32-C3".into(),
                0x2CE0_806F => "ESP32-C6".into(),
                _ => format!("unknown (0x{magic:08X})"),
            };
        }
        (self.log)(&format!("Chip: {}", self.chip));
        if !supported_chip(&self.chip) {
            bail!("this tool supports ESP32, ESP32-S3, ESP32-C3 and ESP32-C6 (found: {})", self.chip);
        }
        if self.chip == "ESP32" {
            // Its ROM does not tell; the eFuses do.
            let (crypt, boot) = (self.read_reg(EFUSE)?, self.read_reg(EFUSE + 0x18)?);
            self.flash_encrypted = (crypt >> 20 & 0x7F).count_ones() % 2 == 1;
            self.secure_boot = boot >> 4 & 3 != 0;
            self.security_known = true;
        }
        let params = |len: usize| words(&[0, len as u32, 64 * 1024, SECTOR as u32, 256, 0xFFFF]);
        if self.secure_download {
            // The ROM only takes the commands that write the flash: no
            // registers, so no MAC, no flash size and no watchdogs.
            self.command(SPI_ATTACH, &[0; 8], 0, secs(3)).context("attaching SPI flash failed")?;
            self.flash_len = 4 << 20;
            if let Err(e) = self.command(SPI_PARAMS, &params(self.flash_len), 0, secs(3)) {
                (self.log)(&format!("Flash parameters not set: {e:#}"));
            }
            (self.log)("Secure download mode: the flash can only be written");
            return Ok(());
        }
        let mac = match self.chip.as_str() {
            "ESP32" => EFUSE + 4,
            "ESP32-C3" => 0x6000_8844,
            "ESP32-C6" => 0x600B_0844,
            _ => 0x6000_7044,
        };
        if let (Ok(a), Ok(b)) = (self.read_reg(mac), self.read_reg(mac + 4)) {
            let bytes = [&b.to_be_bytes()[2..], &a.to_be_bytes()].concat();
            self.mac = bytes.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":");
        }
        // Like esptool: on C3/C6 the RTC WDT and super watchdog survive the
        // USB Serial/JTAG reset into the ROM loader.
        let _ = self.disable_watchdogs();
        self.command(SPI_ATTACH, &[0; 8], 0, secs(3)).context("attaching SPI flash failed")?;
        if let Ok(id) = self.jedec() {
            self.flash_id = u32::from_be_bytes([0, id[0], id[1], id[2]]);
            if (0x10..=0x1A).contains(&id[2]) {
                self.flash_len = 1 << id[2];
            }
        }
        if self.flash_len == 0 {
            self.flash_len = 4 << 20;
            (self.log)("Flash size not detected, assuming 4 MB");
        } else {
            (self.log)(&format!("Flash: {} MB (JEDEC {:06X})", self.flash_len >> 20, self.flash_id));
        }
        self.command(SPI_PARAMS, &params(self.flash_len), 0, secs(3)).context("setting SPI flash parameters failed")?;
        Ok(())
    }

    /// Asks the flash chip who it is.
    fn jedec(&mut self) -> Result<[u8; 4]> {
        let at = |spi: u32, r: [u32; 5]| (spi, spi + r[0], spi + r[1], spi + r[2], spi + r[3], spi + r[4]);
        let (cmd, usr, usr1, usr2, miso_len, w0) = match self.chip.as_str() {
            "ESP32" => at(0x3FF4_2000, [0x1C, 0x20, 0x24, 0x2C, 0x80]),
            "ESP32-C6" => at(0x6000_3000, [0x18, 0x1C, 0x20, 0x28, 0x58]),
            _ => at(0x6000_2000, [0x18, 0x1C, 0x20, 0x28, 0x58]),
        };
        let old = self.read_reg(usr)?;
        let old2 = self.read_reg(usr2).unwrap_or(0);
        let out = (|| {
            self.write_reg(miso_len, 23)?;
            let _ = self.write_reg(usr1, 0);
            self.write_reg(usr, 1 << 31 | 1 << 28)?;
            self.write_reg(usr2, 7 << 28 | 0x9F)?;
            self.write_reg(cmd, 1 << 18)?;
            for _ in 0..22 {
                if self.read_reg(cmd)? & 1 << 18 == 0 {
                    return Ok(self.read_reg(w0)?.to_le_bytes());
                }
            }
            bail!("SPI command not responding")
        })();
        let _ = self.write_reg(usr, old);
        let _ = self.write_reg(usr2, old2);
        out
    }

    pub fn change_baud(&mut self, baud: u32) -> Result<()> {
        self.command(CHANGE_BAUD, &words(&[baud, 0]), 0, secs(3))?;
        self.port.set_baud(baud)?;
        sleep_ms(50);
        self.port.forget_input();
        self.rx.clear();
        Ok(())
    }

    fn send_block(&mut self, op: u8, seq: usize, block: &[u8], timeout: Duration) -> Result<()> {
        let payload = [&words(&[block.len() as u32, seq as u32, 0, 0])[..], block].concat();
        let check = block.iter().fold(0xEF, |a, b| a ^ u32::from(*b));
        let mut last = Ok(());
        for _ in 0..3 {
            last = self.command(op, &payload, check, timeout).map(drop);
            if last.is_ok() {
                break;
            }
        }
        last
    }

    pub fn write_flash(&mut self, data: &[u8], offset: usize, mut progress: impl FnMut(usize, usize)) -> Result<()> {
        if offset + data.len() > self.flash_len {
            bail!("image ({} bytes at 0x{offset:X}) is larger than the flash ({} bytes)", data.len(), self.flash_len);
        }
        if !offset.is_multiple_of(SECTOR) {
            bail!("offset must be a multiple of 0x1000");
        }
        if self.secure_download {
            return self.write_plain(data, offset, progress);
        }
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(data)?;
        let c = z.finish()?;
        let blocks = c.len().div_ceil(BLOCK);
        let erase = data.len().next_multiple_of(SECTOR);
        (self.log)(&format!("Erasing and writing: {} bytes ({} compressed) at 0x{offset:X}", data.len(), c.len()));
        let begin = [erase as u32, blocks as u32, BLOCK as u32, offset as u32, 0];
        // The last one is about encryption, which the first ESP32 does not know.
        let begin = words(if self.chip == "ESP32" { &begin[..4] } else { &begin });
        self.command(DEFL_BEGIN, &begin, 0, erase_time(erase)).context("flash begin")?;
        for (seq, block) in c.chunks(BLOCK).enumerate() {
            self.send_block(DEFL_DATA, seq, block, secs(30)).with_context(|| format!("block {seq}"))?;
            progress(data.len() * (seq + 1) / blocks, data.len());
        }
        (self.log)("Verifying (MD5)…");
        let got = self.flash_md5(offset, data.len()).context("verification")?;
        let want = hex::encode(<md5::Md5 as md5::Digest>::digest(data));
        if got != want {
            bail!("verification failed: MD5 {got}, expected {want}");
        }
        (self.log)("Verification passed");
        Ok(())
    }

    /// For secure download mode: the ROM there takes no compressed data and
    /// gives no MD5 back. Every block has a checksum, and the chip checks the
    /// signature of the firmware as it starts.
    fn write_plain(&mut self, data: &[u8], offset: usize, mut progress: impl FnMut(usize, usize)) -> Result<()> {
        const PIECE: usize = 256 << 10;
        (self.log)(&format!("Erasing and writing: {} bytes at 0x{offset:X}", data.len()));
        for (i, part) in data.chunks(PIECE).enumerate() {
            let at = i * PIECE;
            let erase = part.len().next_multiple_of(SECTOR);
            let begin = words(&[erase as u32, part.len().div_ceil(BLOCK) as u32, BLOCK as u32, (offset + at) as u32, 0]);
            self.command(FLASH_BEGIN, &begin, 0, erase_time(erase)).with_context(|| format!("flash begin at 0x{:X}", offset + at))?;
            for (seq, piece) in part.chunks(BLOCK).enumerate() {
                let mut block = [0xFF; BLOCK];
                block[..piece.len()].copy_from_slice(piece);
                self.send_block(FLASH_DATA, seq, &block, secs(10))
                    .with_context(|| format!("writing at 0x{:X}", offset + at + seq * BLOCK))?;
                progress((at + (seq + 1) * BLOCK).min(data.len()), data.len());
            }
        }
        (self.log)("Written");
        Ok(())
    }

    pub fn flash_md5(&mut self, offset: usize, size: usize) -> Result<String> {
        let ask = words(&[offset as u32, size as u32, 0, 0]);
        let (_, body) = self.command(SPI_MD5, &ask, 0, erase_time(size) + secs(10))?;
        match body.len() {
            32 => Ok(String::from_utf8_lossy(&body).to_lowercase()),
            16 => Ok(hex::encode(body)),
            n => bail!("unexpected MD5 answer ({n} bytes)"),
        }
    }

    pub fn hard_reset(&mut self) {
        if !self.secure_download && self.chip != "ESP32" {
            match self.watchdog_reset() {
                Ok(()) => return sleep_ms(500),
                Err(e) => (self.log)(&format!("Watchdog reset failed: {e:#}; trying DTR/RTS reset")),
            }
        }
        // Not the classic reset: that holds DTR high while the chip leaves
        // reset, which is the strap for download mode.
        self.reset_into_app();
    }

    /// Stops the RTC (LP) watchdog and lets the super watchdog feed itself, on
    /// an ESP32-C3/C6 over USB Serial/JTAG.
    fn disable_watchdogs(&mut self) -> Result<()> {
        let (cfg, prot, swd, swd_prot, swd_key, feed) = match self.chip.as_str() {
            "ESP32-C3" => (0x6000_8090, 0x6000_80A8, 0x6000_80AC, 0x6000_80B0, 0x8F1D_312A, 1 << 31),
            "ESP32-C6" => (C6_WDT, C6_WDT + 0x18, C6_WDT + 0x1C, C6_WDT + 0x20, WDT_KEY, 1 << 18),
            _ => return Ok(()),
        };
        self.write_reg(prot, WDT_KEY)?;
        self.write_reg(cfg, 0)?;
        self.write_reg(prot, 0)?;
        self.write_reg(swd_prot, swd_key)?;
        let v = self.read_reg(swd)?;
        self.write_reg(swd, v | feed)?;
        self.write_reg(swd_prot, 0)
    }

    fn watchdog_reset(&mut self) -> Result<()> {
        let (cfg0, cfg1, prot) = match self.chip.as_str() {
            "ESP32-C3" => (0x6000_8090, 0x6000_8094, 0x6000_80A8),
            "ESP32-C6" => (C6_WDT, C6_WDT + 4, C6_WDT + 0x18),
            _ => {
                self.write_mask(0x6000_812C, 0, 1)?;
                (0x6000_8098, 0x6000_809C, 0x6000_80B0)
            }
        };
        // Without this the C3 restarts from the watchdog straight back into
        // the ROM loader; with it the board boots its firmware.
        self.disable_watchdogs()?;
        self.write_reg(prot, WDT_KEY)?;
        self.write_reg(cfg1, 5000)?;
        self.write_reg(cfg0, 1 << 31 | 5 << 28 | 1 << 8 | 2)
    }
}
