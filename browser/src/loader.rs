//! The ROM loader of an ESP32, to put firmware on a board that has none.

use crate::cable::Cable;
use crate::port::SerialPort;
use crate::wait::{now, secs, sleep};
use anyhow::{Context, Result, bail};
use espcrypt_shared::board::supported_chip;
use espcrypt_shared::firmware as fw;
use std::io::Write;
use std::rc::Rc;
use std::time::Duration;

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().expect("4 bytes")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reset {
    Manual,
    UsbJtag,
    Classic,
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

pub struct Loader {
    port: Rc<Cable>,
    rx: Vec<u8>,
    pub chip: String,
    pub mac: String,
    pub flash_len: usize,
    pub security_known: bool,
    pub secure_boot: bool,
    pub flash_encrypted: bool,
    pub secure_download: bool,
    pub chip_key: bool,
    pub own_keys: bool,
}

impl Loader {
    /// Opens the ROM loader of the board on a port.
    pub async fn connect(port: &SerialPort) -> Result<Loader> {
        let mut l = Loader {
            port: Cable::open(port, 115_200).await?,
            rx: Vec::new(),
            chip: String::new(),
            mac: String::new(),
            flash_len: 0,
            security_known: false,
            secure_boot: false,
            flash_encrypted: false,
            secure_download: false,
            chip_key: false,
            own_keys: false,
        };
        let done = l.start(port.bridge()).await;
        if done.is_err() {
            // The resets may have left the chip in its loader; a board without a
            // button in reach would stay stuck there.
            l.reset_into_app().await;
            l.port.close().await;
        }
        done.map(|()| l)
    }

    async fn start(&mut self, bridge: bool) -> Result<()> {
        let ways = if bridge { [Reset::Classic, Reset::UsbJtag, Reset::Manual] } else { [Reset::UsbJtag, Reset::Classic, Reset::Manual] };
        for way in ways {
            self.reset(way).await;
            if self.sync(6).await {
                self.detect().await?;
                if bridge {
                    self.change_baud(460_800).await?;
                }
                return Ok(());
            }
        }
        bail!("no connection to the ROM bootloader. Hold BOOT, tap RESET, release BOOT and try again")
    }

    pub async fn close(self) {
        self.port.close().await;
    }

    /// Restarts the chip with the boot strap released, so it boots its flashed
    /// firmware and not the ROM loader.
    pub async fn reset_into_app(&mut self) {
        self.port.dtr(false).await;
        self.port.rts(true).await;
        sleep(200).await;
        self.port.rts(false).await;
        self.port.dtr(false).await;
        sleep(200).await;
    }

    async fn reset(&mut self, mode: Reset) {
        let p = &self.port;
        match mode {
            Reset::UsbJtag => {
                p.rts(false).await;
                p.dtr(false).await;
                sleep(100).await;
                p.dtr(true).await;
                p.rts(false).await;
                sleep(100).await;
                p.rts(true).await;
                p.dtr(false).await;
                p.rts(true).await;
                sleep(100).await;
                p.dtr(false).await;
                p.rts(false).await;
            }
            Reset::Classic => {
                p.dtr(false).await;
                p.rts(true).await;
                sleep(100).await;
                p.dtr(true).await;
                p.rts(false).await;
                sleep(50).await;
                p.dtr(false).await;
            }
            Reset::Manual => sleep(50).await,
        }
        sleep(50).await;
        p.forget_input();
        self.rx.clear();
    }

    async fn sync(&mut self, attempts: usize) -> bool {
        let payload = [&[0x07, 0x07, 0x12, 0x20][..], &[0x55; 32]].concat();
        for _ in 0..attempts {
            if self.command(SYNC, &payload, 0, Duration::from_millis(150)).await.is_ok() {
                for _ in 0..8 {
                    if self.frame(Duration::from_millis(50)).await.is_err() {
                        break;
                    }
                }
                return true;
            }
        }
        false
    }

    async fn frame(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let end = now() + timeout.as_millis() as f64;
        loop {
            while let Some(start) = self.rx.iter().position(|b| *b == 0xC0) {
                let Some(len) = self.rx[start + 1..].iter().position(|b| *b == 0xC0) else { break };
                let raw = self.rx[start + 1..start + 1 + len].to_vec();
                self.rx.drain(..start + 1 + len);
                if !raw.is_empty() {
                    return Ok(unslip(&raw));
                }
            }
            let left = end - now();
            if left <= 0.0 {
                bail!("timeout");
            }
            let got = self.port.read(Duration::from_millis(left.clamp(1.0, 1000.0) as u64)).await?;
            self.rx.extend(got);
        }
    }

    async fn command(&mut self, op: u8, data: &[u8], check: u32, timeout: Duration) -> Result<(u32, Vec<u8>)> {
        let mut pkt = vec![0, op];
        pkt.extend((data.len() as u16).to_le_bytes());
        pkt.extend(check.to_le_bytes());
        pkt.extend(data);
        self.port.write(&slip(&pkt), secs(5)).await?;
        let end = now() + timeout.as_millis() as f64;
        loop {
            let f = self.frame(Duration::from_millis((end - now()).max(0.0) as u64)).await?;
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

    async fn read_reg(&mut self, addr: u32) -> Result<u32> {
        Ok(self.command(READ_REG, &words(&[addr]), 0, secs(3)).await?.0)
    }

    async fn write_reg(&mut self, addr: u32, val: u32) -> Result<()> {
        self.write_mask(addr, val, u32::MAX).await
    }

    async fn write_mask(&mut self, addr: u32, val: u32, mask: u32) -> Result<()> {
        self.command(WRITE_REG, &words(&[addr, val, mask, 0]), 0, secs(3)).await.map(drop)
    }

    async fn detect(&mut self) -> Result<()> {
        if let Ok((_, info)) = self.command(SECURITY_INFO, &[], 0, secs(3)).await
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
            let magic = self.read_reg(0x4000_1000).await.context("chip not recognized")?;
            self.chip = match magic {
                0x00F0_1D83 => "ESP32".into(),
                0x0000_07C6 => "ESP32-S2".into(),
                0x0000_0009 => "ESP32-S3".into(),
                0x6921_506F | 0x1B31_506F => "ESP32-C3".into(),
                0x2CE0_806F => "ESP32-C6".into(),
                _ => format!("unknown (0x{magic:08X})"),
            };
        }
        if !supported_chip(&self.chip) {
            bail!("this tool supports ESP32, ESP32-S3, ESP32-C3 and ESP32-C6 (found: {})", self.chip);
        }
        if self.chip == "ESP32" {
            // Its ROM does not tell; the eFuses do.
            let (crypt, boot) = (self.read_reg(EFUSE).await?, self.read_reg(EFUSE + 0x18).await?);
            self.flash_encrypted = (crypt >> 20 & 0x7F).count_ones() % 2 == 1;
            self.secure_boot = boot >> 4 & 3 != 0;
            self.security_known = true;
        }
        let params = |len: usize| words(&[0, len as u32, 64 * 1024, SECTOR as u32, 256, 0xFFFF]);
        if self.secure_download {
            // The ROM only takes the commands that write the flash: no
            // registers, so no MAC, no flash size and no watchdogs.
            self.command(SPI_ATTACH, &[0; 8], 0, secs(3)).await.context("attaching SPI flash failed")?;
            self.flash_len = 4 << 20;
            let _ = self.command(SPI_PARAMS, &params(self.flash_len), 0, secs(3)).await;
            return Ok(());
        }
        let mac = match self.chip.as_str() {
            "ESP32" => EFUSE + 4,
            "ESP32-C3" => 0x6000_8844,
            "ESP32-C6" => 0x600B_0844,
            _ => 0x6000_7044,
        };
        if let (Ok(a), Ok(b)) = (self.read_reg(mac).await, self.read_reg(mac + 4).await) {
            let bytes = [&b.to_be_bytes()[2..], &a.to_be_bytes()].concat();
            self.mac = bytes.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":");
        }
        // Like esptool: on C3/C6 the RTC WDT and super watchdog survive the
        // USB Serial/JTAG reset into the ROM loader.
        let _ = self.disable_watchdogs().await;
        self.command(SPI_ATTACH, &[0; 8], 0, secs(3)).await.context("attaching SPI flash failed")?;
        if let Ok([_, _, size, _]) = self.jedec().await
            && (0x10..=0x1A).contains(&size)
        {
            self.flash_len = 1 << size;
        }
        if self.flash_len == 0 {
            self.flash_len = 4 << 20;
        }
        self.command(SPI_PARAMS, &params(self.flash_len), 0, secs(3)).await.context("setting SPI flash parameters failed")?;
        Ok(())
    }

    /// Asks the flash chip who it is.
    async fn jedec(&mut self) -> Result<[u8; 4]> {
        let at = |spi: u32, r: [u32; 5]| (spi, spi + r[0], spi + r[1], spi + r[2], spi + r[3], spi + r[4]);
        let (cmd, usr, usr1, usr2, miso_len, w0) = match self.chip.as_str() {
            "ESP32" => at(0x3FF4_2000, [0x1C, 0x20, 0x24, 0x2C, 0x80]),
            "ESP32-C6" => at(0x6000_3000, [0x18, 0x1C, 0x20, 0x28, 0x58]),
            _ => at(0x6000_2000, [0x18, 0x1C, 0x20, 0x28, 0x58]),
        };
        let old = self.read_reg(usr).await?;
        let old2 = self.read_reg(usr2).await.unwrap_or(0);
        let out = async {
            self.write_reg(miso_len, 23).await?;
            let _ = self.write_reg(usr1, 0).await;
            self.write_reg(usr, 1 << 31 | 1 << 28).await?;
            self.write_reg(usr2, 7 << 28 | 0x9F).await?;
            self.write_reg(cmd, 1 << 18).await?;
            for _ in 0..22 {
                if self.read_reg(cmd).await? & 1 << 18 == 0 {
                    return Ok(self.read_reg(w0).await?.to_le_bytes());
                }
            }
            bail!("SPI command not responding")
        }
        .await;
        let _ = self.write_reg(usr, old).await;
        let _ = self.write_reg(usr2, old2).await;
        out
    }

    pub async fn change_baud(&mut self, baud: u32) -> Result<()> {
        self.command(CHANGE_BAUD, &words(&[baud, 0]), 0, secs(3)).await?;
        self.port.set_baud(baud).await?;
        sleep(50).await;
        self.port.forget_input();
        self.rx.clear();
        Ok(())
    }

    async fn send_block(&mut self, op: u8, seq: usize, block: &[u8], timeout: Duration) -> Result<()> {
        let payload = [&words(&[block.len() as u32, seq as u32, 0, 0])[..], block].concat();
        let check = block.iter().fold(0xEF, |a, b| a ^ u32::from(*b));
        let mut last = Ok(());
        for _ in 0..3 {
            last = self.command(op, &payload, check, timeout).await.map(drop);
            if last.is_ok() {
                break;
            }
        }
        last
    }

    pub async fn write_flash(&mut self, data: &[u8], offset: usize, progress: &dyn Fn(usize, usize)) -> Result<()> {
        if offset + data.len() > self.flash_len {
            bail!("image ({} bytes at 0x{offset:X}) is larger than the flash ({} bytes)", data.len(), self.flash_len);
        }
        if !offset.is_multiple_of(SECTOR) {
            bail!("offset must be a multiple of 0x1000");
        }
        if self.secure_download {
            return self.write_plain(data, offset, progress).await;
        }
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        z.write_all(data)?;
        let c = z.finish()?;
        let blocks = c.len().div_ceil(BLOCK);
        let erase = data.len().next_multiple_of(SECTOR);
        let begin = [erase as u32, blocks as u32, BLOCK as u32, offset as u32, 0];
        // The last one is about encryption, which the first ESP32 does not know.
        let begin = words(if self.chip == "ESP32" { &begin[..4] } else { &begin });
        self.command(DEFL_BEGIN, &begin, 0, erase_time(erase)).await.context("flash begin")?;
        for (seq, block) in c.chunks(BLOCK).enumerate() {
            self.send_block(DEFL_DATA, seq, block, secs(30)).await.with_context(|| format!("block {seq}"))?;
            progress(data.len() * (seq + 1) / blocks, data.len());
        }
        let got = self.flash_md5(offset, data.len()).await.context("verification")?;
        let want = hex::encode(<md5::Md5 as md5::Digest>::digest(data));
        if got != want {
            bail!("verification failed: MD5 {got}, expected {want}");
        }
        Ok(())
    }

    /// For secure download mode: the ROM there takes no compressed data and
    /// gives no MD5 back. Every block has a checksum, and the chip checks the
    /// signature of the firmware as it starts.
    async fn write_plain(&mut self, data: &[u8], offset: usize, progress: &dyn Fn(usize, usize)) -> Result<()> {
        const PIECE: usize = 256 << 10;
        for (i, part) in data.chunks(PIECE).enumerate() {
            let at = i * PIECE;
            let erase = part.len().next_multiple_of(SECTOR);
            let begin = words(&[erase as u32, part.len().div_ceil(BLOCK) as u32, BLOCK as u32, (offset + at) as u32, 0]);
            self.command(FLASH_BEGIN, &begin, 0, erase_time(erase)).await.with_context(|| format!("flash begin at 0x{:X}", offset + at))?;
            for (seq, piece) in part.chunks(BLOCK).enumerate() {
                let mut block = [0xFF; BLOCK];
                block[..piece.len()].copy_from_slice(piece);
                self.send_block(FLASH_DATA, seq, &block, secs(10)).await
                    .with_context(|| format!("writing at 0x{:X}", offset + at + seq * BLOCK))?;
                progress((at + (seq + 1) * BLOCK).min(data.len()), data.len());
            }
        }
        Ok(())
    }

    pub async fn flash_md5(&mut self, offset: usize, size: usize) -> Result<String> {
        let ask = words(&[offset as u32, size as u32, 0, 0]);
        let (_, body) = self.command(SPI_MD5, &ask, 0, erase_time(size) + secs(10)).await?;
        match body.len() {
            32 => Ok(String::from_utf8_lossy(&body).to_lowercase()),
            16 => Ok(hex::encode(body)),
            n => bail!("unexpected MD5 answer ({n} bytes)"),
        }
    }

    pub async fn hard_reset(&mut self) {
        if !self.secure_download && self.chip != "ESP32" {
            if self.watchdog_reset().await.is_ok() {
                return sleep(500).await;
            }
        }
        // Not the classic reset: that holds DTR high while the chip leaves
        // reset, which is the strap for download mode.
        self.reset_into_app().await;
    }

    /// Stops the RTC (LP) watchdog and lets the super watchdog feed itself, on
    /// an ESP32-C3/C6 over USB Serial/JTAG.
    async fn disable_watchdogs(&mut self) -> Result<()> {
        let (cfg, prot, swd, swd_prot, swd_key, feed) = match self.chip.as_str() {
            "ESP32-C3" => (0x6000_8090, 0x6000_80A8, 0x6000_80AC, 0x6000_80B0, 0x8F1D_312A, 1 << 31),
            "ESP32-C6" => (C6_WDT, C6_WDT + 0x18, C6_WDT + 0x1C, C6_WDT + 0x20, WDT_KEY, 1 << 18),
            _ => return Ok(()),
        };
        self.write_reg(prot, WDT_KEY).await?;
        self.write_reg(cfg, 0).await?;
        self.write_reg(prot, 0).await?;
        self.write_reg(swd_prot, swd_key).await?;
        let v = self.read_reg(swd).await?;
        self.write_reg(swd, v | feed).await?;
        self.write_reg(swd_prot, 0).await
    }

    async fn watchdog_reset(&mut self) -> Result<()> {
        let (cfg0, cfg1, prot) = match self.chip.as_str() {
            "ESP32-C3" => (0x6000_8090, 0x6000_8094, 0x6000_80A8),
            "ESP32-C6" => (C6_WDT, C6_WDT + 4, C6_WDT + 0x18),
            _ => {
                self.write_mask(0x6000_812C, 0, 1).await?;
                (0x6000_8098, 0x6000_809C, 0x6000_80B0)
            }
        };
        // Without this the C3 restarts from the watchdog straight back into
        // the ROM loader; with it the board boots its firmware.
        self.disable_watchdogs().await?;
        self.write_reg(prot, WDT_KEY).await?;
        self.write_reg(cfg1, 5000).await?;
        self.write_reg(cfg0, 1 << 31 | 5 << 28 | 1 << 8 | 2).await
    }
}

/// Why nothing can be installed on this chip, see check_loader of the app.
pub fn check(l: &Loader) -> Result<()> {
    if !l.security_known {
        bail!("could not read ROM security state; refusing to erase or flash this device");
    }
    if l.flash_encrypted {
        bail!("flash encryption is on: this chip cannot be erased or installed again");
    }
    if l.secure_boot && !l.own_keys {
        bail!("secure boot of another maker is on: this chip does not start espcrypt");
    }
    Ok(())
}

/// Erases all of the flash that espcrypt uses and writes a factory image.
pub async fn install(l: &mut Loader, data: &[u8], progress: &dyn Fn(usize, usize)) -> Result<()> {
    check(l)?;
    fw::check_factory_image(data, &l.chip)?;
    if !fw::factory_bootable(data) {
        return Err(fw::not_bootable(&format!("The factory image for {}", l.chip)));
    }
    if data.len() > l.flash_len {
        bail!("factory image is {} MB but this board has {} MB flash", data.len().div_ceil(1 << 20), l.flash_len >> 20);
    }
    if l.chip_key && !fw::knows_chip_key(data) {
        bail!(fw::TOO_OLD_FOR_SEALED);
    }
    let mut whole = data.to_vec();
    whole.resize(data.len().max(l.flash_len.min(4 << 20)), 0xFF);
    // With secure boot the chip only starts the signed bootloader it has.
    let from = if l.secure_boot { 0x8000 } else { 0 };
    l.write_flash(&whole[from..], from, progress).await
}
