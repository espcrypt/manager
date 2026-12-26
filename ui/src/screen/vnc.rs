//! The connection with the screen of QEMU: VNC (RFC 6143) over its socket. The
//! picture comes as it is: both ends are on this computer.

use super::{Cursor, Part, Picture, Source, keys};
use egui::{Color32, ColorImage};
use espcrypt_core::machine::socket::{self, Socket};
use espcrypt_core::{Result, bail};
use parking_lot::Mutex;
use std::io::{BufReader, Read, Write};
use std::net::Shutdown;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

const RAW: i32 = 0;
const SIZE: i32 = -223;
const CURSOR: i32 = -239;
const EXTENDED_KEYS: i32 = -258;
const SIZES: i32 = -308;
const ALPHA_CURSOR: i32 = -314;
/// No screen is larger, and nothing may ask for more memory.
const MOST: usize = 16384;

struct Points {
    width: usize,
    all: Mutex<Vec<Color32>>,
}

impl Source for Points {
    fn read(&self, p: Part) -> Vec<Color32> {
        let all = self.all.lock();
        (p.y..p.y + p.h).flat_map(|y| &all[y * self.width + p.x..][..p.w]).copied().collect()
    }
}

struct Inner {
    socket: Socket,
    to: Mutex<Sender<Vec<u8>>>,
    /// The picture comes another way; only the mouse is still asked for here.
    paused: AtomicBool,
    extended: AtomicBool,
    /// The number of the screen, once the machine lets us choose a size.
    screen: AtomicU32,
    sizes: AtomicBool,
    gone: AtomicBool,
}

pub struct Vnc(Arc<Inner>);

impl Drop for Vnc {
    fn drop(&mut self) {
        let _ = self.0.socket.shutdown(Shutdown::Both);
    }
}

impl Vnc {
    /// Connects; the picture follows by itself.
    pub fn open(path: &Path, to: Arc<Picture>) -> Result<Vnc> {
        let socket = socket::connect(path, Duration::from_secs(5))?;
        socket.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut from = BufReader::with_capacity(1 << 18, socket.try_clone()?);
        let size = greet(&mut from, &socket)?;
        socket.set_read_timeout(None)?;

        let (tx, rx) = channel::<Vec<u8>>();
        let inner = Arc::new(Inner {
            socket,
            to: Mutex::new(tx),
            paused: AtomicBool::new(false),
            extended: AtomicBool::new(false),
            screen: AtomicU32::new(0),
            sizes: AtomicBool::new(false),
            gone: AtomicBool::new(false),
        });
        let mut out = inner.socket.try_clone()?;
        std::thread::spawn(move || {
            for b in rx {
                if out.write_all(&b).is_err() {
                    return;
                }
            }
        });
        inner.say(vec![0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
        let kinds = [RAW, SIZE, SIZES, ALPHA_CURSOR, CURSOR, EXTENDED_KEYS];
        let mut m = vec![2, 0, 0, kinds.len() as u8];
        m.extend(kinds.iter().flat_map(|k| k.to_be_bytes()));
        inner.say(m);
        let me = inner.clone();
        std::thread::spawn(move || {
            let mut r = Reader { from, inner: me.clone(), to: to.clone(), points: Arc::new(Points { width: 0, all: Mutex::default() }), size: [0, 0] };
            r.resize(size);
            me.ask(false, size);
            // It ends when the machine stops, or when this side closes.
            while r.next().is_ok() {}
            me.gone.store(true, SeqCst);
            to.wake();
        });
        Ok(Vnc(inner))
    }

    pub fn gone(&self) -> bool {
        self.0.gone.load(SeqCst)
    }

    /// The picture itself comes from somewhere else now, or no longer.
    pub fn pause(&self, on: bool, size: [usize; 2]) {
        if self.0.paused.swap(on, SeqCst) && !on {
            self.0.ask(false, size);
        }
    }

    pub fn pointer(&self, buttons: u8, x: u16, y: u16) {
        let mut m = vec![5, buttons];
        m.extend([x, y].iter().flat_map(|n| n.to_be_bytes()));
        self.0.say(m);
    }

    /// typed is the character as X11 counts it, or 0.
    pub fn key(&self, scan: u16, typed: u32, down: bool) {
        self.0.key(scan, typed, down);
    }

    pub fn ctrl_alt_del(&self) {
        let all = ["ControlLeft", "AltLeft", "Delete"].map(|c| keys::scan(c).unwrap_or(0));
        for k in all {
            self.key(k, 0, true);
        }
        for k in all.into_iter().rev() {
            self.key(k, 0, false);
        }
    }

    /// Types a text. False when it has characters that are not on an American keyboard.
    pub fn type_text(&self, text: &str) -> bool {
        let Some(l) = keys::presses(text) else { return false };
        let me = self.0.clone();
        std::thread::spawn(move || {
            const SHIFT: u16 = 0x2a;
            for (scan, shift) in l {
                if shift {
                    me.key(SHIFT, 0, true);
                }
                me.key(scan, 0, true);
                me.key(scan, 0, false);
                if shift {
                    me.key(SHIFT, 0, false);
                }
                // The machine takes a few keys at a time.
                std::thread::sleep(Duration::from_millis(12));
            }
        });
        true
    }

    /// Asks the machine for a screen of this size. False when it cannot do that (yet).
    pub fn fit(&self, w: u16, h: u16) -> bool {
        if !self.0.sizes.load(SeqCst) || w == 0 || h == 0 {
            return false;
        }
        let mut m = vec![251, 0];
        m.extend([w, h].iter().flat_map(|n| n.to_be_bytes()));
        m.extend([1, 0]);
        m.extend(self.0.screen.load(SeqCst).to_be_bytes());
        m.extend([0, 0, w, h].iter().flat_map(|n: &u16| n.to_be_bytes()));
        m.extend([0; 4]);
        self.0.say(m);
        true
    }
}

impl Inner {
    fn say(&self, m: Vec<u8>) {
        let _ = self.to.lock().send(m);
    }

    /// Asks for what is new, or for everything.
    fn ask(&self, new: bool, size: [usize; 2]) {
        if !self.paused.load(SeqCst) {
            let mut m = vec![3, u8::from(new), 0, 0, 0, 0];
            m.extend(size.iter().flat_map(|n| (*n as u16).to_be_bytes()));
            self.say(m);
        }
    }

    fn key(&self, scan: u16, typed: u32, down: bool) {
        if self.extended.load(SeqCst) {
            let scan = if scan >> 8 == 0xe0 { u32::from(scan & 0x7f) | 0x80 } else { u32::from(scan) };
            let mut m = vec![255, 0, 0, u8::from(down)];
            m.extend([typed, scan].iter().flat_map(|n| n.to_be_bytes()));
            self.say(m);
        } else if typed != 0 {
            let mut m = vec![4, u8::from(down), 0, 0];
            m.extend(typed.to_be_bytes());
            self.say(m);
        }
    }
}

fn take<const N: usize>(from: &mut impl Read) -> std::io::Result<[u8; N]> {
    let mut b = [0; N];
    from.read_exact(&mut b)?;
    Ok(b)
}

fn u16_of(b: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([b[0], b[1]]))
}

/// The first words of both sides. Gives the size of the screen.
fn greet(from: &mut impl Read, mut to: &Socket) -> Result<[usize; 2]> {
    if !take::<12>(from)?.starts_with(b"RFB ") {
        bail!("this is not the screen of a machine");
    }
    to.write_all(b"RFB 003.008\n")?;
    let n = take::<1>(from)?[0];
    let mut kinds = vec![0; n.into()];
    from.read_exact(&mut kinds)?;
    // The socket is in a folder that only this user can open, so no password.
    if !kinds.contains(&1) {
        bail!("the screen of the machine asks for a password");
    }
    to.write_all(&[1])?;
    if take::<4>(from)? != [0; 4] {
        bail!("the machine does not show its screen");
    }
    to.write_all(&[1])?;
    let head = take::<24>(from)?;
    let name = u32::from_be_bytes([head[20], head[21], head[22], head[23]]);
    std::io::copy(&mut from.take(name.into()), &mut std::io::sink())?;
    Ok([u16_of(&head), u16_of(&head[2..])])
}

struct Reader {
    from: BufReader<Socket>,
    inner: Arc<Inner>,
    to: Arc<Picture>,
    points: Arc<Points>,
    size: [usize; 2],
}

impl Reader {
    fn resize(&mut self, size: [usize; 2]) {
        self.size = size;
        self.points = Arc::new(Points { width: size[0], all: Mutex::new(vec![Color32::BLACK; size[0] * size[1]]) });
        if !self.inner.paused.load(SeqCst) {
            self.to.show(size, self.points.clone());
        }
    }

    fn next(&mut self) -> Result<()> {
        match take::<1>(&mut self.from)?[0] {
            0 => {
                let n = u16_of(&take::<3>(&mut self.from)?[1..]);
                let mut other = false;
                for _ in 0..n {
                    other |= self.part()?;
                }
                self.inner.ask(!other, self.size);
            }
            // The bell; a text on the clipboard of the machine.
            2 => {}
            3 => {
                let b = take::<7>(&mut self.from)?;
                let n = u32::from_be_bytes([b[3], b[4], b[5], b[6]]);
                std::io::copy(&mut (&mut self.from).take(n.into()), &mut std::io::sink())?;
            }
            n => bail!("the machine said {n}, which is not known here"),
        }
        Ok(())
    }

    /// One part of an update. True when the screen has another size.
    fn part(&mut self) -> Result<bool> {
        let b = take::<12>(&mut self.from)?;
        let p = Part { x: u16_of(&b), y: u16_of(&b[2..]), w: u16_of(&b[4..]), h: u16_of(&b[6..]) };
        if p.w > MOST || p.h > MOST {
            bail!("this picture is too large");
        }
        match i32::from_be_bytes([b[8], b[9], b[10], b[11]]) {
            RAW => self.points(p)?,
            SIZE => {
                self.resize([p.w, p.h]);
                return Ok(true);
            }
            SIZES => {
                let n = take::<4>(&mut self.from)?[0];
                for i in 0..n {
                    let s = take::<16>(&mut self.from)?;
                    if i == 0 {
                        self.inner.screen.store(u32::from_be_bytes([s[0], s[1], s[2], s[3]]), SeqCst);
                    }
                }
                if !self.inner.sizes.swap(true, SeqCst) {
                    self.to.wake();
                }
                // y tells that a size was refused; then nothing changed.
                if p.y == 0 && [p.w, p.h] != self.size {
                    self.resize([p.w, p.h]);
                    return Ok(true);
                }
            }
            EXTENDED_KEYS => self.inner.extended.store(true, SeqCst),
            kind @ (CURSOR | ALPHA_CURSOR) => self.cursor(p, kind)?,
            n => bail!("the machine sent a picture of kind {n}, which is not known here"),
        }
        Ok(false)
    }

    fn points(&mut self, p: Part) -> Result<()> {
        if p.x + p.w > self.size[0] || p.y + p.h > self.size[1] {
            bail!("the machine sent something outside its screen");
        }
        let mut line = vec![0; p.w * 4];
        for y in p.y..p.y + p.h {
            self.from.read_exact(&mut line)?;
            let mut all = self.points.all.lock();
            for (to, c) in all[y * self.size[0] + p.x..][..p.w].iter_mut().zip(line.as_chunks::<4>().0) {
                *to = Color32::from_rgb(c[0], c[1], c[2]);
            }
        }
        if !self.inner.paused.load(SeqCst) {
            self.to.changed(p);
        }
        Ok(())
    }

    fn cursor(&mut self, p: Part, kind: i32) -> Result<()> {
        if p.w > 512 || p.h > 512 {
            bail!("the mouse of the machine is too large");
        }
        if kind == ALPHA_CURSOR && take::<4>(&mut self.from)? != [0; 4] {
            bail!("the machine sent its mouse in a way that is not known here");
        }
        let mut b = vec![0; p.w * p.h * 4];
        self.from.read_exact(&mut b)?;
        let points: Vec<Color32> = if kind == ALPHA_CURSOR {
            b.as_chunks::<4>().0.iter().map(|c| Color32::from_rgba_premultiplied(c[0], c[1], c[2], c[3])).collect()
        } else {
            let wide = p.w.div_ceil(8);
            let mut mask = vec![0; wide * p.h];
            self.from.read_exact(&mut mask)?;
            let seen = |i: usize| mask[i / p.w * wide + i % p.w / 8] & (0x80 >> (i % p.w % 8)) != 0;
            b.as_chunks::<4>().0.iter().enumerate().map(|(i, c)| if seen(i) { Color32::from_rgb(c[0], c[1], c[2]) } else { Color32::TRANSPARENT }).collect()
        };
        self.to.cursor(Cursor { image: ColorImage::new([p.w, p.h], points), hot: [p.x, p.y] });
        Ok(())
    }
}
