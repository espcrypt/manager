//! The little of D-Bus that the screen of QEMU needs, over a socket of its own.

use anyhow::{Result, bail};
use std::io::{Read, Write};

#[derive(Default)]
pub struct Message {
    pub kind: u8,
    pub serial: u32,
    /// The question that this answers.
    pub answers: u32,
    pub wants_answer: bool,
    pub member: String,
    pub signature: String,
    pub body: Vec<u8>,
}

pub const CALL: u8 = 1;
pub const ANSWER: u8 = 2;
pub const ERROR: u8 = 3;

/// Puts values one after the other, each at a multiple of its own size.
#[derive(Default)]
pub struct Out(pub Vec<u8>);

impl Out {
    pub fn align(&mut self, n: usize) {
        self.0.resize(self.0.len().next_multiple_of(n), 0);
    }

    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.align(2);
        self.0.extend(v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.align(4);
        self.0.extend(v.to_le_bytes());
    }

    pub fn text(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend(s.as_bytes());
        self.0.push(0);
    }

    pub fn signature(&mut self, s: &str) {
        self.u8(s.len() as u8);
        self.0.extend(s.as_bytes());
        self.0.push(0);
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend(b);
    }

    /// A list; each is how large one of it is aligned.
    pub fn list(&mut self, each: usize, f: impl FnOnce(&mut Out)) {
        self.u32(0);
        let at = self.0.len() - 4;
        self.align(each);
        let from = self.0.len();
        f(self);
        let n = (self.0.len() - from) as u32;
        self.0[at..at + 4].copy_from_slice(&n.to_le_bytes());
    }
}

pub struct In<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> In<'a> {
    pub fn new(b: &'a [u8]) -> In<'a> {
        In { b, at: 0 }
    }

    pub fn take(&mut self, align: usize, n: usize) -> Result<&'a [u8]> {
        let from = self.at.next_multiple_of(align);
        let Some(s) = from.checked_add(n).and_then(|to| self.b.get(from..to)) else { bail!("a message is too short") };
        self.at = from + n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1, 1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4, 4)?.try_into()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8, 8)?.try_into()?))
    }

    /// A number that must not be below zero, such as a place on the screen.
    pub fn count(&mut self) -> Result<usize> {
        Ok(usize::try_from(self.u32()? as i32)?)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(1, n)
    }

    fn text(&mut self) -> Result<String> {
        let s = String::from_utf8_lossy(self.bytes()?).into_owned();
        self.u8()?;
        Ok(s)
    }

    fn signature(&mut self) -> Result<String> {
        let n = self.u8()?.into();
        let s = String::from_utf8_lossy(self.take(1, n)?).into_owned();
        self.u8()?;
        Ok(s)
    }
}

/// Signs in without a name: the other side gave us this socket itself.
pub fn sign_in(mut c: impl Read + Write) -> Result<()> {
    c.write_all(b"\0AUTH ANONYMOUS 657370\r\n")?;
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        let mut b = [0];
        c.read_exact(&mut b)?;
        line.push(b[0]);
        if line.len() > 1000 {
            break;
        }
    }
    if !line.starts_with(b"OK") {
        bail!("the machine did not let us in");
    }
    Ok(c.write_all(b"BEGIN\r\n")?)
}

fn message(kind: u8, serial: u32, fields: impl FnOnce(&mut Out), signature: &str, body: &[u8]) -> Vec<u8> {
    let mut o = Out(vec![b'l', kind, 0, 1]);
    o.u32(body.len() as u32);
    o.u32(serial);
    o.list(8, |o| {
        fields(o);
        if !signature.is_empty() {
            field(o, 8, "g", |o| o.signature(signature));
        }
    });
    o.align(8);
    o.0.extend(body);
    o.0
}

fn field(o: &mut Out, code: u8, kind: &str, value: impl FnOnce(&mut Out)) {
    o.align(8);
    o.u8(code);
    o.signature(kind);
    value(o);
}

pub fn call(serial: u32, path: &str, interface: &str, member: &str, signature: &str, body: &[u8]) -> Vec<u8> {
    message(CALL, serial, |o| {
        field(o, 1, "o", |o| o.text(path));
        field(o, 2, "s", |o| o.text(interface));
        field(o, 3, "s", |o| o.text(member));
    }, signature, body)
}

pub fn answer(serial: u32, to: u32, signature: &str, body: &[u8]) -> Vec<u8> {
    message(ANSWER, serial, |o| field(o, 5, "u", |o| o.u32(to)), signature, body)
}

pub fn read(from: &mut impl Read) -> Result<Message> {
    const MOST: usize = 1 << 28;
    let mut head = [0; 16];
    from.read_exact(&mut head)?;
    if head[0] != b'l' {
        bail!("a message in another order");
    }
    let n = |i: usize| u32::from_le_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
    let (body, fields) = (n(4) as usize, n(12) as usize);
    if body > MOST || fields > 1 << 20 {
        bail!("a message is too large");
    }
    let mut m = Message { kind: head[1], serial: n(8), wants_answer: head[2] & 1 == 0, ..Default::default() };
    let mut b = vec![0; fields.next_multiple_of(8)];
    from.read_exact(&mut b)?;
    let mut i = In::new(&b[..fields]);
    while i.at.next_multiple_of(8) < fields {
        i.take(8, 0)?;
        let code = i.u8()?;
        match (code, &*i.signature()?) {
            (3, "s") => m.member = i.text()?,
            (8, "g") => m.signature = i.signature()?,
            (5, "u") => m.answers = i.u32()?,
            (_, "s" | "o") => drop(i.text()?),
            (_, "g") => drop(i.signature()?),
            (_, "u") => drop(i.u32()?),
            _ => bail!("a message with something unknown"),
        }
    }
    m.body = vec![0; body];
    from.read_exact(&mut m.body)?;
    Ok(m)
}
