//! How the logins are written to the board: every text once, all of it packed
//! with a Huffman code, and then the accounts as numbers of those texts.

use super::*;
use anyhow::anyhow;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

const MAGIC: &[u8] = b"EPW\x01";
const MAX_BYTES: usize = 160 * 1024;
/// Times are counted from here.
const EPOCH: i64 = 1_735_689_600;

const URLS: u64 = 1 << 6;
const TOTP: u64 = 1 << 7;
const FIELDS: u64 = 1 << 8;

fn damaged() -> anyhow::Error {
    anyhow!("the password store is damaged")
}

impl Account {
    /// The texts that each have a flag of their own, in the order of the flags.
    fn texts(&self) -> [&str; 6] {
        [&self.title, &self.username, &self.email, &self.password, &self.notes, &self.folder]
    }

    fn texts_mut(&mut self) -> [&mut String; 6] {
        [&mut self.title, &mut self.username, &mut self.email, &mut self.password, &mut self.notes, &mut self.folder]
    }
}

fn number(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Every text with its number, the ones used most first.
fn texts(db: &Passwords) -> (Vec<&str>, HashMap<&str, u64>) {
    let mut seen: HashMap<&str, (usize, usize)> = HashMap::new();
    let mut see = |s| {
        let n = seen.len();
        seen.entry(s).or_insert((0, n)).0 += 1;
    };
    for a in &db.accounts {
        a.texts().into_iter().for_each(&mut see);
        a.urls.iter().for_each(|u| see(u));
        a.totp.iter().for_each(|t| see(&t.secret));
        a.fields.iter().for_each(|f| {
            see(&f.name);
            see(&f.value);
        });
    }
    // An empty text is only written where one can be: in a field.
    if !db.accounts.iter().flat_map(|a| &a.fields).any(|f| f.name.is_empty() || f.value.is_empty()) {
        seen.remove("");
    }
    let mut list: Vec<&str> = seen.keys().copied().collect();
    list.sort_by_key(|s| (Reverse(seen[s].0), seen[s].1));
    let index = list.iter().enumerate().map(|(i, s)| (*s, i as u64)).collect();
    (list, index)
}

/// How long the code of every byte is.
fn lengths(stream: &[u8]) -> [u8; 256] {
    enum Node {
        Leaf(u8),
        Two(usize, usize),
    }
    let mut count = [0usize; 256];
    stream.iter().for_each(|b| count[usize::from(*b)] += 1);
    let mut nodes = Vec::new();
    let mut heap = BinaryHeap::new();
    for (b, n) in count.iter().enumerate().filter(|(_, n)| **n > 0) {
        heap.push(Reverse((*n, nodes.len())));
        nodes.push(Node::Leaf(b as u8));
    }
    let mut out = [0; 256];
    let single = heap.len() == 1;
    while heap.len() > 1 {
        let (Some(Reverse(a)), Some(Reverse(b))) = (heap.pop(), heap.pop()) else { break };
        heap.push(Reverse((a.0 + b.0, nodes.len())));
        nodes.push(Node::Two(a.1, b.1));
    }
    let mut todo: Vec<(usize, u8)> = heap.pop().map(|Reverse((_, i))| (i, u8::from(single))).into_iter().collect();
    while let Some((i, depth)) = todo.pop() {
        match nodes[i] {
            Node::Leaf(b) => out[usize::from(b)] = depth,
            Node::Two(a, b) => todo.extend([(a, depth + 1), (b, depth + 1)]),
        }
    }
    out
}

/// The bytes in the order of their codes.
fn order(lengths: &[u8; 256]) -> Vec<u8> {
    let mut out: Vec<u8> = (0..=255).filter(|b| lengths[usize::from(*b)] > 0).collect();
    out.sort_by_key(|b| (lengths[usize::from(*b)], *b));
    out
}

fn pack(stream: &[u8], lengths: &[u8; 256]) -> Vec<u8> {
    let mut codes = [0u64; 256];
    let (mut code, mut before) = (0, None);
    for b in order(lengths) {
        let l = lengths[usize::from(b)];
        if let Some(p) = before {
            code = (code + 1) << (l - p);
        }
        before = Some(l);
        codes[usize::from(b)] = code;
    }
    let (mut out, mut bits) = (Vec::new(), 0);
    for b in stream {
        for i in (0..lengths[usize::from(*b)]).rev() {
            if bits % 8 == 0 {
                out.push(0);
            }
            if codes[usize::from(*b)] >> i & 1 != 0 {
                *out.last_mut().expect("just added") |= 0x80 >> (bits % 8);
            }
            bits += 1;
        }
    }
    out
}

fn unpack(data: &[u8], lengths: &[u8; 256], texts: usize) -> Option<Vec<u8>> {
    let order = order(lengths);
    let longest = usize::from(lengths[usize::from(*order.last()?)]);
    // For each length: the first code, how many there are, and where they start.
    let mut table = vec![(0u64, 0u64, 0usize); longest + 1];
    let (mut code, mut at) = (0u64, 0);
    for (l, t) in table.iter_mut().enumerate().skip(1) {
        code = code.checked_mul(2)?;
        let n = order.iter().filter(|b| usize::from(lengths[usize::from(**b)]) == l).count();
        *t = (code, n as u64, at);
        code += n as u64;
        at += n;
    }
    let (mut out, mut ends) = (Vec::new(), 0);
    let (mut code, mut length) = (0u64, 0);
    for bit in data.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)) {
        code = code << 1 | u64::from(bit);
        length += 1;
        let (start, n, at) = *table.get(length)?;
        if code < start || code - start >= n {
            continue;
        }
        let b = order[at + (code - start) as usize];
        out.push(b);
        (code, length) = (0, 0);
        ends += usize::from(b == 0);
        if ends == texts {
            return Some(out);
        }
    }
    None
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or_else(damaged)?;
        self.0 = b;
        Ok(a)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn number(&mut self) -> Result<u64> {
        let mut n = 0;
        for shift in (0..=35).step_by(7) {
            let b = self.byte()?;
            n |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return Ok(n);
            }
        }
        Err(damaged())
    }
}

impl Passwords {
    pub fn encode(&mut self) -> Result<Vec<u8>> {
        self.accounts.iter_mut().for_each(Account::normalize);
        let (list, index) = texts(self);
        let mut out = MAGIC.to_vec();
        number(&mut out, self.next_id as u64);
        number(&mut out, list.len() as u64);
        if !list.is_empty() {
            let stream: Vec<u8> = list.iter().flat_map(|s| s.bytes().chain([0])).collect();
            let lengths = lengths(&stream);
            number(&mut out, lengths.iter().filter(|l| **l > 0).count() as u64);
            for (b, l) in lengths.iter().enumerate().filter(|(_, l)| **l > 0) {
                out.extend([b as u8, *l]);
            }
            let packed = pack(&stream, &lengths);
            number(&mut out, packed.len() as u64);
            out.extend(packed);
        }
        number(&mut out, self.accounts.len() as u64);
        for a in &self.accounts {
            let text = |out: &mut Vec<u8>, s: &str| number(out, index.get(s).copied().unwrap_or(0));
            number(&mut out, a.id as u64);
            number(&mut out, (a.updated - EPOCH).max(0) as u64);
            let flags = a.texts().iter().enumerate().map(|(i, s)| u64::from(!s.is_empty()) << i).sum::<u64>();
            let flag = |on: bool, f: u64| if on { f } else { 0 };
            number(&mut out, flags | flag(!a.urls.is_empty(), URLS) | flag(a.totp.is_some(), TOTP) | flag(!a.fields.is_empty(), FIELDS));
            a.texts().iter().filter(|s| !s.is_empty()).for_each(|s| text(&mut out, s));
            if !a.urls.is_empty() {
                number(&mut out, a.urls.len() as u64);
                a.urls.iter().for_each(|u| text(&mut out, u));
            }
            if let Some(t) = &a.totp {
                text(&mut out, &t.secret);
                let algorithm = ALGORITHMS.iter().position(|x| *x == t.algorithm).unwrap_or(0);
                out.push(algorithm as u8 | (t.digits - 6) as u8 * 4);
                number(&mut out, t.period as u64);
            }
            if !a.fields.is_empty() {
                number(&mut out, a.fields.len() as u64);
                for f in &a.fields {
                    text(&mut out, &f.name);
                    text(&mut out, &f.value);
                }
            }
        }
        if out.len() > MAX_BYTES {
            bail!("the password store is too large for the encrypted storage of the espvault");
        }
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Passwords> {
        if data.is_empty() {
            return Ok(Passwords::default());
        }
        let Some(rest) = data.strip_prefix(MAGIC) else {
            bail!("this is not an espvault password store, or it was made by a newer version");
        };
        let mut r = Reader(rest);
        let mut db = Passwords { next_id: r.number()? as i64, ..Default::default() };
        let count = r.number()? as usize;
        let mut list = Vec::new();
        if count > 0 {
            let mut lengths = [0; 256];
            for _ in 0..r.number()? {
                let b = r.byte()?;
                lengths[usize::from(b)] = r.byte()?;
            }
            let size = r.number()? as usize;
            let stream = unpack(r.take(size)?, &lengths, count).ok_or_else(|| anyhow!("invalid compressed data"))?;
            list = stream.split(|b| *b == 0).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
            list.pop();
        }
        let text = |r: &mut Reader| -> Result<String> { list.get(r.number()? as usize).cloned().ok_or_else(damaged) };
        for _ in 0..r.number()? {
            let mut a = Account { id: r.number()? as i64, updated: r.number()? as i64 + EPOCH, ..Default::default() };
            let flags = r.number()?;
            for (i, s) in a.texts_mut().into_iter().enumerate() {
                if flags >> i & 1 != 0 {
                    *s = text(&mut r)?;
                }
            }
            if flags & URLS != 0 {
                for _ in 0..r.number()? {
                    a.urls.push(text(&mut r)?);
                }
            }
            if flags & TOTP != 0 {
                let (secret, how) = (text(&mut r)?, r.byte()?);
                let algorithm = ALGORITHMS.get(usize::from(how & 3)).ok_or_else(damaged)?.to_string();
                a.totp = Some(Totp { secret, algorithm, digits: i64::from(how >> 2 & 3) + 6, period: r.number()? as i64 });
            }
            if flags & FIELDS != 0 {
                for _ in 0..r.number()? {
                    a.fields.push(Field { name: text(&mut r)?, value: text(&mut r)? });
                }
            }
            db.accounts.push(a);
        }
        Ok(db)
    }
}
