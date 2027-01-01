//! The second version of a .hc32 vault: a folder. It is the same as a vault that
//! is one file, cut in pieces of one size: put one after another they are that
//! file again. What changes only costs the pieces it is in, which matters where a
//! file can only be written as a whole: in a browser, and for who keeps it in a
//! folder that goes to the cloud.
//!
//! In the folder are the index, and a folder with the pieces:
//!
//! ```text
//! Photos.hc32/index.hc32
//! Photos.hc32/parts/list
//! Photos.hc32/parts/00000-1f2e3d4c
//! Photos.hc32/parts/00001-1f2e3d4c
//! ```
//!
//! The index says which pieces there are, and only those count. list is the same
//! index once more. A browser writes a piece that changes under another name and
//! the index after that, so that a change is there as a whole or not at all. The
//! app holds the index as long as the vault is open, and writes in the pieces
//! themselves as it does in a file. What was never written has no piece and reads
//! as zeros, like a file that leaves out what is empty. The index says nothing
//! about what is in the vault.
//!
//! The index is raw, with the lowest byte of a number first:
//!
//! ```text
//!  0  HC32, 0, 2, 13, 10
//!  8  how large the vault is      u64
//! 16  how large a piece is        u64
//! 24  the turn                    u64
//! 32  1 while an app has it open  u32
//! 36  how many pieces             u32
//! 40  for each piece what its name ends with, 0 when it is not there   u32
//!     SHA-256 of all that comes before it
//! ```
//!
//! Version 0.0.181 of the app had another one: Photos/Photos.hc32 with the index
//! as text. That is still read, and written in the same way.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What the folder of a vault ends with.
pub const EXT: &str = ".hc32";
/// The index in it. It ends like a vault, so that a click on it opens that.
pub const INDEX: &str = "index.hc32";
/// The folder with the pieces.
pub const FOLDER: &str = "parts";
/// The index once more, in that folder. It is written first, so one of them is
/// always whole.
pub const COPY: &str = "list";
/// No list is larger than this.
pub const LARGEST: u64 = 16 << 20;

/// How the index begins, up to the number of its version.
const RAW: &[u8] = b"HC32\0";
const START: [u8; 8] = *b"HC32\0\x02\r\n";
/// What is in it before the pieces.
const HEAD: usize = 40;

const MARK: &str = "espcrypt vault in parts";
const ABOUT: &str = ". Keep this file and the folder \"parts\" together, and open this file with espcrypt.";
/// Enough to be quick, and not so many files that a folder gets slow.
const PART: u64 = 8 << 20;
const MANY: u64 = 16 << 10;
const MOST: u64 = 1 << 20;

#[derive(Serialize, Deserialize)]
struct Line {
    v: u32,
    size: u64,
    part: u64,
    turn: u64,
    open: bool,
    parts: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct List {
    /// Of the whole vault.
    pub size: u64,
    /// Of a piece. The last one can be smaller.
    pub part: u64,
    /// Goes up with each change of the list, and each time the app opens or
    /// closes the vault.
    pub turn: u64,
    /// An app has it open and writes in the pieces, or stopped before it closed
    /// the vault.
    pub open: bool,
    /// It is written as text, as version 0.0.181 did.
    pub text: bool,
    /// What the name of each piece ends with; 0 when it is not there.
    ids: Vec<u32>,
}

/// Whether a file is the index of a vault, by how it begins.
pub fn is_list(b: &[u8]) -> bool {
    b.starts_with(RAW) || is_text(b)
}

/// The same for one that version 0.0.181 made.
pub fn is_text(b: &[u8]) -> bool {
    b.starts_with(MARK.as_bytes())
}

/// The name of the folder of a vault, without what it ends with.
pub fn stem(folder: &str) -> &str {
    let cut = folder.len().saturating_sub(EXT.len());
    folder.split_at_checked(cut).filter(|(s, e)| !s.is_empty() && e.eq_ignore_ascii_case(EXT)).map_or(folder, |(s, _)| s)
}

fn damaged() -> anyhow::Error {
    anyhow::anyhow!("the index of this vault is damaged")
}

fn newer() -> anyhow::Error {
    anyhow::anyhow!("this vault was made by a newer espcrypt; update espcrypt first")
}

fn sum(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

impl List {
    pub fn new(size: u64) -> Result<List> {
        let mut part = PART;
        while size.div_ceil(part) > MANY {
            part *= 2;
        }
        List { size, part, turn: 0, open: false, text: false, ids: vec![0; size.div_ceil(part) as usize] }.sound()
    }

    fn sound(self) -> Result<List> {
        let whole = self.size > 0 && self.size.is_multiple_of(512) && self.size < 1 << 53;
        let fits = self.part.is_power_of_two() && (1 << 16..=1 << 30).contains(&self.part) && self.size.div_ceil(self.part) <= MOST;
        if !whole || !fits || self.ids.len() as u64 != self.size.div_ceil(self.part) {
            return Err(damaged());
        }
        Ok(self)
    }

    /// Fails when it is not whole: then there is the copy.
    pub fn read(b: &[u8]) -> Result<List> {
        if b.starts_with(RAW) { List::read_raw(b) } else { List::read_text(b) }
    }

    fn read_raw(b: &[u8]) -> Result<List> {
        if b.get(RAW.len()).is_some_and(|v| *v > START[RAW.len()]) {
            return Err(newer());
        }
        let (body, end) = b.split_last_chunk::<32>().ok_or_else(damaged)?;
        if body.len() < HEAD || !body.starts_with(&START) || Sha256::digest(body)[..] != *end {
            return Err(damaged());
        }
        let long = |at: usize| u64::from_le_bytes(body[at..at + 8].try_into().expect("eight bytes"));
        let short = |b: &[u8]| u32::from_le_bytes(b.try_into().expect("four bytes"));
        let (ids, rest) = body[HEAD..].as_chunks::<4>();
        if !rest.is_empty() || ids.len() != short(&body[36..40]) as usize || long(16) == 0 {
            return Err(damaged());
        }
        let ids = ids.iter().map(|b| short(b)).collect();
        List { size: long(8), part: long(16), turn: long(24), open: short(&body[32..36]) != 0, text: false, ids }.sound()
    }

    fn read_text(b: &[u8]) -> Result<List> {
        let text = std::str::from_utf8(b).map_err(|_| damaged())?;
        let (body, end) = text.trim_end().rsplit_once('\n').ok_or_else(damaged)?;
        if !is_list(b) || sum(body.as_bytes()) != end {
            return Err(damaged());
        }
        let l: Line = serde_json::from_str(body.split_once('\n').ok_or_else(damaged)?.1)?;
        if l.v != 1 {
            return Err(newer());
        }
        if l.part == 0 || l.size.div_ceil(l.part) > MOST {
            return Err(damaged());
        }
        let count = l.size.div_ceil(l.part) as usize;
        let mut ids = Vec::with_capacity(count);
        for run in l.parts.split(',') {
            let (id, n) = run.split_once('*').unwrap_or((run, "1"));
            let (id, n) = (u32::from_str_radix(id, 16)?, n.parse::<usize>()?);
            if n > count - ids.len() {
                return Err(damaged());
            }
            ids.resize(ids.len() + n, id);
        }
        List { size: l.size, part: l.part, turn: l.turn, open: l.open, text: true, ids }.sound()
    }

    /// Which one counts of the list and its copy: the newest that is whole and
    /// has all of its pieces. When something was cut off that can be the one
    /// before, which still has its own pieces then. there tells of a name and a
    /// size whether that piece is there.
    pub fn pick(main: Result<List>, copy: Option<Result<List>>, there: impl Fn(&str, u64) -> bool) -> Result<List> {
        let gone = |l: &List| (0..l.count()).filter(|i| l.name(*i).is_some_and(|n| !there(&n, l.len_of(*i)))).count();
        let mut wrong = None;
        let mut best: Option<List> = None;
        for l in std::iter::once(main).chain(copy) {
            match l {
                Ok(l) if gone(&l) > 0 => {
                    let n = gone(&l);
                    wrong.get_or_insert_with(|| anyhow::anyhow!("{n} parts of this vault are missing, so it was not copied completely. Copy the whole folder again"));
                }
                Ok(l) if best.as_ref().is_none_or(|b| l.turn > b.turn) => best = Some(l),
                Ok(_) => {}
                Err(e) => drop(wrong.get_or_insert(e)),
            }
        }
        best.ok_or_else(|| wrong.expect("there is always one"))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        if self.text {
            return self.to_text();
        }
        let mut b = START.to_vec();
        for n in [self.size, self.part, self.turn] {
            b.extend(n.to_le_bytes());
        }
        for n in [u32::from(self.open), self.ids.len() as u32].iter().chain(&self.ids) {
            b.extend(n.to_le_bytes());
        }
        b.extend(Sha256::digest(&b));
        b
    }

    fn to_text(&self) -> Vec<u8> {
        let mut parts = String::new();
        for run in self.ids.chunk_by(|a, b| a == b) {
            let comma = if parts.is_empty() { "" } else { "," };
            parts += &match run.len() {
                1 => format!("{comma}{:x}", run[0]),
                n => format!("{comma}{:x}*{n}", run[0]),
            };
        }
        let l = Line { v: 1, size: self.size, part: self.part, turn: self.turn, open: self.open, parts };
        let body = format!("{MARK}{ABOUT}\n{}", serde_json::to_string(&l).expect("plain numbers"));
        format!("{body}\n{}\n", sum(body.as_bytes())).into_bytes()
    }

    /// The same without any pieces.
    pub fn empty(&self) -> List {
        List { ids: vec![0; self.count()], ..self.clone() }
    }

    pub fn count(&self) -> usize {
        self.ids.len()
    }

    /// How large a piece is.
    pub fn len_of(&self, i: usize) -> u64 {
        self.part.min(self.size - i as u64 * self.part)
    }

    pub fn has(&self, i: usize) -> bool {
        self.ids[i] != 0
    }

    /// The name of a piece; None when it is not there.
    pub fn name(&self, i: usize) -> Option<String> {
        self.has(i).then(|| name(i, self.ids[i]))
    }

    pub fn set(&mut self, i: usize, id: u32) {
        self.ids[i] = id;
    }

    /// The names of all pieces that are there.
    pub fn names(&self) -> impl Iterator<Item = String> + '_ {
        (0..self.count()).filter_map(|i| self.name(i))
    }

    /// In which pieces something is: the number of each, where it begins in
    /// there, and how much.
    pub fn places(&self, at: u64, len: u64) -> impl Iterator<Item = (usize, u64, u64)> + use<> {
        let (part, end) = (self.part, at + len);
        let mut at = at;
        std::iter::from_fn(move || {
            if at >= end {
                return None;
            }
            let (i, skip) = (at / part, at % part);
            let n = (part - skip).min(end - at);
            at += n;
            Some((i as usize, skip, n))
        })
    }
}

pub fn name(i: usize, id: u32) -> String {
    format!("{i:05}-{id:08x}")
}

/// Whether a file in the folder is one of ours, also when the list does not say
/// so: then it was left by something that was cut off.
pub fn is_name(s: &str) -> bool {
    s.split_once('-').is_some_and(|(i, id)| {
        i.len() >= 5 && i.bytes().all(|b| b.is_ascii_digit()) && id.len() == 8 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// For the names of what is written now.
pub fn new_id() -> u32 {
    u32::from_le_bytes(crate::util::random()).max(1)
}
