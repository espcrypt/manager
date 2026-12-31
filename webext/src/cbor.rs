//! The little of CBOR that a passkey needs.

use anyhow::{Result, bail};

#[derive(Clone, Debug, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    List(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
}

impl From<i64> for Cbor {
    fn from(n: i64) -> Cbor {
        Cbor::Int(n)
    }
}
impl From<&str> for Cbor {
    fn from(s: &str) -> Cbor {
        Cbor::Text(s.into())
    }
}
impl From<bool> for Cbor {
    fn from(b: bool) -> Cbor {
        Cbor::Bool(b)
    }
}
impl From<Vec<u8>> for Cbor {
    fn from(b: Vec<u8>) -> Cbor {
        Cbor::Bytes(b)
    }
}
impl From<Vec<Cbor>> for Cbor {
    fn from(l: Vec<Cbor>) -> Cbor {
        Cbor::List(l)
    }
}

/// The keys stay in the order in which they are given.
pub fn map<K: Into<Cbor>>(parts: impl IntoIterator<Item = (K, Cbor)>) -> Cbor {
    Cbor::Map(parts.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn head(kind: u8, n: u64, out: &mut Vec<u8>) {
    let kind = kind << 5;
    match n {
        0..24 => out.push(kind | n as u8),
        24..0x100 => out.extend([kind | 24, n as u8]),
        0x100..0x1_0000 => {
            out.push(kind | 25);
            out.extend((n as u16).to_be_bytes());
        }
        _ => {
            out.push(kind | 26);
            out.extend((n as u32).to_be_bytes());
        }
    }
}

const BAD: &str = "The espvault gave an answer that is not understood";

impl Cbor {
    fn put(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
            Cbor::Int(n) if *n < 0 => head(1, (-1 - n) as u64, out),
            Cbor::Int(n) => head(0, *n as u64, out),
            Cbor::Bytes(b) => {
                head(2, b.len() as u64, out);
                out.extend(b);
            }
            Cbor::Text(t) => {
                head(3, t.len() as u64, out);
                out.extend(t.as_bytes());
            }
            Cbor::List(l) => {
                head(4, l.len() as u64, out);
                l.iter().for_each(|v| v.put(out));
            }
            Cbor::Map(m) => {
                head(5, m.len() as u64, out);
                for (k, v) in m {
                    k.put(out);
                    v.put(out);
                }
            }
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.put(&mut out);
        out
    }

    /// Reads the first thing that is there; what is behind it does not count.
    pub fn decode(mut data: &[u8]) -> Result<Cbor> {
        next(&mut data, 0)
    }

    pub fn get(&self, key: impl Into<Cbor>) -> Option<&Cbor> {
        let key = key.into();
        let Cbor::Map(m) = self else { return None };
        m.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// Bytes that have to be there.
    pub fn bytes(&self, key: impl Into<Cbor>) -> Result<&[u8]> {
        match self.get(key) {
            Some(Cbor::Bytes(b)) => Ok(b),
            _ => bail!(BAD),
        }
    }
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let Some((part, rest)) = data.split_at_checked(n) else { bail!("The espvault gave an answer that is not complete") };
    *data = rest;
    Ok(part)
}

fn next(data: &mut &[u8], deep: u8) -> Result<Cbor> {
    if deep > 16 {
        bail!(BAD);
    }
    let first = take(data, 1)?[0];
    let (kind, short) = (first >> 5, first & 31);
    if kind == 7 && matches!(short, 20 | 21) {
        return Ok(Cbor::Bool(short == 21));
    }
    let size = match short {
        0..24 => 0,
        24 => 1,
        25 => 2,
        26 => 4,
        _ => bail!(BAD),
    };
    let n = take(data, size)?.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    let n = if size == 0 { u64::from(short) } else { n };
    Ok(match kind {
        0 => Cbor::Int(n as i64),
        1 => Cbor::Int(-1 - n as i64),
        2 => Cbor::Bytes(take(data, n as usize)?.into()),
        3 => Cbor::Text(String::from_utf8_lossy(take(data, n as usize)?).into()),
        4 => Cbor::List((0..n).map(|_| next(data, deep + 1)).collect::<Result<_>>()?),
        5 => Cbor::Map((0..n).map(|_| Ok((next(data, deep + 1)?, next(data, deep + 1)?))).collect::<Result<_>>()?),
        _ => bail!(BAD),
    })
}
