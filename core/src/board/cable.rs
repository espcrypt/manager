//! Questions in pieces, for a cable with a serial chip in between. Nothing
//! holds this computer back there, so what it sends while the board is at work
//! can get lost. The board has to say that it has a piece before the next one
//! goes; protocol/src/frames.rs of the firmware is the other side.

use std::time::Duration;

const PIECE: usize = 1024;
/// A board that computes for long says nothing meanwhile.
pub const AGAIN_AFTER: Duration = Duration::from_millis(800);
pub const TRIES: usize = 40;

pub struct Piece {
    pub number: u8,
    pub wire: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    Has,
    Again,
    Else,
}

fn crc(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, b| (0..8).fold(crc ^ u32::from(*b), |crc, _| if crc & 1 != 0 { crc >> 1 ^ 0xedb8_8320 } else { crc >> 1 }))
}

/// The pieces of a line. number is that of the last one that went before.
pub fn pieces(line: &[u8], number: &mut u8) -> Vec<Piece> {
    let count = line.len().div_ceil(PIECE);
    let make = |(i, text): (usize, &[u8])| {
        *number = number.wrapping_add(1);
        let kind = u32::from(i == 0) | u32::from(i + 1 == count) << 1;
        let sum = crc(text) ^ (kind << 8 | u32::from(*number));
        let head = format!("~{kind:x}{number:02x}{sum:08x}");
        Piece { number: *number, wire: [head.as_bytes(), text, b"\n"].concat() }
    };
    line.chunks(PIECE).enumerate().map(make).collect()
}

impl Piece {
    /// What a line from the board means for this piece.
    pub fn said(&self, line: &[u8]) -> Said {
        match line {
            b"~-" => Said::Again,
            _ if line == format!("~+{:02x}", self.number).as_bytes() => Said::Has,
            _ => Said::Else,
        }
    }
}
