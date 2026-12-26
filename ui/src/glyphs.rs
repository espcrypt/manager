//! Whether a font has a letter. Only the table that says so is read.

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// Whether font number `index` in this file can show the letter.
pub fn has(file: &[u8], index: u32, c: char) -> bool {
    glyph(file, index as usize, c as usize).is_some_and(|g| g != 0)
}

fn glyph(file: &[u8], index: usize, c: usize) -> Option<usize> {
    let font = if file.starts_with(b"ttcf") { u32_at(file, 12 + index * 4)? } else { 0 };
    let tables = u16_at(file, font + 4)?;
    let entry = (0..tables).map(|i| font + 12 + i * 16).find(|at| file.get(*at..at + 4) == Some(b"cmap"))?;
    let cmap = file.get(u32_at(file, entry + 8)?..)?;
    // Format 12 has all letters, format 4 only the first 65536.
    let maps = (0..u16_at(cmap, 2)?).filter_map(|i| cmap.get(u32_at(cmap, 4 + i * 8 + 4)?..));
    let mut found = None;
    for map in maps {
        found = match u16_at(map, 0)? {
            12 => long(map, c),
            4 => short(map, c),
            _ => None,
        };
        if found.is_some_and(|g| g != 0) {
            break;
        }
    }
    found
}

fn long(map: &[u8], c: usize) -> Option<usize> {
    (0..u32_at(map, 12)?).map(|i| 16 + i * 12).find_map(|at| {
        let (from, to) = (u32_at(map, at)?, u32_at(map, at + 4)?);
        ((from..=to).contains(&c)).then(|| u32_at(map, at + 8).map(|g| g + c - from))?
    })
}

fn short(map: &[u8], c: usize) -> Option<usize> {
    let twice = u16_at(map, 6)?;
    let part = (0..twice / 2).find(|i| u16_at(map, 14 + i * 2).is_some_and(|end| end >= c))?;
    let start = u16_at(map, 16 + twice + part * 2)?;
    if start > c {
        return None;
    }
    let add = u16_at(map, 16 + twice * 2 + part * 2)?;
    let place = 16 + twice * 3 + part * 2;
    match u16_at(map, place)? {
        0 => Some((c + add) & 0xffff),
        far => match u16_at(map, place + far + (c - start) * 2)? {
            0 => Some(0),
            g => Some((g + add) & 0xffff),
        },
    }
}
