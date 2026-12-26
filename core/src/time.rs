//! Dates as text. Everything is kept as Unix seconds.

use time::macros::format_description as fmt;
use time::{OffsetDateTime, UtcOffset};

fn offset(at: i64) -> UtcOffset {
    crate::util::local_offset(at).and_then(|s| UtcOffset::from_whole_seconds(s).ok()).unwrap_or(UtcOffset::UTC)
}

pub fn utc(at: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(at).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

pub fn local(at: i64) -> OffsetDateTime {
    utc(at).to_offset(offset(at))
}

/// 20060102-150405, for file names.
pub fn stamp(at: i64) -> String {
    local(at).format(fmt!("[year][month][day]-[hour][minute][second]")).unwrap_or_default()
}

pub fn stamp_now() -> String {
    stamp(crate::util::unix_now())
}

/// 2006-01-02
pub fn date(at: i64) -> String {
    local(at).format(fmt!("[year]-[month]-[day]")).unwrap_or_default()
}

/// 2006-01-02 15:04
pub fn minute(at: i64) -> String {
    local(at).format(fmt!("[year]-[month]-[day] [hour]:[minute]")).unwrap_or_default()
}

/// 2006-01-02 15:04:05
pub fn second(at: i64) -> String {
    local(at).format(fmt!("[year]-[month]-[day] [hour]:[minute]:[second]")).unwrap_or_default()
}

pub fn rfc3339(at: i64) -> String {
    utc(at).format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

pub fn from_rfc3339(s: &str) -> Option<i64> {
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok().map(|t| t.unix_timestamp())
}

/// 2006-01-02-150405, for file names.
pub fn stamp_dashed(at: i64) -> String {
    local(at).format(fmt!("[year]-[month]-[day]-[hour][minute][second]")).unwrap_or_default()
}

pub fn rfc3339_local(at: i64) -> String {
    local(at).format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// Reads 2006-01-02 15:04:05 in the time of this computer.
pub fn from_second(s: &str) -> Option<i64> {
    let t = time::PrimitiveDateTime::parse(s, fmt!("[year]-[month]-[day] [hour]:[minute]:[second]")).ok()?;
    let guess = t.assume_utc().unix_timestamp();
    Some(t.assume_offset(offset(guess - i64::from(offset(guess).whole_seconds()))).unix_timestamp())
}

/// 2006-01-02 15.04, for the name of a copy.
pub fn minute_dotted(at: i64) -> String {
    local(at).format(fmt!("[year]-[month]-[day] [hour].[minute]")).unwrap_or_default()
}

/// 2006-01-02 15.04.05, for the name of a file.
pub fn second_dotted(at: i64) -> String {
    local(at).format(fmt!("[year]-[month]-[day] [hour].[minute].[second]")).unwrap_or_default()
}
