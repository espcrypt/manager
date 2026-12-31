//! The overview of a board: storage that fills up, flash wear, the connection
//! and the age of the last backup, each with a level.

use crate::board::{LinkQuality, Status};
use crate::time;
use crate::util::unix_now;
use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Unknown,
    Ok,
    Warn,
    Bad,
}

/// What the app offers to fix something.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Fix {
    Backup,
    Update,
}

/// One line of the overview.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Item {
    pub key: &'static str,
    pub title: &'static str,
    pub value: String,
    pub detail: String,
    pub level: Level,
    /// How full or worn (0-100), for a bar.
    pub percent: Option<i64>,
    pub action: Option<Fix>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Health {
    pub label: String,
    pub level: Level,
    pub items: Vec<Item>,
}

/// A backup older than this is flagged.
pub const BACKUP_MAX_DAYS: i64 = 30;

fn level(percent: i64, warn: i64, bad: i64) -> Level {
    match percent {
        p if p >= bad => Level::Bad,
        p if p >= warn => Level::Warn,
        _ => Level::Ok,
    }
}

fn percent(used: i64, total: i64) -> i64 {
    if total <= 0 { 0 } else { (used * 100 / total).min(100) }
}

/// When a board was last backed up, and how: the newest of the last backup file
/// (RFC 3339) and, for a board that is in the mirror, the last sync.
pub fn last_backup(file: &str, sync: Option<&str>) -> Option<(i64, &'static str)> {
    let file = time::from_rfc3339(file).map(|t| (t, "backup file"));
    let sync = sync.and_then(time::from_second).map(|t| (t, "mirror board"));
    file.into_iter().chain(sync).max_by_key(|(t, how)| (*t, *how == "backup file"))
}

fn ago(at: i64) -> String {
    match (unix_now() - at) / 3600 {
        ..1 => "just now".into(),
        1 => "1 hour ago".into(),
        h @ 2..24 => format!("{h} hours ago"),
        24..48 => "yesterday".into(),
        h => format!("{} days ago", h / 24),
    }
}

/// Storage: one encrypted flash for keys, keyfiles, passwords, passkeys and
/// settings.
fn storage(st: &Status) -> Item {
    let s = &st.storage;
    let mut i = Item {
        key: "storage",
        title: "Storage",
        value: "unknown".into(),
        detail: "Unlock the espvault to see it".into(),
        level: Level::Unknown,
        percent: None,
        action: None,
    };
    if s.total_entries <= 0 && s.max_container_bytes <= 0 {
        return i;
    }
    let (used, total) =
        if s.total_entries > 0 { (s.used_entries * 32, s.total_entries * 32) } else { (s.container_bytes, s.max_container_bytes) };
    let full = percent(used, total);
    (i.percent, i.level, i.value) = (Some(full), level(full, 80, 92), format!("{full}% full"));
    i.detail = format!("{} of {} KB used · keys, keyfiles, passwords and passkeys together", (used + 512) / 1024, total / 1024);
    // Keys and keyfiles stop at a limit of their own, also with room left.
    let own = percent(s.container_bytes, s.max_container_bytes).max(percent(s.objects, s.max_objects));
    if own >= 85 {
        i.level = i.level.max(level(own, 85, 95));
        i.detail += &format!(" · keys and keyfiles are at {own}% of what a board can hold of them");
    }
    if i.level != Level::Ok {
        i.detail += " · delete what you no longer use";
    }
    i
}

/// Flash wear: NVS takes pages into use in turn, so the pages used divided by
/// the pages there are is about the erases of each sector.
fn wear(st: &Status) -> Item {
    let s = &st.storage;
    let mut i = Item {
        key: "wear",
        title: "Flash wear",
        value: "unknown".into(),
        detail: "Update the firmware to see it".into(),
        level: Level::Unknown,
        percent: None,
        action: Some(Fix::Update),
    };
    if s.page_bytes <= 0 || s.partition_bytes <= 0 || s.erase_cycles <= 0 {
        return i;
    }
    let cycles = s.pages_used as f64 / (s.partition_bytes / s.page_bytes).max(1) as f64;
    let worn = cycles / s.erase_cycles as f64 * 100.0;
    (i.action, i.percent, i.level) = (None, Some(worn.ceil() as i64), level(worn as i64, 50, 80));
    i.value = if worn < 0.001 { "like new".into() } else { format!("{worn:.3}% worn") };
    i.detail = format!("each sector erased about {cycles:.1} of {} times · {} page erases so far", s.erase_cycles, s.pages_used);
    if i.level != Level::Ok {
        i.detail += " · move your data to a new board before long";
    }
    i
}

/// How warm the chip is. The firmware lets the radio rest more from 58 degrees
/// on, and turns Wi-Fi off from 68.
fn chip(st: &Status) -> Option<Item> {
    let t = st.temperature()?;
    let level = level(t, 58, 68);
    let detail = match level {
        Level::Bad => "too hot · give it some air; Wi-Fi goes off by itself until it has cooled down",
        Level::Warn => "warm, but the chip can take it · the radio rests more to cool it",
        _ => "measured inside the chip; the outside is cooler",
    };
    Some(Item { key: "chip", title: "Chip temperature", value: format!("{t} °C"), detail: detail.into(), level, percent: None, action: None })
}

/// Connection: the status calls the app makes anyway.
fn connection(transport: &str, q: &LinkQuality) -> Item {
    let (via, slow, poor) = match transport {
        "usb" => ("USB", 300, 1000),
        "wifi" => ("Wi-Fi", 800, 2500),
        "tailnet" => ("Tailnet", 1500, 4000),
        _ => ("Bluetooth", 1000, 3000),
    };
    let mut i = Item {
        key: "link",
        title: "Connection",
        value: via.into(),
        detail: "measuring…".into(),
        level: Level::Unknown,
        percent: None,
        action: None,
    };
    let ms = q.average.as_millis();
    if q.average.is_zero() {
        return i;
    }
    let failed = percent(q.fails as i64, q.calls as i64);
    let (level, quality) = match () {
        () if ms > poor || failed >= 30 => (Level::Bad, "poor"),
        () if ms > slow || failed >= 10 => (Level::Warn, "slow"),
        () => (Level::Ok, "good"),
    };
    (i.level, i.value) = (level, format!("{via} · {quality}"));
    i.detail = format!("{ms} ms on average, slowest {} ms", q.worst.as_millis());
    if q.fails > 0 {
        i.detail += &format!(" · {} of {} checks failed", q.fails, q.calls);
    }
    if level != Level::Ok {
        i.detail += match transport {
            "wifi" => " · move the board closer to the router, or use USB",
            "ble" => " · move the board closer to this computer, or use USB",
            _ => "",
        };
    }
    i
}

fn backup(last: Option<(i64, &str)>) -> Item {
    let mut i = Item {
        key: "backup",
        title: "Last backup",
        value: "never".into(),
        detail: "Make a backup file, or set up a mirror board".into(),
        level: Level::Bad,
        percent: None,
        action: Some(Fix::Backup),
    };
    let Some((at, how)) = last else { return i };
    let days = (unix_now() - at) / 86400;
    (i.value, i.detail) = (ago(at), format!("{} · {how}", time::date(at)));
    i.level = match days {
        ..=BACKUP_MAX_DAYS => Level::Ok,
        d if d > 3 * BACKUP_MAX_DAYS => Level::Bad,
        _ => Level::Warn,
    };
    if i.level == Level::Ok {
        i.action = None;
    } else {
        i.detail += &format!(" · older than {BACKUP_MAX_DAYS} days, make a new one");
    }
    i
}

/// The overview of one board.
pub fn of(label: &str, st: &Status, transport: &str, link: &LinkQuality, last: Option<(i64, &str)>) -> Health {
    let mut items = vec![storage(st), wear(st), connection(transport, link), backup(last)];
    if let Some(i) = chip(st) {
        items.insert(2, i);
    }
    let level = items.iter().map(|i| i.level).max().unwrap_or_default().max(Level::Ok);
    Health { label: label.into(), level, items }
}
