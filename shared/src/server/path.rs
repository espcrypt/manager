//! Paths on a server, which always have / between their parts.

/// Without double slashes, dots and a slash at the end.
pub fn clean(p: &str) -> String {
    let root = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." if out.last().is_some_and(|l| *l != "..") => {
                out.pop();
            }
            ".." if root => {}
            part => out.push(part),
        }
    }
    let s = out.join("/");
    match (root, s.is_empty()) {
        (true, _) => format!("/{s}"),
        (false, true) => ".".into(),
        _ => s,
    }
}

pub fn join(parts: &[&str]) -> String {
    let all: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
    if all.is_empty() { String::new() } else { clean(&all.join("/")) }
}

/// The folder of a clean path.
pub fn dir(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) => "/",
        Some(i) => &p[..i],
        None => ".",
    }
}

/// The last part of a clean path.
pub fn base(p: &str) -> &str {
    match p.rfind('/') {
        _ if p == "/" => "/",
        Some(i) => &p[i + 1..],
        None => p,
    }
}

/// A path that somebody gave, from the root of the server.
pub fn remote(p: &str) -> String {
    clean(&format!("/{p}"))
}

pub fn under(p: &str, folder: &str) -> bool {
    p.strip_prefix(folder).is_some_and(|r| r.starts_with('/'))
}
