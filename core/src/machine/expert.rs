//! The settings of a machine for who knows QEMU.

use super::Vm;
use anyhow::{Result, bail};
use regex_lite::Regex;
use std::sync::LazyLock;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("a good pattern")
}

static USB: LazyLock<Regex> = LazyLock::new(|| re("^[0-9a-f]{4}:[0-9a-f]{4}$"));
static FORWARD: LazyLock<Regex> = LazyLock::new(|| re(r"^(tcp|udp):([0-9]{1,5}):([0-9]{1,5})$"));
static CPU: LazyLock<Regex> = LazyLock::new(|| re("^[A-Za-z0-9_.,=+-]{1,80}$"));
static MAC: LazyLock<Regex> = LazyLock::new(|| re("^([0-9a-f]{2}:){5}[0-9a-f]{2}$"));

pub fn split_usb(id: &str) -> Option<(&str, &str)> {
    if USB.is_match(id) { id.split_once(':') } else { None }
}

/// The protocol, and the ports of this computer and of the machine.
pub fn split_forward(f: &str) -> Option<(&str, u16, u16)> {
    let c = FORWARD.captures(f)?;
    let port = |i| c.get(i)?.as_str().parse::<u16>().ok().filter(|p| *p > 0);
    Some((c.get(1)?.as_str(), port(2)?, port(3)?))
}

/// Splits extra QEMU arguments the way a shell would: spaces separate them,
/// quotes keep a value together.
pub fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    let mut quote = None;
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => {
                quote = Some(c);
                cur.get_or_insert_default();
            }
            (None, ' ' | '\t' | '\n' | '\r') => out.extend(cur.take()),
            (_, c) => cur.get_or_insert_default().push(c),
        }
    }
    out.extend(cur);
    out
}

/// Copies the expert options of an edit onto a machine, after checking each.
pub fn apply(cur: &mut Vm, new: &Vm) -> Result<()> {
    let clean = |list: &[String]| -> Vec<String> { list.iter().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect() };
    let mut usb: Vec<String> = Vec::new();
    for id in clean(&new.usb) {
        if !USB.is_match(&id) {
            bail!("{id:?} is not a USB device (use vendor:product, such as 046d:c52b)");
        }
        if !usb.contains(&id) {
            usb.push(id);
        }
    }
    let forwards = clean(&new.forwards);
    if let Some(f) = forwards.iter().find(|f| split_forward(f).is_none()) {
        bail!("{f:?} is not a port forward (use tcp:8080:80, host port first)");
    }
    let model = new.cpu_model.trim();
    if !model.is_empty() && !CPU.is_match(model) {
        bail!("the processor model may only contain letters, digits and . , = + - _");
    }
    let mac = new.mac.trim().to_lowercase();
    if !mac.is_empty() && !MAC.is_match(&mac) {
        bail!("the network address must look like 52:54:00:12:34:56");
    }
    if !(0..=2).contains(&new.threads) {
        bail!("threads per core can be 1 or 2");
    }
    let extra = new.extra.trim();
    if extra.len() > 4000 {
        bail!("the extra QEMU arguments are too long");
    }
    (cur.usb, cur.forwards, cur.cpu_model, cur.mac, cur.threads, cur.extra) = (usb, forwards, model.into(), mac, new.threads, extra.into());
    Ok(())
}
