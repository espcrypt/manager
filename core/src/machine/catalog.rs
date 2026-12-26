//! Linux systems that can be downloaded, and where the newest one is.

use crate::http;
use crate::proc::Ctx;
use anyhow::{Context, Result, bail};
use regex_lite::Regex;
use serde::Serialize;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Distro {
    pub id: &'static str,
    pub name: &'static str,
    pub note: &'static str,
    pub arches: &'static [&'static str],
    /// espcrypt can set it up by itself.
    pub auto: bool,
}

const BOTH: &[&str] = &["x86_64", "aarch64"];
const X64: &[&str] = &["x86_64"];

pub const DISTROS: [Distro; 8] = [
    Distro { id: "ubuntu", name: "Ubuntu 24.04 LTS", note: "Friendly and popular", arches: BOTH, auto: true },
    Distro { id: "debian", name: "Debian", note: "Rock solid", arches: BOTH, auto: true },
    Distro { id: "fedora", name: "Fedora Workstation", note: "Latest software", arches: BOTH, auto: false },
    Distro { id: "mint", name: "Linux Mint", note: "Easy, like Windows", arches: X64, auto: false },
    Distro { id: "arch", name: "Arch Linux", note: "For experts", arches: X64, auto: false },
    Distro { id: "opensuse", name: "openSUSE Tumbleweed", note: "Rolling release", arches: BOTH, auto: false },
    Distro { id: "kali", name: "Kali Linux", note: "Security testing", arches: BOTH, auto: false },
    Distro { id: "alpine", name: "Alpine Linux", note: "Tiny and fast", arches: BOTH, auto: false },
];

#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    pub url: String,
    pub file: String,
    /// Empty where the makers do not give one.
    pub sha256: String,
    /// A disk with the system on it already.
    pub cloud: bool,
}

struct Web<'a>(&'a Ctx);

impl Web<'_> {
    fn page(&self, url: &str) -> Result<String> {
        self.0.check()?;
        let page = http::get(url, Duration::from_secs(30), 8 << 20)?;
        self.0.check()?;
        Ok(String::from_utf8_lossy(&page).into_owned())
    }

    /// The newest name on a page that looks like this.
    fn find(&self, url: &str, pattern: &str) -> Result<String> {
        let page = self.page(url)?;
        let re = Regex::new(pattern)?;
        let names = re.captures_iter(&page).map(|c| c.name("v").or(c.get(0)).map_or("", |m| m.as_str()));
        let best = names.max_by_key(|n| numbers(n));
        best.map(Into::into).with_context(|| format!("no download found at {url}"))
    }

    fn sum(&self, url: &str, file: &str) -> String {
        let Ok(text) = self.page(url) else { return String::new() };
        let line = |l: &str| {
            let (first, last) = (l.split_whitespace().next()?, l.split_whitespace().next_back()?);
            (last != first && last.trim_start_matches('*') == file && first.len() == 64).then(|| first.to_lowercase())
        };
        text.lines().find_map(line).unwrap_or_default()
    }

    fn newest(&self, base: &str, pattern: &str, sums: Option<&str>) -> Result<Source> {
        let file = self.find(base, pattern)?;
        let sha256 = sums.map(|s| self.sum(&format!("{base}{}", s.replace("{}", &file)), &file)).unwrap_or_default();
        Ok(Source { url: format!("{base}{file}"), file, sha256, cloud: false })
    }
}

fn numbers(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).collect()
}

/// Where the newest version of a system is.
pub fn resolve(ctx: &Ctx, distro: &str, arch: &str, cloud: bool) -> Result<Source> {
    let web = Web(ctx);
    let arm = arch == "aarch64";
    let a = if arm { "arm64" } else { "amd64" };
    match distro {
        "ubuntu" if cloud => {
            let (base, file) = ("https://cloud-images.ubuntu.com/noble/current/", format!("noble-server-cloudimg-{a}.img"));
            let sha256 = web.sum(&format!("{base}SHA256SUMS"), &file);
            Ok(Source { url: format!("{base}{file}"), file, sha256, cloud })
        }
        "ubuntu" if arm => web.newest("https://cdimage.ubuntu.com/releases/24.04/release/", r"ubuntu-24\.04(\.\d+)?-live-server-arm64\.iso", Some("SHA256SUMS")),
        "ubuntu" => web.newest("https://releases.ubuntu.com/24.04/", r"ubuntu-24\.04(\.\d+)?-desktop-amd64\.iso", Some("SHA256SUMS")),
        "debian" if cloud => {
            // Not "genericcloud": its kernel has no screen, USB or sound.
            let file = format!("debian-12-generic-{a}.qcow2");
            Ok(Source { url: format!("https://cloud.debian.org/images/cloud/bookworm/latest/{file}"), file, sha256: String::new(), cloud })
        }
        "debian" => {
            let base = format!("https://cdimage.debian.org/debian-cd/current/{a}/iso-cd/");
            web.newest(&base, &format!(r"debian-\d+\.\d+\.\d+-{a}-netinst\.iso"), Some("SHA256SUMS"))
        }
        "fedora" => {
            let top = "https://dl.fedoraproject.org/pub/fedora/linux/releases/";
            let v = web.find(top, r#"href="(?<v>\d{2})/""#).context("no Fedora release found")?;
            let base = format!("{top}{v}/Workstation/{}/iso/", if arm { arch } else { "x86_64" });
            let name = if arm {
                format!(r#"Fedora-Workstation-Live-(osb-)?{v}[^"<>]*aarch64[^"<>]*\.iso|Fedora-Workstation-Live-aarch64-{v}[^"<>]*\.iso"#)
            } else {
                r#"Fedora-Workstation-Live[^"<>]*x86_64[^"<>]*\.iso"#.into()
            };
            web.newest(&base, &name, None)
        }
        "mint" => {
            let top = "https://mirrors.edge.kernel.org/linuxmint/stable/";
            let v = web.find(top, r#"href="(?<v>\d+(?:\.\d+)?)/""#).context("no Linux Mint release found")?;
            let file = format!("linuxmint-{v}-cinnamon-64bit.iso");
            let sha256 = web.sum(&format!("{top}{v}/sha256sum.txt"), &file);
            Ok(Source { url: format!("{top}{v}/{file}"), file, sha256, cloud: false })
        }
        "arch" => web.newest("https://geo.mirror.pkgbuild.com/iso/latest/", r"archlinux-\d{4}\.\d{2}\.\d{2}-x86_64\.iso", Some("sha256sums.txt")),
        "opensuse" => {
            let file = format!("openSUSE-Tumbleweed-DVD-{arch}-Current.iso");
            let at = if arm { "ports/aarch64/tumbleweed" } else { "tumbleweed" };
            Ok(Source { url: format!("https://download.opensuse.org/{at}/iso/{file}"), file, sha256: String::new(), cloud: false })
        }
        "kali" => web.newest("https://cdimage.kali.org/current/", &format!(r"kali-linux-\d{{4}}\.\d+-installer-{a}\.iso"), Some("SHA256SUMS")),
        "alpine" => {
            let base = format!("https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/{arch}/");
            web.newest(&base, &format!(r"alpine-virt-\d+\.\d+\.\d+-{arch}\.iso"), Some("{}.sha256"))
        }
        _ => bail!("unknown distribution"),
    }
}
