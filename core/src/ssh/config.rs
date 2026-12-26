//! The part of ~/.ssh/config that tells ssh to ask this app for keys.

use anyhow::Result;
use std::fs;
use std::path::PathBuf;

const BEGIN: &str = "# >>> espcrypt >>>";
const MARKS: [(&str, &str); 2] =
    [(BEGIN, "# <<< espcrypt <<<"), ("# >>> picohsm-manager >>>", "# <<< picohsm-manager <<<")];

fn file() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".ssh").join("config")
}

pub fn installed() -> bool {
    fs::read(file()).is_ok_and(|b| memchr::memmem::find(&b, BEGIN.as_bytes()).is_some())
}

fn without(mut s: String, begin: &str, end: &str) -> String {
    while let Some(i) = s.find(begin) {
        match s[i..].find(end) {
            None => s.truncate(i),
            Some(j) => {
                let stop = i + j + end.len();
                let line = usize::from(s[stop..].starts_with('\n'));
                s.replace_range(i..stop + line, "");
            }
        }
    }
    s
}

pub fn set(on: bool) -> Result<()> {
    let p = file();
    let old = fs::read(&p).unwrap_or_default();
    let mut s = String::from_utf8_lossy(&old).into_owned();
    for (begin, end) in MARKS {
        s = without(s, begin, end);
    }
    if on {
        let path = super::agent::CONFIG_PATH;
        s = format!(
            "{BEGIN}\n# Added by espcrypt: ssh uses the SSH keys on your espvault.\nHost *\n    IdentityAgent \"{path}\"\n{}\n\n{s}",
            MARKS[0].1
        );
    }
    if !old.is_empty() {
        let _ = crate::util::write_file(&p.with_file_name("config.espcrypt.bak"), &old);
    }
    crate::util::write_file(&p, s.as_bytes())
}
