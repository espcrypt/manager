//! Work that takes a while, and the bar that shows it. Every call with a name
//! below is a job; progress belongs to the job that causes it.

use espcrypt_core::machine::ONLY_PART;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// What the bar says until the app itself reports more. An empty text stays
/// hidden until then: those first open a window to choose a file, or their page
/// shows what happens.
fn first_words(name: &str) -> &'static str {
    match name {
        "OpenVault" => "Opening the vault…",
        "LockVault" => "Locking the vault…",
        "LockVaults" => "Locking your vaults…",
        "MakeVault" => "Making the vault…",
        "DeleteVault" => "Deleting the vault…",
        "RenameVault" => "Renaming the vault…",
        "PasswordVault" => "Changing the vault password…",
        "KeyfileVault" => "Making a new keyfile…",
        "SaferVault" => "Giving the vault a new key…",
        "LargerVault" => "Making the vault larger…",
        "TransferVault" => "Writing the vault again…",
        "MakeServerVault" => "Making the vault on the server…",
        "DeleteServerVault" => "Deleting the vault from the server…",
        "VaultToServer" => "Copying the vault to the server…",
        "VaultHere" => "Copying the vault to this computer…",
        "MakeServerShare" => "Making the shared folder…",
        "OpenServerShare" => "Opening the shared folder…",
        "CloseServerShare" => "Closing the shared folder…",
        "DeleteServerShare" => "Deleting the shared folder…",
        "RenameServerShare" => "Renaming the shared folder…",
        "MeasureServer" => "Measuring the connection…",
        "AddressServer" => "Checking the addresses…",
        "RemoveServer" => "Removing the server…",
        "RenameServer" => "Renaming the server…",
        "CopyAcrossServer" => "Copying to the other server…",
        "SyncServer" => "Comparing both servers…",
        "FileServer" => "Getting the file from the server…",
        "FolderServer" => "Making the folder…",
        "MakeMachine" => "Making the machine…",
        "MakeServerMachine" => "Making the machine on the server…",
        "StartMachine" => "Starting the machine…",
        "StopMachine" => "Stopping the machine…",
        "DeleteMachine" => "Deleting the machine…",
        "SaveMachine" => "Saving the machine…",
        "UpgradeMachine" => "Making the disk safer…",
        "OpenMachine" => "Opening the machine…",
        "MachineToServer" => "Copying the machine to the server…",
        "MachineHere" => "Copying the machine to this computer…",
        "CopyMachine" => "Copying the machine…",
        "SetupMachine" => "Preparing the setup…",
        "InstallQEMU" => "Installing QEMU…",
        "Rename" => "Renaming…",
        "Save" => "Saving…",
        "Delete" => "Deleting…",
        "MakeSSH" => "Making the SSH key on your espvault…",
        "DeleteSSH" => "Deleting the SSH key…",
        "MakeKey" => "Making the key on your espvault…",
        "DeleteKey" => "Deleting the key…",
        "StoreKey" => "Storing the key on your espvault…",
        "StoreCertificate" => "Storing the certificate…",
        "MakeCertificate" => "Making the certificate…",
        "RemoveCertificate" => "Removing the certificate…",
        "SignCertificate" => "Signing the certificate…",
        "SignMessage" => "Signing the message…",
        "MakeKeyfile" => "Making the keyfile on your espvault…",
        "SaveAccount" => "Saving the account…",
        "DeleteAccount" => "Deleting the account…",
        "StoreAccounts" => "Storing the accounts on your espvault…",
        "SaveItem" => "Saving on your espvault…",
        "DeletePasskey" => "Deleting the passkey…",
        "Compare" => "Comparing your espvaults…",
        "Swap" => "Swapping…",
        "Sync" => "Starting the sync…",
        "SyncNow" => "Syncing your espvaults…",
        "Backup" => "Making a backup…",
        "LookBackups" => "Looking for backups on the server…",
        "GetBackup" => "Getting the backup from the server…",
        "Restore" => "Restoring the backup…",
        "EncryptFiles" => "Encrypting…",
        "DecryptFiles" => "Decrypting…",
        "OpenFile" => "Opening the file…",
        "CloseFile" => "Saving and closing…",
        "MakeCode" => "Making the code on your espvault…",
        "Wireless" => "Saving the wireless settings…",
        "Pair" => "Pairing this computer…",
        "Unpair" => "Removing the computer…",
        "Flash" => "Installing the firmware…",
        "UpdateBoard" | "UpdatePasskey" => "Updating the firmware…",
        "Chip" => "Reading the chip…",
        "InstallUpdate" => "Downloading the update…",
        _ => "",
    }
}

/// Whether progress of this kind can come from that job. One call often reports
/// in two kinds (the server, then the vault): still one job, one bar.
fn can_cause(name: &str, task: &str) -> bool {
    match task {
        "server" | "vault" | "vm" => ["Vault", "Machine", "Server", "Keyfile", "QEMU", "Backup", "SSH"].iter().any(|w| name.contains(w)),
        "flash" => name == "Flash",
        "vaultupdate" => name == "UpdateBoard",
        "passkeyupdate" => name == "UpdatePasskey",
        "update" => name == "InstallUpdate",
        "tailnet" => name == "Tailnet",
        "files" => ["EncryptFiles", "DecryptFiles", "OpenFile"].contains(&name),
        _ => false,
    }
}

/// Work that goes the same way every time. How long each step took is
/// remembered, so that the bar shows the real step and moves at the speed
/// measured before. What waits for a person or depends on a size is not here.
const TIMED: [&str; 6] = ["OpenVault", "LockVault", "StartMachine", "OpenServerShare", "CloseServerShare", "MeasureServer"];

const SHOW_AFTER: Duration = Duration::from_millis(400);
const DONE_FOR: Duration = Duration::from_millis(700);
const QUIET: Duration = Duration::from_secs(15);
/// The time left follows the speed of the last while, not of the whole job.
const RECENT: Duration = Duration::from_secs(8);

#[derive(Clone, Debug)]
pub struct Job {
    pub id: u64,
    name: &'static str,
    task: &'static str,
    pub text: String,
    pub done: i64,
    pub total: i64,
    /// Seconds, 0 when not known.
    pub left: f64,
    /// Bytes in a second, 0 when it counts something else.
    pub speed: f64,
    pub ended: Option<Instant>,
    born: Instant,
    heard: Instant,
    /// The sheet it was started from.
    pub sheet: u64,
    marks: Vec<(Instant, i64)>,
    said: Vec<String>,
    steps: Vec<(String, Instant)>,
    plan: Option<Vec<(String, u64)>>,
    /// Something the app does by itself.
    alone: bool,
}

/// How far a job is.
pub struct Reach {
    /// None when nobody can know.
    pub part: Option<f32>,
    pub counted: bool,
    pub step: usize,
    pub steps: usize,
}

fn stage(text: &str) -> String {
    text.split(' ').next().unwrap_or("").replace('…', "")
}

impl Job {
    pub fn reach(&self, now: Instant) -> Reach {
        if self.ended.is_some() {
            return Reach { part: Some(1.0), counted: false, step: 0, steps: 0 };
        }
        let at = self.steps.len();
        let plan = self.plan.as_ref().filter(|p| at <= p.len() && self.steps.iter().zip(p.iter()).all(|(s, k)| s.0 == k.0));
        let (step, steps) = plan.filter(|p| p.len() > 1).map_or((0, 0), |p| (at, p.len()));
        if self.total > 0 {
            return Reach { part: Some((self.done as f32 / self.total as f32).min(1.0)), counted: true, step, steps };
        }
        let all: u64 = plan.map_or(0, |p| p.iter().map(|s| s.1).sum());
        let (Some(plan), true) = (plan, all > 0) else { return Reach { part: None, counted: false, step, steps } };
        let before: u64 = plan[..at - 1].iter().map(|s| s.1).sum();
        // Slower than the other times: wait before the end of this step, never past it.
        let mine = (now - self.steps[at - 1].1).as_millis() as f32;
        let mine = mine.min(plan[at - 1].1 as f32 * 0.95);
        Reach { part: Some((before as f32 + mine) / all as f32), counted: false, step, steps }
    }

    fn shown(&self, now: Instant) -> bool {
        if self.alone || first_words(self.name).is_empty() { !self.text.is_empty() } else { now - self.born >= SHOW_AFTER }
    }

    pub fn moves(&self) -> bool {
        self.plan.is_some() && self.ended.is_none()
    }
}

#[derive(Default)]
pub struct Jobs {
    list: Vec<Job>,
    last: u64,
    times: HashMap<String, Vec<(String, u64)>>,
}

fn kept() -> std::path::PathBuf {
    espcrypt_core::config::dir().join("job-times.json")
}

impl Jobs {
    pub fn load() -> Jobs {
        let times = std::fs::read(kept()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Jobs { times, ..Default::default() }
    }

    pub fn begin(&mut self, name: &'static str, sheet: u64) -> u64 {
        let text = first_words(name);
        let plan = TIMED.contains(&name).then(|| self.times.get(name).cloned()).flatten();
        self.add(name, "", text, sheet, plan)
    }

    fn add(&mut self, name: &'static str, task: &'static str, text: &str, sheet: u64, plan: Option<Vec<(String, u64)>>) -> u64 {
        self.last += 1;
        let now = Instant::now();
        self.list.push(Job {
            id: self.last,
            name,
            task,
            text: text.into(),
            done: 0,
            total: 0,
            left: 0.0,
            speed: 0.0,
            ended: None,
            born: now,
            heard: now,
            sheet,
            marks: Vec::new(),
            said: vec![text.into()],
            steps: vec![(stage(text), now)],
            plan,
            alone: name.is_empty(),
        });
        self.last
    }

    pub fn end(&mut self, id: u64, ok: bool) {
        let now = Instant::now();
        let Some(at) = self.list.iter().position(|j| j.id == id && j.ended.is_none()) else { return };
        if ok && TIMED.contains(&self.list[at].name) {
            self.remember(at, now);
        }
        // What failed says so itself; a full bar would tell the opposite.
        if !ok || !self.list[at].shown(now) {
            self.list.remove(at);
        } else {
            self.list[at].ended = Some(now);
        }
    }

    fn remember(&mut self, at: usize, now: Instant) {
        let j = &self.list[at];
        let ends = j.steps.iter().skip(1).map(|s| s.1).chain([now]);
        let took: Vec<(String, u64)> = j.steps.iter().zip(ends).map(|(s, end)| (s.0.clone(), (end - s.1).as_millis() as u64)).collect();
        let before = self.times.get(j.name).filter(|b| b.len() == took.len() && b.iter().zip(&took).all(|(a, b)| a.0 == b.0));
        let middle = match before {
            Some(b) => took.iter().zip(b).map(|(s, b)| (s.0.clone(), (s.1 + b.1) / 2)).collect(),
            None => took,
        };
        self.times.insert(j.name.into(), middle);
        if let Ok(b) = serde_json::to_vec(&self.times) {
            let _ = espcrypt_core::util::write_file(&kept(), &b);
        }
    }

    fn owner(&self, task: &str, text: &str) -> Option<usize> {
        let able: Vec<usize> = (0..self.list.len())
            .filter(|i| {
                let j = &self.list[*i];
                j.ended.is_none() && if j.alone { j.task == task } else { can_cause(j.name, task) }
            })
            .collect();
        // With two at once, the words tell whose it is.
        let last = |f: &dyn Fn(&Job) -> bool| able.iter().rev().find(|i| f(&self.list[**i])).copied();
        last(&|j| j.text == text).or_else(|| last(&|j| j.said.iter().any(|s| s == text))).or(able.last().copied())
    }

    pub fn progress(&mut self, task: &'static str, done: i64, total: i64, text: &str) {
        let now = Instant::now();
        let at = match self.owner(task, text) {
            Some(at) => at,
            None => {
                // Something the app does by itself. Nobody tells when it is
                // ready, so only show it when it counts to an end.
                if total <= 0 || done >= total {
                    return;
                }
                self.add("", task, "", 0, None);
                self.list.len() - 1
            }
        };
        let j = &mut self.list[at];
        j.heard = now;
        if !text.is_empty() && text != j.text {
            j.text = text.into();
            (j.done, j.total, j.left, j.speed) = (0, 0, 0.0, 0.0);
            j.marks.clear();
            j.said.push(text.into());
            let next = stage(text);
            if j.steps.last().is_none_or(|s| s.0 != next) {
                j.steps.push((next, now));
            }
        }
        if total > 0 {
            if total != j.total {
                (j.left, j.speed) = (0.0, 0.0);
                j.marks.clear();
            }
            j.done = if total == j.total { j.done.max(done) } else { done };
            j.total = total;
            if j.marks.last().is_none_or(|m| now - m.0 >= Duration::from_millis(500)) {
                j.marks.push((now, j.done));
            }
            while j.marks.len() > 2 && now - j.marks[1].0 >= RECENT {
                j.marks.remove(0);
            }
            let (time, moved) = ((now - j.marks[0].0).as_secs_f64(), j.done - j.marks[0].1);
            if time > 2.0 && moved > 0 {
                j.left = time * (j.total - j.done) as f64 / moved as f64;
                // These count in bytes, so their speed means something.
                j.speed = if matches!(task, "server" | "vm") && total != ONLY_PART { moved as f64 / time } else { 0.0 };
            }
        } else {
            (j.done, j.total, j.left, j.speed) = (0, 0, 0.0, 0.0);
            j.marks.clear();
        }
        if j.alone && total > 0 && done >= total {
            let id = j.id;
            self.end(id, true);
        }
    }

    /// What the bar shows now, and forgets what is over.
    pub fn shown(&mut self) -> Vec<Job> {
        let now = Instant::now();
        self.list.retain(|j| j.ended.is_none_or(|e| now - e < DONE_FOR) && !(j.alone && now - j.heard > QUIET));
        self.list.iter().filter(|j| j.shown(now)).cloned().collect()
    }

    /// Whether something will show or go without anything else happening.
    pub fn waiting(&self) -> bool {
        !self.list.is_empty()
    }
}

/// The time that is left, in words.
pub fn left(seconds: f64) -> String {
    use espcrypt_core::t;
    match seconds {
        s if s <= 0.0 => String::new(),
        s if s < 50.0 => t!("{0} s left", ((s / 5.0).ceil() * 5.0).max(5.0)),
        s if s < 5400.0 => t!("{0} min left", (s / 60.0).round().max(1.0)),
        s => t!("{0} h left", (s / 3600.0).round()),
    }
}
