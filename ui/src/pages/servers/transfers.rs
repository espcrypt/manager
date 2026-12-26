//! Files that go to and from servers now, and files from there that are open
//! in a program here.

use crate::desk::{Desk, Res, Topic, ask};
use crate::icon;
use crate::kit::*;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::i18n::tr;
use espcrypt_core::server::{LOCAL, OpenFile, Transfer, TransferState as State, What, WorkState};
use espcrypt_core::t;
use std::time::Duration;

#[derive(Default)]
pub struct Transfers {
    pub list: Res<Vec<Transfer>>,
    pub files: Res<Vec<OpenFile>>,
}

fn file_text(s: WorkState) -> &'static str {
    match s {
        WorkState::Open | WorkState::Closed => t!("Opened"),
        WorkState::Saving => t!("Saving to the server…"),
        WorkState::Saved => t!("Saved on the server"),
        WorkState::Conflict => t!("Also changed elsewhere: saved as a copy"),
        WorkState::Waiting => t!("Waiting for the server; changes are kept safe here"),
        WorkState::Failed => t!("Not saved"),
    }
}

fn close(d: &Desk, f: &OpenFile) {
    let f = f.clone();
    d.flow(move |d| {
        let discard = matches!(f.state, WorkState::Waiting | WorkState::Failed);
        let why = t!("Its last changes are not on the server yet. They are lost if you close it now.");
        if discard && !d.ask(ask(t!("Close {0}?", f.name), why, t!("Close and throw away")).danger()) {
            return;
        }
        d.run("", |a| a.servers.close_file(&a.ctx, &f.id, discard));
        d.turn(Topic::Transfers);
    });
}

fn about(t: &Transfer) -> String {
    match t.state {
        State::Running => {
            let mut s = if t.note.is_empty() { t.current.clone() } else { tr(&t.note).into_owned() };
            s += &format!(" · {}", t!("{0}/{1} files", t.files_done, t.files));
            if t.total > 0 {
                s += &format!(" · {}", t!("{0} of {1}", bytes(t.done), bytes(t.total)));
            }
            if t.speed > 0.0 {
                s += &format!(" · {}/s", bytes(t.speed as i64));
            }
            s
        }
        State::Done if t.skipped > 0 => format!("{} · {}", t!("Done"), t!("{0} skipped", t.skipped)),
        State::Done => t!("Done").into(),
        State::Cancelled => t!("Stopped").into(),
        State::Failed => match &t.errors[..] {
            [] => t!("Failed").into(),
            [one] => capital(&tr(one)),
            all => t!("{0} problems: {1}", all.len(), all.iter().take(3).map(|e| tr(e)).collect::<Vec<_>>().join("; ")),
        },
    }
}

impl Transfers {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        let turn = d.turns(&[Topic::Transfers]);
        let files = self.files.every(d, 0, turn, Duration::from_secs(5), |a| Ok(a.servers.open_files())).data.unwrap_or_default();
        if !files.is_empty() {
            head(ui, t!("Files open from a server"));
            group(ui, |g| {
                for f in files.iter().filter(|f| f.state != WorkState::Closed) {
                    let bad = matches!(f.state, WorkState::Conflict | WorkState::Waiting | WorkState::Failed);
                    let saving = f.state == WorkState::Saving;
                    let text = if f.message.is_empty() { file_text(f.state).into() } else { capital(&tr(&f.message)) };
                    let mark = if saving { Mark::Busy } else { Mark::Dim(icon::FILE) };
                    g.row(Row::new(&f.name).mark(mark).sub(text).tone(if bad { WARN } else { MUTE }), |ui| {
                        if icon_button(icon::X, t!("Close")).look(Look::Quiet).show(ui) {
                            close(d, f);
                        }
                        if button(t!("Save now")).on(!saving).show(ui) {
                            let id = f.id.clone();
                            d.flow(move |d| {
                                d.run_say("", t!("Saved on the server"), |a| a.servers.save_open_file(&a.ctx, &id));
                            });
                        }
                        if button(t!("Open")).show(ui) {
                            let local = f.local.clone();
                            d.flow(move |d| d.app.open_path(&local));
                        }
                    });
                }
            });
            below(ui, t!("Changes are sent to the server a second after you save. Close a file here when you are done with it."));
        }
        let list = self.list.see(d, 0, turn, |a| Ok(a.servers.transfers())).data.unwrap_or_default();
        if list.is_empty() {
            return;
        }
        head_with(ui, t!("Transfers"), |ui| {
            if list.iter().any(|t| t.state != State::Running) && button(t!("Clear finished")).small().show(ui) {
                d.flow(|d| {
                    d.app.servers.clear_transfers();
                    d.turn(Topic::Transfers);
                });
            }
        });
        group(ui, |g| {
            for t in list.iter() {
                let mark = match t.kind {
                    What::Delete => icon::TRASH,
                    _ if t.to == LOCAL => icon::DOWNLOAD,
                    _ => icon::UPLOAD,
                };
                let running = t.state == State::Running;
                g.row(Row::new(&t.title).mark(Mark::Dim(mark)).sub(about(t)).tone(if t.state == State::Failed { BAD } else { MUTE }), |ui| {
                    if running && button(t!("Stop")).show(ui) {
                        d.app.servers.cancel_transfer(&t.id);
                    }
                });
                if running {
                    let part = (t.total > 0).then(|| (t.done as f32 / t.total as f32).clamp(0.0, 1.0));
                    g.under(44.0, |ui| meter(ui, part, 4.0, ACCENT));
                }
            }
        });
    }
}
