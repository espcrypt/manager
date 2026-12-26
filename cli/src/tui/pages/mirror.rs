//! Two boards that are kept the same.

use super::super::input::{Confirm, Field, Form};
use super::super::snap::{Read, short};
use super::super::style::{dim, warn};
use super::super::{Model, Row};
use super::board_named;
use anyhow::{Result, bail};
use espcrypt_core::app::{MirrorState, MirrorStatus};
use espcrypt_core::slots::Side;

fn said(s: MirrorStatus) -> Result<String> {
    if s.state == MirrorState::Failed {
        bail!(s.message);
    }
    Ok(s.message)
}

impl Model {
    pub(super) fn mirror_rows(&self) -> Vec<Row> {
        let c = &self.snap.settings.mirror;
        if !c.on() {
            return vec![Row::action("Start a mirror", "the backup board becomes a copy of the main board", Model::start_mirror)];
        }
        let last = if c.last_sync.is_empty() { "not yet" } else { &c.last_sync };
        let mut out = vec![
            Row::new("Mirror", format!("main {} · backup {} · last sync {last}", short(&c.main), short(&c.backup))).styled(dim()),
            Row::action("Check", "compare the two boards (USB or Wi-Fi)", |m| {
                m.work("Checking the mirror…", |a| said(a.mirror()), |m, said| {
                    m.notify(said);
                    m.refresh(Read::Changed);
                });
            }),
            Row::action("Sync now", "copy the newer board to the other", |m| {
                let text = "The board with newer data is copied to the other. If both changed, nothing is overwritten.";
                m.ask(Confirm::new("Sync the mirror?", text, |m| m.run("Syncing the mirror…", |a| said(a.sync_mirror_now()))));
            }),
        ];
        if self.snap.mirror.state == MirrorState::Conflict {
            for (side, name) in [(Side::Main, "main"), (Side::Backup, "backup")] {
                let detail = format!("copy {name} over the other board; the other's changes are lost");
                out.push(Row::new(format!("Keep {name}"), detail).styled(warn()).enter(move |m| {
                    let text = format!("The other board is overwritten with the data of {name}. Vaults that use it are closed first.");
                    let ask = Confirm::new(format!("Keep {name}?"), text, move |m| {
                        m.run(format!("Copying {name}…"), move |a| a.resolve_mirror(side).map(|()| format!("Both boards have the data of {name}")));
                    });
                    m.ask(ask.typed(&name.to_uppercase()));
                }));
            }
        }
        out.push(Row::new("Swap main and backup", "the backup becomes the main board").enter(|m| {
            if !m.app_blocks() {
                m.run("Saving…", |a| {
                    a.swap_mirror();
                    Ok("Main and backup swapped".into())
                });
            }
        }));
        out.push(Row::new("Stop the mirror", "both boards keep their data").enter(|m| {
            if !m.app_blocks() {
                m.ask(Confirm::new("Stop the mirror?", "Both boards keep their data; they are no longer kept the same.", |m| {
                    m.run("Saving…", |a| {
                        a.stop_mirror();
                        Ok("Mirror stopped".into())
                    });
                }));
            }
        }));
        out
    }

    fn start_mirror(&mut self) {
        if self.app_blocks() {
            return;
        }
        let boards = self.snap.boards.clone();
        if boards.len() < 2 {
            return self.fail("Connect both boards first (USB or Wi-Fi)");
        }
        let names: Vec<&str> = boards.iter().map(|b| short(&b.id)).collect();
        let fields = vec![Field::choice("Main", names.clone()), Field::choice("Backup", names.clone()).at(names[1])];
        let form = Form::new("Start a mirror", fields, move |m, v| {
            let (main, backup) = (v[0].clone(), v[1].clone());
            if main == backup {
                return m.fail("Choose two different boards");
            }
            let ids = (board_named(&boards, &main), board_named(&boards, &backup));
            let text = format!("The data on {backup} is replaced by the data on {main}.");
            let ask = Confirm::new(format!("Overwrite {backup}?"), text, move |m| {
                m.run(format!("Copying {main} to {backup}…"), move |a| {
                    a.start_mirror(&ids.0, &ids.1).map(|()| format!("{backup} now mirrors {main}"))
                });
            });
            m.ask(ask.typed("MIRROR"));
        });
        self.open(form.note("Everything on the backup board is replaced by the main board's data."));
    }
}
