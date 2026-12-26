//! The logins on the boards.

use super::super::front::{Given, given};
use super::super::input::{Confirm, Field, Form, Info, Over};
use super::super::snap::{On, short};
use super::super::style::ok;
use super::super::{Model, Row};
use super::at;
use crate::passwords::{describe, parse_code};
use anyhow::Result;
use espcrypt_core::app::App;
use espcrypt_core::passwords::{self, Account, Would, check, import, leaks};
use espcrypt_core::proc::Ctx;
use espcrypt_core::util::unix_now;
use espcrypt_core::time;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

const MANY_LINES: &str = "(several lines: change them in the app)";
const LEAKED: &str = "compares with the public list; only 5 of 40 characters of a hash leave this computer";

/// What is wrong with the passwords, the worst first.
fn problems(a: &App, accounts: &[Account], leaked: bool) -> Result<Vec<String>> {
    let mut seen = HashMap::new();
    if leaked {
        let tell = |done: usize, all: usize| a.progress("check", done as i64, all as i64, "Comparing with the list of leaked passwords");
        seen = leaks::leaks(&Ctx::new(), accounts, &tell)?.into_iter().map(|l| ((l.id, l.updated), l.count)).collect();
    }
    let mut out = Vec::new();
    for r in check::check(accounts, unix_now()) {
        let mut why = Vec::new();
        if let Some(n) = seen.get(&(r.id, r.updated)).filter(|n| **n > 0) {
            why.push((0, format!("leaked: seen {n} times in stolen lists")));
        }
        if let Some(w) = r.weak {
            why.push((1, format!("weak: {w}")));
        }
        if !r.same.is_empty() {
            why.push((2, format!("same password as {}", r.same.join(", "))));
        }
        if r.old {
            why.push((3, format!("not changed since {}", time::date(r.updated))));
        }
        if let Some((worst, _)) = why.first() {
            let text = why.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join(" · ");
            out.push((*worst, format!("{}: {text}", r.title)));
        }
    }
    out.sort_by_key(|x| x.0);
    Ok(out.into_iter().map(|x| x.1).collect())
}

impl Model {
    pub(super) fn login_rows(&self) -> Vec<Row> {
        let mut out: Vec<Row> = self.snap.logins.iter().map(|l| self.login_row(l)).collect();
        if out.is_empty() {
            out.push(self.nothing("No logins", "add one, or import them from another password manager"));
        }
        out.push(Row::action("+ Login", "name, password, website and 2FA key", Model::new_login));
        out.push(Row::action("↗ Import…", "an export of another password manager or 2FA app", Model::import_logins));
        out.push(Row::action("✓ Check passwords", "weak, reused and old ones; stays on this computer", |m| m.check_logins(false)));
        out.push(Row::action("✓ Check for leaked passwords", LEAKED, |m| m.check_logins(true)));
        out
    }

    fn login_row(&self, l: &On<Account>) -> Row {
        let a = &l.it;
        let mut row = Row::new(&a.title, a.login());
        let part = |row: Row, text: &str| {
            let between = if text.is_empty() || row.detail.is_empty() { "" } else { " · " };
            row.also(between).also(text)
        };
        if let Some((code, left)) = a.totp.as_ref().and_then(|t| passwords::code(t, unix_now())) {
            row = row.clone().also(if row.detail.is_empty() { "" } else { " · " }).part(code, ok()).also(format!(" {left:2} s"));
        }
        row = part(row, &a.urls.first().map(|u| import::host(u)).unwrap_or_default());
        row = part(row, &a.folder);
        if self.snap.boards.len() > 1 {
            row = part(row, short(&l.board));
        }
        let first = if a.password.is_empty() && a.totp.is_some() { "code" } else { "password" };
        let l = Rc::new(l.clone());
        row.with('\n', &l, move |m, l| m.copy_login(&l.it, first))
            .with('c', &l, |m, l| m.copy_login(&l.it, "code"))
            .with('u', &l, |m, l| m.copy_login(&l.it, "username"))
            .with('i', &l, |m, l| m.info(&l.it.title, &describe(&l.it, false)))
            .with('s', &l, |m, l| m.over = Over::Info(Info { secret: true, ..Info::new(&l.it.title, &describe(&l.it, true)) }))
            .with('e', &l, |m, l| m.login_form(&l.board, l.it.clone()))
            .with('x', &l, |m, l| {
                let (board, id, title) = (l.board.clone(), l.it.id, l.it.title.clone());
                let ask = Confirm::new(
                    format!("Delete {title}?"),
                    "The login is erased from the board. Keep another way to sign in.",
                    move |m| m.run("Deleting…", move |a| at(a, &board)?.delete_account(id).map(|()| format!("{title} deleted"))),
                );
                m.ask(ask.danger());
            })
    }

    fn copy_login(&mut self, a: &Account, field: &str) {
        let Ok(value) = passwords::field(a, field) else { return self.fail(format!("{} has no {field}", a.title)) };
        match self.app.copy_secret(&value) {
            Ok(()) => self.copied(&format!("{}: {field}", a.title)),
            Err(e) => self.fail(format!("Could not copy: {e:#}")),
        }
    }

    fn login_board(&mut self, next: impl FnOnce(&mut Model, &str) + 'static) {
        self.pick_board(self.snap.unlocked(), "Unlock a board first", next);
    }

    pub(super) fn new_login(&mut self) {
        self.login_board(|m, id| m.login_form(id, Account::default()));
    }

    fn login_form(&mut self, board: &str, a: Account) {
        let new = a.id == 0;
        let title = if new { "New login".into() } else { format!("Edit {}", a.title) };
        let password = if new { "empty = the board makes one of 24 characters" } else { "empty = keep it, new = the board makes one" };
        let code = if a.totp.is_some() { "empty = keep it, none = remove it" } else { "Base32 key or otpauth link; empty = none" };
        // One line cannot show notes of more lines, so those stay as they are.
        let long = a.notes.contains('\n');
        let fields = vec![
            Field::text("Name", "e.g. GitHub").with(&a.title),
            Field::text("Username", "").with(&a.username),
            Field::text("Email", "").with(&a.email),
            Field::secret("Password", password),
            Field::text("Websites", "github.com, …").with(&a.urls.join(", ")),
            Field::secret("2FA key", code),
            Field::text("Folder", "").with(&a.folder),
            Field::text("Notes", "").with(if long { MANY_LINES } else { &a.notes }),
        ];
        let board = board.to_string();
        self.open(Form::new(title, fields, move |m, v| {
            if v[0].trim().is_empty() {
                return m.fail("Give the login a name");
            }
            let mut a = a;
            (a.title, a.username, a.email, a.folder) = (v[0].clone(), v[1].clone(), v[2].clone(), v[6].clone());
            if !long {
                a.notes.clone_from(&v[7]);
            }
            a.urls = v[4].split(',').map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect();
            match v[5].trim() {
                "" => {}
                k if k.eq_ignore_ascii_case("none") => a.totp = None,
                k => match m.check(parse_code(k)) {
                    Some(t) => a.totp = Some(t),
                    None => return,
                },
            }
            m.run("Saving…", move |app| {
                let app = at(app, &board)?;
                match v[3].as_str() {
                    "" if !new => {}
                    p if p.is_empty() || !new && p == "new" => a.password = app.generate_password(24)?,
                    p => a.password = p.into(),
                }
                app.save_account(a)?;
                Ok(format!("{} saved", v[0]))
            });
        }));
    }

    pub(super) fn import_logins(&mut self) {
        self.login_board(|m, id| {
            let id = id.to_string();
            let fields = vec![Field::text("File", "path to the export"), Field::yes("Passwords"), Field::yes("2FA codes")];
            let form = Form::new("Import logins", fields, move |m, v| {
                let (board, file) = (id.clone(), v[0].clone());
                let read = move |a: &Arc<App>| given(Given::File(file), || at(a, &board)?.pick_passwords());
                m.work("Reading the file…", read, move |m, found| m.pick_logins(id, found, v[1] == "yes", v[2] == "yes"));
            });
            m.open(form.note("An export of another password manager or 2FA app. Drag it into the terminal."));
        });
    }

    fn pick_logins(&mut self, board: String, (format, rows, skipped): (String, Vec<passwords::Row>, Vec<String>), logins: bool, codes: bool) {
        for s in skipped {
            self.app.log("warn", format!("Import: skipped {s}"));
        }
        let field = |r: &passwords::Row| {
            let who = super::or(&r.username, &r.email);
            let who = if who.is_empty() { String::new() } else { format!(" · {who}") };
            let does = match r.status {
                Would::New => "new",
                Would::Adds => "adds to a login that is there",
                Would::Same => "is there already",
            };
            Field::yes(format!("{}{who} ({does})", r.title)).at(if r.status == Would::Same { "no" } else { "yes" })
        };
        let title = format!("Found {} login(s) · {format}", rows.len());
        if rows.is_empty() {
            return self.fail(title);
        }
        let form = Form::new(title, rows.iter().map(field).collect(), move |m, v| {
            let chosen: Vec<usize> = rows.iter().zip(&v).filter(|(_, v)| *v == "yes").map(|(r, _)| r.index).collect();
            if chosen.is_empty() {
                return;
            }
            m.run("Importing…", move |a| {
                let s = at(a, &board)?.import_passwords(&chosen, logins, codes)?;
                Ok(format!("{} added, {} completed, {} were there already; {} logins on the board", s.added, s.merged, s.duplicate, s.left))
            });
        });
        self.open(form.note("Choose which to add (←→)."));
    }

    pub(super) fn check_logins(&mut self, leaked: bool) {
        let accounts: Vec<Account> = self.snap.logins.iter().map(|l| l.it.clone()).collect();
        let checked = accounts.iter().filter(|a| !a.password.is_empty()).count();
        if checked == 0 {
            return self.fail("There are no logins to check");
        }
        self.work("Checking passwords…", move |a| problems(a, &accounts, leaked), move |m, found| {
            if found.is_empty() {
                return m.info(format!("{checked} passwords checked"), "Nothing wrong with them.");
            }
            m.info(format!("{} of {checked} passwords need attention", found.len()), &found.join("\n"));
        });
    }
}
