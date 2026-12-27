//! Drawing.

use super::input::{Confirm, Form, Info, Over};
use super::pages::{PAGES, Page};
use super::snap::short;
use super::style::*;
use super::{Model, Row};
use espcrypt_core::app::MirrorState;
use espcrypt_core::release::VERSION;
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Padding, Paragraph};
use unicode_width::UnicodeWidthStr;

const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const MENU: u16 = 25;

type Spans = Vec<Span<'static>>;

fn width(l: &[Span]) -> usize {
    l.iter().map(Span::width).sum()
}

fn panel(focus: bool) -> Block<'static> {
    Block::bordered().border_type(BorderType::Rounded).border_style(if focus { ok() } else { ratatui::style::Style::new().fg(BORDER) })
}

impl Model {
    pub(super) fn draw(&mut self, f: &mut Frame) {
        let all = f.area();
        let (w, h) = (all.width, all.height);
        if w < 30 || h < 8 {
            return f.render_widget(Line::styled("Make this window larger", warn()), all);
        }
        let modal = match &self.over {
            Over::Nothing => None,
            Over::Form(x) => Some((self.form(x, w.min(84) as usize - 8, h as usize), w.min(84), false)),
            Over::Confirm(x) => Some((self.confirm(x, w.min(80) as usize - 8), w.min(80), x.danger)),
            Over::Info(x) => Some((info(x, w.min(82) as usize - 8, h as usize), w.min(82), false)),
            Over::Search(x) => Some((self.search_box(x, w.min(80) as usize - 8, h as usize), w.min(80), false)),
        };
        if let Some((lines, width, danger)) = modal {
            let height = (lines.len() as u16 + 4).min(h);
            let area = Rect { x: (w - width) / 2, y: (h - height) / 2, width, height };
            let mut block = panel(true).padding(Padding::symmetric(3, 1));
            if danger {
                block = block.border_style(err());
            }
            f.render_widget(Clear, all);
            f.render_widget(Paragraph::new(lines).block(block), area);
            // What went wrong shows here too, such as a word that does not fit.
            if self.toast.is_some() && area.bottom() < h {
                f.render_widget(self.footer(w as usize), Rect { y: h - 1, height: 1, ..all });
            }
            return;
        }
        f.render_widget(Paragraph::new(self.header(w as usize)), Rect { height: 2, ..all });
        let body = Rect { y: 3, height: h - 5, ..all };
        self.menu(f, Rect { width: MENU, ..body });
        let page = Rect { x: MENU + 1, width: w - MENU - 1, ..body };
        let lines = self.page_lines(page.width as usize - 6, page.height as usize - 4);
        f.render_widget(Paragraph::new(lines).block(panel(self.focus).padding(Padding::symmetric(2, 1))), page);
        f.render_widget(self.footer(w as usize), Rect { y: h - 1, height: 1, ..all });
    }

    fn spin(&self) -> Span<'static> {
        Span::styled(SPIN[self.phase % SPIN.len()], accent())
    }

    fn header(&self, w: usize) -> Vec<Line<'static>> {
        let s = &self.snap;
        let mut title: Spans = vec![" ".into()];
        title.extend(gradient("▌espcrypt", self.phase / 2));
        let mut pills: Vec<Spans> = self.search_state().into_iter().collect();
        if !self.loaded {
            pills.push(vec![self.spin(), Span::styled(" looking for boards…", muted())]);
        } else {
            if s.boards.is_empty() {
                pills.push(vec![pill("no board", false)]);
            }
            for b in &s.boards {
                let name = b.with_way(short(&b.id));
                pills.push(vec![match () {
                    _ if !b.st.initialized && !b.st.no_passphrase => warn_pill(name + " no passphrase"),
                    _ if self.app.is_unlocking(&b.id) => warn_pill(name + " unlocking…"),
                    _ if b.st.unlocked => pill(name + " unlocked", true),
                    _ => warn_pill(name + " locked"),
                }]);
            }
            let open = s.open_vaults();
            let text = if open > 0 { format!("{open} vault(s) open") } else { format!("{} vault(s)", s.vaults.len()) };
            pills.push(vec![pill(text, open > 0)]);
        }
        let mut right: Spans = Vec::new();
        for p in pills {
            if !right.is_empty() {
                right.push(" ".into());
            }
            right.extend(p);
        }
        let right = cut_spans(right, w.saturating_sub(width(&title) + 2));
        title.push(" ".repeat(w.saturating_sub(width(&title) + width(&right) + 1)).into());
        title.extend(right);
        let sub = format!("vaults, passwords, 2FA, passkeys and SSH keys on your espvault · {VERSION}");
        vec![title.into(), vec![" ".into(), Span::styled(cut(&sub, w - 2), dim())].into()]
    }

    /// What is looked for over the air.
    fn search_state(&self) -> Option<Spans> {
        let st = self.app.wireless_search();
        let what = match st.connecting.first() {
            Some(name) => format!("connecting {name}…"),
            None if st.waiting.is_empty() => return None,
            None if st.both => "searching Wi-Fi and Bluetooth…".into(),
            None if st.ble => "searching Bluetooth…".into(),
            None if st.now => "searching Wi-Fi…".into(),
            None => return Some(vec![Span::styled(format!("◌ {} paired not found", st.waiting.len()), dim())]),
        };
        Some(vec![self.spin(), " ".into(), Span::styled(what, accent())])
    }

    fn menu(&self, f: &mut Frame, area: Rect) {
        // What fits, with the page in it.
        let room = PAGES.len().min(area.height.saturating_sub(4).max(1) as usize);
        let first = (self.page as usize).saturating_sub(room / 2).min(PAGES.len() - room);
        let item = |p: &super::pages::About| {
            let style = match p.page == self.page {
                true if self.focus => accent(),
                true => selected(),
                false => muted(),
            };
            let text = format!(" {}  {}", p.icon, p.name);
            let pad = 21usize.saturating_sub(text.width());
            Line::styled(text + &" ".repeat(pad), style)
        };
        let lines: Vec<Line> = PAGES[first..first + room].iter().map(item).collect();
        f.render_widget(Paragraph::new(lines).block(panel(!self.focus).padding(Padding::uniform(1))), area);
    }

    fn footer(&self, w: usize) -> Line<'static> {
        let mut out: Spans = vec![" ".into()];
        if let Some(t) = &self.toast {
            let (icon, style) = if t.good { ("✓ ", ok()) } else { ("✗ ", err()) };
            out.push(Span::styled(icon.to_string() + &cut(&t.text.replace('\n', " "), w.saturating_sub(5)), style));
            return out.into();
        }
        const KEYS: [(&str, &str); 11] = [
            ("↑↓", "move"),
            ("→/enter", "open"),
            ("←/esc", "back"),
            ("q", "quit"),
            ("tab", "switch panel"),
            ("/", "search"),
            (":", "command"),
            ("1-9 0", "jump"),
            ("r", "refresh"),
            ("R", "search air"),
            ("", ""),
        ];
        for n in (1..KEYS.len()).rev() {
            let l = help(&KEYS[..n]);
            if l.width() + 2 <= w {
                out.extend(l.spans);
                break;
            }
        }
        out.into()
    }

    // ---- The page ----

    fn page_lines(&mut self, w: usize, h: usize) -> Vec<Line<'static>> {
        let about = &PAGES[self.page as usize];
        let mut out = vec![Line::styled(about.name, title())];
        out.extend(lines(about.intro, w, muted()));
        out.push(Line::default());
        match self.page {
            Page::Home => self.summary(&mut out, w),
            Page::Wireless if !self.nearby.is_empty() => {
                out.push(Line::styled("Over the air:", muted()));
                out.extend(self.nearby.iter().map(|l| Line::styled(cut(&format!("  {l}"), w), muted())));
                out.push(Line::default());
            }
            Page::Mirror => self.mirror_state(&mut out, w),
            Page::Activity => {
                self.log(&mut out, w, h);
                return out;
            }
            _ => {}
        }
        let rows = self.rows();
        let cursor = self.cursor.entry(self.page).or_default();
        *cursor = (*cursor).min(rows.len().saturating_sub(1));
        let cursor = *cursor;
        let busy = self.busy_lines(w);
        let mut room = h.saturating_sub(out.len() + busy.len()).max(1);
        let mut start = 0;
        if rows.len() > room {
            room = room.saturating_sub(2).max(1);
            start = cursor.saturating_sub(room / 2).min(rows.len() - room);
        }
        let end = rows.len().min(start + room);
        if start > 0 {
            out.push(Line::styled(format!("  ↑ {start} more"), dim()));
        }
        for (i, r) in rows.iter().enumerate().take(end).skip(start) {
            out.push(row(r, i == cursor && self.focus, w));
        }
        if end < rows.len() {
            out.push(Line::styled(format!("  ↓ {} more", rows.len() - end), dim()));
        }
        out.extend(busy);
        out
    }

    fn busy_lines(&self, w: usize) -> Vec<Line<'static>> {
        if self.busy.is_empty() {
            return vec![];
        }
        let mut out = vec![Line::default(), vec![self.spin(), " ".into(), Span::styled(cut(&self.busy, w.saturating_sub(2)), accent())].into()];
        let p = &self.progress;
        if p.total > 0 {
            let mut l = bar(p.done, p.total, w.saturating_sub(8).clamp(10, 60));
            l.push(Span::styled(format!("  {:3}%", (p.done * 100 / p.total).clamp(0, 100)), title()));
            out.extend([Line::default(), l.into()]);
        }
        out
    }

    fn summary(&self, out: &mut Vec<Line<'static>>, w: usize) {
        let s = &self.snap;
        let half = (w * 55 / 100).max(28);
        let boards = match s.boards.len() {
            0 if !s.busy.is_empty() => vec![Span::styled("held by the app", warn())],
            0 => vec![Span::styled("none on USB or in the air", err())],
            n => vec![Span::styled(n.to_string(), ok()), Span::styled(format!(", {} unlocked", s.unlocked().len()), muted())],
        };
        let agent = match () {
            _ if s.agent.running => Span::styled("running", ok()),
            _ if s.agent_elsewhere => Span::styled("runs in the app", ok()),
            _ => Span::styled("off", plain()),
        };
        let n = |n: usize| vec![Span::styled(n.to_string(), plain())];
        let creds = s.passkeys.iter().map(|(_, l)| l.len()).sum();
        let vaults = vec![Span::styled(format!("{}, {} open", s.vaults.len(), s.open_vaults()), plain())];
        let left = [("Boards", boards), ("Paired (air)", n(s.settings.wireless.len())), ("Servers", n(s.servers.len())), ("SSH agent", vec![agent])];
        let right = [("Vaults", vaults), ("Codes", n(s.slots.len())), ("SSH keys", n(s.ssh.len())), ("Passkeys", n(creds))];
        for ((k, v), (rk, rv)) in left.into_iter().zip(right) {
            let mut l = vec![Span::styled(format!("{k:<14}"), muted())];
            l.extend(cut_spans(v, half - 15));
            l.push(" ".repeat(half.saturating_sub(width(&l))).into());
            l.push(Span::styled(format!("{rk:<10}"), muted()));
            l.extend(rv);
            out.push(l.into());
        }
        out.push(Line::default());
    }

    fn mirror_state(&self, out: &mut Vec<Line<'static>>, w: usize) {
        let m = &self.snap.mirror;
        if m.state == MirrorState::Off {
            return;
        }
        for (name, b) in [("main", &m.main), ("backup", &m.backup)] {
            let state = match (&b.status, &b.board) {
                (Some(st), Some(e)) => {
                    let open = if st.unlocked { "unlocked" } else { "locked" };
                    let over = if e.transport() == "wifi" { &e.port } else { e.way() };
                    format!("{open}  over {over}  rev {}  {}", st.rev, st.container_hash)
                }
                _ => "not here".into(),
            };
            out.push(Line::styled(cut(&format!("{name:<6} {}  {state}", short(&b.id)), w), muted()));
        }
        let style = match m.state {
            MirrorState::Same => ok(),
            MirrorState::Failed => err(),
            _ => warn(),
        };
        out.extend(lines(&m.message, w, style));
        out.extend(lines(m.note, w, dim()));
        out.push(Line::default());
    }

    fn log(&self, out: &mut Vec<Line<'static>>, w: usize, h: usize) {
        let lines: Vec<_> = self.app.log_lines().into_iter().filter(|l| l.level != "debug").collect();
        if lines.is_empty() {
            return out.push(Line::styled("Nothing logged yet.", dim()));
        }
        let room = h.saturating_sub(out.len()).max(1);
        for l in &lines[lines.len().saturating_sub(room)..] {
            let style = match l.level {
                "error" => err(),
                "warn" => warn(),
                _ => plain(),
            };
            out.push(vec![Span::styled(format!("{} ", l.time), dim()), Span::styled(cut(&l.text, w.saturating_sub(l.time.width() + 1)), style)].into());
        }
    }

    // ---- What stands over it ----

    fn form(&self, f: &Form, w: usize, h: usize) -> Vec<Line<'static>> {
        let mut out: Vec<Line> = vec![cut_spans(gradient(&f.title, self.phase / 2), w).into()];
        out.extend(lines(&f.note, w, muted()));
        out.push(Line::default());
        let (first, last) = f.window(h.saturating_sub(8 + out.len()));
        if first > 0 {
            out.push(Line::styled("↑ more", dim()));
        }
        for (i, field) in f.fields.iter().enumerate().take(last + 1).skip(first) {
            if !f.visible(i) {
                continue;
            }
            let focus = i == f.focus;
            out.push(Line::styled(cut(&field.label, w), if focus { accent() } else { muted() }));
            if field.options.is_empty() {
                out.push(field.input.line(w, focus));
            } else {
                out.extend(options(field.options_line(focus), w, field.choice));
            }
            out.push(Line::default());
        }
        if f.more_after(last) {
            out.push(Line::styled("↓ more", dim()));
        }
        out.push(help(&[("enter", "next/ok"), ("tab", "next"), ("←→", "choose"), ("esc", "cancel")]));
        out
    }

    fn confirm(&self, c: &Confirm, w: usize) -> Vec<Line<'static>> {
        let mut out = if c.danger { lines(&format!("⚠ {}", c.title), w, err().bold()) } else { lines(&c.title, w, title()) };
        out.push(Line::default());
        out.extend(lines(&c.message, w, plain()));
        out.push(Line::default());
        if c.word.is_empty() {
            out.push(help(&[("y/enter", "yes"), ("n/esc", "no")]));
        } else {
            let word = Span::styled(c.word.clone(), err());
            out.push(vec![Span::styled("Type ", muted()), word, Span::styled(" and press enter", muted())].into());
            out.extend([c.input.line(w, true), Line::default(), help(&[("esc", "cancel")])]);
        }
        out
    }
}

/// Options that do not fit on one line show those around the chosen one.
fn options(l: Line<'static>, w: usize, choice: usize) -> Vec<Line<'static>> {
    if l.width() <= w {
        return vec![l];
    }
    // The indent, and then every option with a space between them.
    let all: Vec<Span> = l.spans.into_iter().skip(1).step_by(2).collect();
    let (mut from, mut to) = (choice, choice + 1);
    let size = |from: usize, to: usize| all[from..to].iter().map(|s| s.width() + 1).sum::<usize>() + 6;
    loop {
        let before = (from, to);
        if to < all.len() && size(from, to + 1) <= w {
            to += 1;
        }
        if from > 0 && size(from - 1, to) <= w {
            from -= 1;
        }
        if (from, to) == before {
            break;
        }
    }
    let mut out = vec![Span::styled(if from > 0 { "← " } else { "  " }, dim())];
    for s in &all[from..to] {
        out.push(Span::styled(cut(&s.content, w - 6), s.style));
        out.push(" ".into());
    }
    if to < all.len() {
        out.push(Span::styled("→", dim()));
    }
    vec![out.into()]
}

fn row(r: &Row, chosen: bool, w: usize) -> Line<'static> {
    let name = cut(&r.label, w.saturating_sub(6));
    let room = w.saturating_sub(name.width() + 6);
    let mut out: Spans = if chosen {
        vec![Span::styled(format!(" › {name} "), selected())]
    } else {
        vec!["   ".into(), Span::styled(name + " ", r.style.unwrap_or(plain()))]
    };
    if room >= 3 {
        out.push("  ".into());
        out.extend(cut_spans(r.detail.clone(), room));
    }
    out.into()
}

fn info(i: &Info, w: usize, h: usize) -> Vec<Line<'static>> {
    let mut out = lines(&i.title, w, title());
    out.push(Line::default());
    let room = h.saturating_sub(out.len() + 6);
    let mut body = Vec::new();
    for l in &i.body {
        if l.width() <= w {
            body.push(l.clone());
        } else {
            body.extend(lines(&l.to_string(), w, l.style));
        }
    }
    if body.len() > room {
        body.truncate(room.saturating_sub(1));
        body.push(Line::styled("…", dim()));
    }
    out.extend(body);
    out.extend([Line::default(), help(&[("c", "copy"), ("enter/esc", "close")])]);
    out
}
