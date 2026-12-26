//! Finds a row on any page by its name.

use super::Model;
use super::input::{Input, Over};
use super::pages::{PAGES, Page};
use super::style::{cut, dim, help, muted, plain, selected, title};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::text::{Line, Span};

pub struct Search {
    pub input: Input,
    cursor: usize,
}

impl Default for Search {
    fn default() -> Search {
        Search { input: Input::new("name of a vault, code, key, site, setting…"), cursor: 0 }
    }
}

struct Hit {
    page: Page,
    row: usize,
    label: String,
}

impl Model {
    /// Every page but Home, which repeats others.
    fn hits(&self, s: &Search) -> Vec<Hit> {
        let text = s.input.value().to_lowercase();
        let words: Vec<&str> = text.split_whitespace().collect();
        if words.is_empty() {
            return vec![];
        }
        let mut out = Vec::new();
        for p in PAGES.iter().filter(|p| p.page != Page::Home) {
            for (row, r) in self.rows_of(p.page).into_iter().enumerate() {
                let text = format!("{} {}", p.name, r.label).to_lowercase();
                if (r.enter.is_some() || !r.keys.is_empty()) && words.iter().all(|w| text.contains(w)) {
                    out.push(Hit { page: p.page, row, label: r.label.trim().into() });
                }
            }
        }
        out
    }

    pub(super) fn key_search(&mut self, mut s: Search, k: KeyEvent) {
        let hits = self.hits(&s);
        match k.code {
            KeyCode::Esc => return,
            KeyCode::Up => s.cursor = s.cursor.saturating_sub(1),
            KeyCode::Down => s.cursor = (s.cursor + 1).min(hits.len().saturating_sub(1)),
            KeyCode::Enter => {
                if let Some(h) = hits.get(s.cursor) {
                    self.cursor.insert(h.page, h.row);
                    return self.go(h.page);
                }
            }
            _ => {
                s.input.key(k);
                s.cursor = 0;
            }
        }
        self.over = Over::Search(s);
    }

    pub(super) fn search_box(&self, s: &Search, w: usize, h: usize) -> Vec<Line<'static>> {
        let mut out = vec![Line::styled("Search everything", title()), Line::default(), s.input.line(w, true), Line::default()];
        let hits = self.hits(s);
        let show = h.saturating_sub(12).clamp(3, 10);
        let start = s.cursor.saturating_sub(show / 2).min(hits.len().saturating_sub(show));
        for (i, hit) in hits.iter().enumerate().skip(start).take(show) {
            let label = format!(" {} ", cut(&hit.label, 40));
            let label = Span::styled(label, if i == s.cursor { selected() } else { plain() });
            out.push(vec![label, "  ".into(), Span::styled(PAGES[hit.page as usize].name, muted())].into());
        }
        if hits.is_empty() && !s.input.value().is_empty() {
            out.push(Line::styled("Nothing found.", dim()));
        }
        if hits.len() > show {
            out.push(Line::styled(format!("{} more", hits.len() - show), dim()));
        }
        out.extend([Line::default(), help(&[("↑↓", "choose"), ("enter", "go there"), ("esc", "close")])]);
        out
    }
}
