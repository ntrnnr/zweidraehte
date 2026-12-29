//! The panes of the monitor in its own tab.
//!
//! The connection belongs to all of them and is in the bar above. There is one
//! pane for a device at most, as a connection takes one request at a time, and
//! one for the keys. The telegrams can be shown several times, each with a filter
//! of its own.

use std::collections::BTreeMap;

use eframe::egui::{Rect, Ui};
use serde::{Deserialize, Serialize};

use super::{Monitor, MonitorView, Page};
use crate::connection::Interfaces;
use crate::icons::{self, Icon};
use crate::language::texts;
use crate::layout::{Direction, Layout, PaneId};
use crate::navigation::Item;
use crate::panes::{PaneButton, show_dividers, show_head, show_selector, within};
use crate::settings::expert_mode;
use crate::widgets::BAR_HEIGHT;

const SELECTOR_WIDTH: f32 = 160.0;
/// What a page gets of the height. Its tables need the width, so it goes above
/// the telegrams.
const SHARE_OF_PAGE: f32 = 0.45;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Content {
    Telegrams,
    Page(Page),
}

struct Pane {
    content: Content,
    /// Kept while the pane shows something else.
    view: MonitorView,
}

pub struct MonitorPanes {
    layout: Layout,
    panes: BTreeMap<PaneId, Pane>,
    next_pane: PaneId,
}

/// Which panes there were, kept between runs. What they were showing is not, as
/// a filter is for one recording.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Arrangement {
    layout: Layout,
    contents: BTreeMap<PaneId, Content>,
}

impl Content {
    fn look(self) -> (Icon, &'static str) {
        match self {
            Self::Telegrams => (icons::MONITOR, texts().monitor),
            Self::Page(page) => page.look(),
        }
    }
}

impl Pane {
    fn new(content: Content) -> Self {
        Self { content, view: MonitorView::default() }
    }
}

impl Default for MonitorPanes {
    fn default() -> Self {
        Self { layout: Layout::new(0), panes: [(0, Pane::new(Content::Telegrams))].into(), next_pane: 1 }
    }
}

impl MonitorPanes {
    #[cfg(test)]
    pub fn first_view(&self) -> &MonitorView {
        let shown = self.panes.values().find(|pane| pane.content == Content::Telegrams);

        &shown.expect("the telegrams are shown").view
    }

    fn pane_of(&self, page: Page) -> Option<PaneId> {
        self.panes.iter().find(|(_, pane)| pane.content == Content::Page(page)).map(|(id, _)| *id)
    }

    /// The pages that no pane shows. A device is for the expert mode.
    fn missing_pages(&self) -> impl Iterator<Item = Page> {
        Page::ALL.into_iter().filter(|page| self.pane_of(*page).is_none() && page.is_offered())
    }

    fn add(&mut self, content: Content) -> PaneId {
        let new = self.next_pane;
        self.next_pane += 1;
        self.panes.insert(new, Pane::new(content));

        new
    }

    /// Open a pane for `page`, unless there is one.
    pub fn open(&mut self, page: Page) {
        if self.pane_of(page).is_some() {
            return;
        }

        // Three on top of each other would all be too low.
        let other = Page::ALL.into_iter().find_map(|other| self.pane_of(other));
        let new = self.add(Content::Page(page));
        match other {
            Some(other) => self.layout.split(other, Direction::Beside, 0.5, new),
            None => self.layout.put_above(new, SHARE_OF_PAGE),
        }
    }

    fn hide(&mut self, page: Page) {
        let Some(id) = self.pane_of(page) else { return };

        // The last pane stays, with something else in it.
        if self.panes.len() > 1 {
            self.close(id);
        } else if let Some(pane) = self.panes.get_mut(&id) {
            pane.content = Content::Telegrams;
        }
    }

    /// The new pane has the telegrams, which are all that there can be several
    /// times. The selector has the rest.
    fn split(&mut self, pane: PaneId, direction: Direction) {
        let new = self.add(Content::Telegrams);

        self.layout.split(pane, direction, 0.5, new);
    }

    pub fn arrangement(&self) -> Arrangement {
        let contents = self.panes.iter().map(|(id, pane)| (*id, pane.content)).collect();

        Arrangement { layout: self.layout.clone(), contents }
    }

    /// The panes as they were in `stored`. One that makes no sense, such as from
    /// another version, is left out.
    pub fn from_arrangement(stored: Arrangement) -> Option<Self> {
        let Arrangement { layout, contents } = stored;
        let ids = layout.panes();
        let is_once = |page| contents.values().filter(|content| **content == Content::Page(page)).count() <= 1;

        let is_complete = ids.len() == contents.len() && ids.iter().all(|id| contents.contains_key(id));
        if !is_complete || !layout.is_sound() || !Page::ALL.into_iter().all(is_once) {
            return None;
        }

        let next = contents.keys().max()?.checked_add(1)?;
        let panes = contents.into_iter().map(|(id, content)| (id, Pane { content, view: MonitorView::default() }));

        Some(Self { layout, panes: panes.collect(), next_pane: next })
    }

    fn close(&mut self, pane: PaneId) {
        self.layout.close(pane);
        let left = self.layout.panes();

        self.panes.retain(|id, _| left.contains(id));
    }

    /// Draw the bar and the panes. Returns what to go to in the project that the
    /// names are from.
    pub fn show(&mut self, ui: &mut Ui, monitor: &mut Monitor, interfaces: &mut Interfaces) -> Option<Item> {
        monitor.show_connection(ui, interfaces);
        if !expert_mode() {
            self.hide(Page::Device);
        }

        let (areas, dividers) = self.layout.arrange(ui.available_rect_before_wrap());
        let mut found = None;
        let mut pressed = None;
        for &(id, area) in &areas {
            let (button, item) = self.show_pane(ui, id, area, areas.len() > 1, monitor);

            found = found.or(item);
            pressed = pressed.or(button.map(|button| (id, button)));
        }
        show_dividers(ui, &mut self.layout, &dividers);

        if let Some((pane, button)) = pressed {
            match button {
                PaneButton::Split(direction) => self.split(pane, direction),
                PaneButton::Close => self.close(pane),
            }
            ui.ctx().request_repaint();
        }
        let [device, keyring] = [Page::Device, Page::Keyring].map(|page| self.pane_of(page).is_some());
        monitor.set_shown(device, keyring, ui.ctx());

        found
    }

    fn show_pane(
        &mut self,
        ui: &mut Ui,
        id: PaneId,
        area: Rect,
        has_others: bool,
        monitor: &mut Monitor,
    ) -> (Option<PaneButton>, Option<Item>) {
        let missing: Vec<_> = self.missing_pages().map(Content::Page).collect();
        let Some(pane) = self.panes.get_mut(&id) else { return (None, None) };

        let head = area.with_max_y((area.top() + BAR_HEIGHT).min(area.bottom()));
        let divide_x = area.left() + SELECTOR_WIDTH.min(area.width() * 0.5);
        let chosen = within(ui, ("content", id), head.with_max_x(divide_x), |ui| {
            let mut choices = vec![Content::Telegrams];
            choices.extend(Some(pane.content).filter(|content| *content != Content::Telegrams));
            choices.extend(missing);

            show_selector(ui, pane.content, &choices, Content::look)
        });
        let button = within(ui, ("head", id), head.with_min_x(divide_x), |ui| {
            show_head(ui, area.size(), has_others, |ui| {
                if let Content::Page(page) = pane.content {
                    monitor.show_page_tabs(ui, page);
                }
            })
        });

        let item = within(ui, ("pane", id), area.with_min_y(head.bottom()), |ui| {
            // The heads have no gaps between their rows, but this has bars that
            // may take several lines.
            ui.spacing_mut().item_spacing.y = 4.0;

            match pane.content {
                Content::Telegrams => monitor.show_telegrams(ui, &mut pane.view, has_others),
                Content::Page(page) => {
                    monitor.show_page(ui, page);
                    None
                }
            }
        });
        if let Some(chosen) = chosen {
            pane.content = chosen;
            ui.ctx().request_repaint();
        }

        (button, item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Stored(BTreeMap<String, String>);

    impl eframe::Storage for Stored {
        fn get_string(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }

        fn set_string(&mut self, key: &str, value: String) {
            self.0.insert(key.to_owned(), value);
        }

        fn remove_string(&mut self, key: &str) {
            self.0.remove(key);
        }

        fn flush(&mut self) {}
    }

    #[test]
    fn the_panes_are_the_same_in_the_next_run() {
        let mut panes = MonitorPanes::default();
        panes.open(Page::Device);
        panes.open(Page::Keyring);

        let mut storage = Stored::default();
        eframe::set_value(&mut storage, "panes", &panes.arrangement());
        let arrangement = eframe::get_value(&storage, "panes").expect("it was stored like that");
        let mut restored = MonitorPanes::from_arrangement(arrangement).expect("it makes sense");
        assert_eq!(restored.layout.panes(), panes.layout.panes());
        assert_eq!(restored.pane_of(Page::Device), panes.pane_of(Page::Device));

        // A new pane does not take the number of another.
        restored.split(0, Direction::Beside);
        assert_eq!(restored.panes.len(), 4);
    }

    #[test]
    fn panes_that_make_no_sense_are_not_restored() {
        let mut panes = MonitorPanes::default();
        panes.open(Page::Keyring);

        let mut stored = panes.arrangement();
        stored.contents.remove(&0);
        assert!(MonitorPanes::from_arrangement(stored).is_none(), "one shows nothing");

        let mut stored = panes.arrangement();
        stored.contents.insert(0, Content::Page(Page::Keyring));
        assert!(MonitorPanes::from_arrangement(stored).is_none(), "there is one keyring");
    }
}
