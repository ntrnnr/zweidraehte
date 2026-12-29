//! The panes of the monitor in its own tab.
//!
//! The connection belongs to all of them and is in the bar above. There is one
//! pane for a device at most, as a connection takes one request at a time, and
//! one for the keys. The telegrams can be shown several times, each with a filter
//! of its own.

use std::collections::BTreeMap;

use eframe::egui::{Align, Frame, Layout as Arrangement, Rect, Ui, vec2};

use super::{Monitor, MonitorView, Page};
use crate::connection::Interfaces;
use crate::icons::{self, Icon};
use crate::language::texts;
use crate::layout::{Direction, Layout, PaneId};
use crate::navigation::Item;
use crate::panes::{PaneButton, show_dividers, show_pane_buttons, show_selector, within};
use crate::settings::expert_mode;
use crate::theme::Palette;
use crate::widgets::{BAR_HEIGHT, bar};

const SELECTOR_WIDTH: f32 = 160.0;
/// What a page gets of the height. Its tables need the width, so it goes above
/// the telegrams.
const SHARE_OF_PAGE: f32 = 0.45;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl Content {
    fn look(self) -> (Icon, &'static str) {
        match self {
            Self::Telegrams => (icons::MONITOR, texts().monitor),
            Self::Page(Page::Device) => (icons::DEVICE, texts().inspect),
            Self::Page(Page::Keyring) => (icons::KEYRING, texts().keyring_pane),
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
        let pages = [Page::Device, Page::Keyring].into_iter();

        pages.filter(|page| self.pane_of(*page).is_none() && (*page != Page::Device || expert_mode()))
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
        let other = [Page::Device, Page::Keyring].into_iter().find_map(|other| self.pane_of(other));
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

    fn split(&mut self, pane: PaneId, direction: Direction) {
        // What is not on screen yet is most likely what the room is for.
        // The keys have a button, and are not what somebody splits a pane for.
        let is_device_missing = self.missing_pages().any(|page| page == Page::Device);
        let content = if is_device_missing { Content::Page(Page::Device) } else { Content::Telegrams };

        let new = self.add(content);
        self.layout.split(pane, direction, 0.5, new);
    }

    fn close(&mut self, pane: PaneId) {
        self.layout.close(pane);
        let left = self.layout.panes();

        self.panes.retain(|id, _| left.contains(id));
    }

    /// Draw the bar and the panes. Returns what to go to in the project that the
    /// names are from.
    pub fn show(&mut self, ui: &mut Ui, monitor: &mut Monitor, interfaces: &mut Interfaces) -> Option<Item> {
        if let Some(page) = monitor.show_connection(ui, interfaces) {
            match self.pane_of(page) {
                Some(_) => self.hide(page),
                None => self.open(page),
            }
        }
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
        let palette = Palette::from_ui(ui);

        let head = area.with_max_y((area.top() + BAR_HEIGHT).min(area.bottom()));
        let divide_x = area.left() + SELECTOR_WIDTH.min(area.width() * 0.5);
        let chosen = within(ui, ("content", id), head.with_max_x(divide_x), |ui| {
            let mut choices = vec![Content::Telegrams];
            choices.extend(Some(pane.content).filter(|content| *content != Content::Telegrams));
            choices.extend(missing);

            show_selector(ui, pane.content, &choices, Content::look)
        });
        let button = within(ui, ("head", id), head.with_min_x(divide_x), |ui| {
            bar(ui, palette.strip, |ui| {
                ui.with_layout(Arrangement::right_to_left(Align::Center), |ui| {
                    let button = show_pane_buttons(ui, area.size(), has_others);

                    ui.with_layout(Arrangement::left_to_right(Align::Center), |ui| {
                        // A narrow pane cuts them off before the buttons.
                        ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
                        match pane.content {
                            Content::Telegrams => {}
                            Content::Page(Page::Device) => monitor.show_device_tabs(ui),
                            Content::Page(Page::Keyring) => monitor.show_keyring_tabs(ui),
                        }
                    });

                    button
                })
                .inner
            })
        });

        let item = within(ui, ("pane", id), area.with_min_y(head.bottom()), |ui| {
            // The heads have no gaps between their rows, but this has bars that
            // may take several lines.
            ui.spacing_mut().item_spacing.y = 4.0;

            match pane.content {
                Content::Telegrams => monitor.show_telegrams(ui, &mut pane.view, has_others),
                Content::Page(page) => {
                    Frame::new().fill(palette.surface).show(ui, |ui| {
                        ui.set_min_size(vec2(ui.available_width(), ui.available_height()));
                        match page {
                            Page::Device => monitor.show_device(ui),
                            Page::Keyring => monitor.show_keyring(ui),
                        }
                    });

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
