//! What can come next in the filter: the name of a field, an operator, or a
//! value that the field has in the recording.

use std::collections::HashMap;

use eframe::egui::text::{CCursor, CCursorRange};
use eframe::egui::{
    Align, Button, Context, EventFilter, Id, Key, Layout, Modifiers, Popup, PopupCloseBehavior, Response, ScrollArea,
    TextEdit, Ui,
};
use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::{Completion, Wanted, complete};
use zweidraehte_editor::monitor::{Openings, Recording};

use super::list::dissect;
use super::names::Names;

/// How many of the last entries are searched for values. This is done while
/// somebody types, and older ones rarely have others.
const SEARCHED: usize = 2000;
const MAX_VALUES: usize = 50;
const MAX_HEIGHT: f32 = 240.0;

/// The suggestions for the place where the text cursor is.
#[derive(Default)]
pub struct Suggestions {
    /// The text and the cursor that they are for.
    basis: Option<(String, usize)>,
    completion: Option<Completion>,
    items: Vec<Item>,
    /// The one that the arrow keys went to. There is none at first, so that a
    /// word can be typed that only looks like the name of a field.
    selected: Option<usize>,
    was_shown: bool,
}

struct Item {
    text: String,
    shown: String,
}

impl Suggestions {
    /// Take the keys that are for the list, before the field gets them.
    /// Returns whether `text` was completed.
    pub fn handle_keys(&mut self, ui: &Ui, field: Id, text: &mut String) -> bool {
        if !self.was_shown || !ui.memory(|memory| memory.has_focus(field)) {
            return false;
        }
        let pressed = |key| ui.input_mut(|input| input.consume_key(Modifiers::NONE, key));

        let last = self.items.len() - 1;
        if pressed(Key::ArrowDown) {
            self.selected = Some(self.selected.map_or(0, |selected| if selected == last { 0 } else { selected + 1 }));
        }
        if pressed(Key::ArrowUp) {
            self.selected = Some(self.selected.map_or(last, |selected| selected.checked_sub(1).unwrap_or(last)));
        }
        if pressed(Key::Escape) {
            // They come back when something else is typed.
            self.items.clear();
            self.was_shown = false;
            return false;
        }

        let chosen = match self.selected {
            Some(selected) if pressed(Key::Enter) || pressed(Key::Tab) => selected,
            None if pressed(Key::Tab) => 0,
            _ => return false,
        };
        self.accept(ui.ctx(), field, text, chosen);

        true
    }

    /// Show them below the `field`, which has just been drawn. Returns whether
    /// `text` was completed.
    pub fn show(&mut self, ui: &Ui, field: &Response, text: &mut String, known: &Known<'_>) -> bool {
        // A click on one of them takes the focus away first.
        let is_open = field.has_focus() || (self.was_shown && field.lost_focus());
        self.was_shown = false;
        if !is_open {
            self.basis = None;
            return false;
        }

        self.update(ui.ctx(), field.id, text, known);
        if self.items.is_empty() {
            return false;
        }
        self.was_shown = true;

        // Otherwise these would leave the field before anybody sees them.
        let keys = EventFilter { tab: true, escape: true, horizontal_arrows: true, vertical_arrows: true };
        ui.memory_mut(|memory| memory.set_focus_lock_filter(field.id, keys));

        let mut chosen = None;
        Popup::from_response(field)
            .id(field.id.with("suggestions"))
            .open(true)
            .close_behavior(PopupCloseBehavior::IgnoreClicks)
            .show(|ui| {
                ScrollArea::vertical().max_height(MAX_HEIGHT).show(ui, |ui| {
                    ui.with_layout(Layout::top_down_justified(Align::Min), |ui| {
                        for (index, item) in self.items.iter().enumerate() {
                            let is_selected = self.selected == Some(index);
                            let row = ui.add(Button::selectable(is_selected, &item.shown));
                            if is_selected {
                                row.scroll_to_me(None);
                            }
                            if row.clicked() {
                                chosen = Some(index);
                            }
                        }
                    });
                });
            });

        let Some(chosen) = chosen else { return false };
        self.accept(ui.ctx(), field.id, text, chosen);

        true
    }

    fn accept(&mut self, context: &Context, field: Id, text: &mut String, chosen: usize) {
        let Some(completion) = &self.completion else { return };
        let range = completion.range.clone();

        // What comes next is a word of its own.
        let mut inserted = self.items[chosen].text.clone();
        if !text[range.end..].starts_with(char::is_whitespace) {
            inserted.push(' ');
        }
        let end = range.start + inserted.len();
        text.replace_range(range, &inserted);

        let mut state = TextEdit::load_state(context, field).unwrap_or_default();
        let cursor = CCursor::new(text[..end].chars().count());
        state.cursor.set_char_range(Some(CCursorRange::one(cursor)));
        TextEdit::store_state(context, field, state);
        context.memory_mut(|memory| memory.request_focus(field));
        context.request_repaint();
    }

    fn update(&mut self, context: &Context, field: Id, text: &str, known: &Known<'_>) {
        let range = TextEdit::load_state(context, field).and_then(|state| state.cursor.char_range());
        let cursor = range.filter(CCursorRange::is_empty).map(|range| range.primary.index.0);
        let Some(cursor) = cursor else {
            self.items.clear();
            return;
        };
        let cursor = text.char_indices().nth(cursor).map_or(text.len(), |(at, _)| at);
        if self.basis.as_ref().is_some_and(|(before, at)| before == text && *at == cursor) {
            return;
        }

        self.basis = Some((text.to_owned(), cursor));
        self.selected = None;
        self.completion = complete(text, cursor);
        self.items = self.completion.as_ref().map(|completion| known.items(completion)).unwrap_or_default();

        // What is there already is no suggestion.
        if let (Some(completion), [only]) = (&self.completion, &self.items[..])
            && text[completion.range.clone()] == only.text
        {
            self.items.clear();
        }
    }
}

/// What there is to choose from.
pub struct Known<'a> {
    pub recording: &'a Recording,
    pub openings: &'a Openings,
    pub names: &'a Names,
}

impl Known<'_> {
    fn items(&self, completion: &Completion) -> Vec<Item> {
        let same = |text: &str| Item { text: text.to_owned(), shown: text.to_owned() };

        match &completion.wanted {
            Wanted::Field => completion.fields().map(same).collect(),
            Wanted::Operator => completion.operators().map(same).collect(),
            Wanted::Value(subject) => {
                // Those that are there most often come first.
                let mut counts: HashMap<String, usize> = HashMap::new();
                let first = self.recording.len().saturating_sub(SEARCHED);
                for index in first..self.recording.len() {
                    let Some(entry) = self.recording.get(index) else { break };
                    let opening = self.openings.get(self.recording.dropped() + index as u64);
                    let Some(dissection) = dissect(entry, opening, self.names) else { continue };

                    for literal in subject.literals(&dissection) {
                        *counts.entry(literal).or_default() += 1;
                    }
                }
                let mut values: Vec<_> = counts.into_iter().collect();
                values.sort_by(|(a, a_count), (b, b_count)| b_count.cmp(a_count).then(a.cmp(b)));

                let items = values.into_iter().map(|(text, _)| Item { shown: self.shown(&text), text });
                let typed = completion.typed.to_lowercase();

                // A device can be found by its name as well.
                items.filter(|item| item.shown.to_lowercase().contains(&typed)).take(MAX_VALUES).collect()
            }
            _ => Vec::new(),
        }
    }

    /// An address with the name that it has in the project.
    fn shown(&self, literal: &str) -> String {
        if let Ok(address) = literal.parse::<IndividualAddress>()
            && literal.contains('.')
        {
            return self.names.individual(address);
        }

        match literal.parse::<GroupAddress>() {
            Ok(address) if literal.contains('/') => self.names.group(address),
            _ => literal.to_owned(),
        }
    }
}
