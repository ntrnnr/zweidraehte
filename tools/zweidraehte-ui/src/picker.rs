//! A field that opens a long list to choose from, with a search in it.
//!
//! The list knows nothing of what is in it. Whoever shows it makes the lines
//! that go with what is typed into the search field.

use eframe::egui::{
    Align2, ComboBox, Id, Key, Modifiers, PopupCloseBehavior, ScrollArea, Sense, TextEdit, TextStyle, TextWrapMode, Ui,
    Widget, WidgetInfo, WidgetText, accesskit, pos2, vec2,
};

use crate::language::texts;
use crate::theme::{Palette, bold_family};
use crate::widgets::scroll_to_row;

const ROW_HEIGHT: f32 = 24.0;
const LIST_HEIGHT: f32 = 320.0;

/// One line of the open list. `K` is what is chosen with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line<K> {
    Heading(String),
    Choice {
        key: K,
        text: String,
        /// Small, at the right.
        detail: String,
    },
}

/// What a picker shows besides the lines.
pub struct Look<'a> {
    /// What is chosen, in the field that opens the list.
    pub text: &'a str,
    /// What to type into the search field.
    pub hint: &'a str,
    /// Stands above the lines where it is given.
    pub note: Option<&'a str>,
    pub list_width: f32,
}

#[derive(Debug, Default)]
pub struct Picker {
    is_open: bool,
    search: String,
    /// The choice that the arrow keys are at, by its line.
    current: usize,
}

impl Picker {
    /// Draw the field, named by `field`, and return what was picked from
    /// `lines`, which gets what is typed into the search field.
    pub fn show<K: Clone + PartialEq>(
        &mut self,
        ui: &mut Ui,
        field: Id,
        look: &Look<'_>,
        chosen: Option<&K>,
        lines: impl FnOnce(&str) -> Vec<Line<K>>,
    ) -> Option<K> {
        let mut picked = None;

        let combo = ComboBox::from_id_salt("picker")
            .selected_text(look.text)
            .width(ui.available_width())
            .truncate()
            // The list inside scrolls, and the search field stays above it.
            .height(LIST_HEIGHT + 60.0)
            .close_behavior(PopupCloseBehavior::CloseOnClickOutside);
        let shown = combo.show_ui(ui, |ui| {
            picked = self.show_list(ui, look, chosen, lines);

            if picked.is_some() {
                ui.close();
            }
        });

        self.is_open = shown.inner.is_some();
        shown.response.labelled_by(field);

        picked
    }

    fn show_list<K: Clone + PartialEq>(
        &mut self,
        ui: &mut Ui,
        look: &Look<'_>,
        chosen: Option<&K>,
        lines: impl FnOnce(&str) -> Vec<Line<K>>,
    ) -> Option<K> {
        ui.set_width(look.list_width);
        let is_new = !std::mem::replace(&mut self.is_open, true);
        if is_new {
            self.search.clear();
        }

        // Taken before the search field sees them. Enter would also be for
        // the dialog behind the list.
        let (up, down, enter) = ui.input_mut(|input| {
            let mut pressed = |key| input.consume_key(Modifiers::NONE, key);

            (pressed(Key::ArrowUp), pressed(Key::ArrowDown), pressed(Key::Enter))
        });

        let search = TextEdit::singleline(&mut self.search).hint_text(look.hint).desired_width(f32::INFINITY);
        let search = search.ui(ui);
        search.widget_info(|| WidgetInfo::text_edit(true, "", &self.search, look.hint));
        if is_new {
            search.request_focus();
        }
        ui.add_space(4.0);

        let lines = lines(&self.search);
        let choices: Vec<usize> = (0..lines.len()).filter(|&line| matches!(lines[line], Line::Choice { .. })).collect();
        let place_of = |line: usize| choices.iter().position(|&choice| choice == line).unwrap_or_default();

        // Start where the chosen one is, and from the top with every search.
        let mut reveals = is_new || search.changed();
        if is_new {
            let is_chosen = |line: &Line<K>| matches!(line, Line::Choice { key, .. } if Some(key) == chosen);
            let start = lines.iter().position(is_chosen).or(choices.first().copied());
            self.current = start.unwrap_or_default();
        } else if search.changed() {
            self.current = choices.first().copied().unwrap_or_default();
        } else if up || down {
            let place = place_of(self.current);
            let place = if down { place + 1 } else { place.saturating_sub(1) };
            self.current = choices.get(place).or(choices.last()).copied().unwrap_or_default();
            reveals = true;
        }

        if let Some(note) = look.note {
            ui.weak(note);
        } else if choices.is_empty() {
            ui.weak(texts().no_row_matches);
        }

        let mut picked = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        ScrollArea::vertical().id_salt("lines").max_height(LIST_HEIGHT).auto_shrink([false, true]).show_rows(
            ui,
            ROW_HEIGHT,
            lines.len(),
            |ui, in_sight| {
                if reveals {
                    scroll_to_row(ui, in_sight.start, self.current, ROW_HEIGHT);
                }

                for index in in_sight {
                    if let Some(key) = show_line(ui, &lines[index], index == self.current, chosen) {
                        picked = Some(key);
                    }
                }
            },
        );

        match lines.get(self.current) {
            Some(Line::Choice { key, .. }) if enter => Some(key.clone()),
            _ => picked,
        }
    }
}

/// Returns what the line stands for when it is clicked.
fn show_line<K: Clone + PartialEq>(ui: &mut Ui, line: &Line<K>, is_current: bool, chosen: Option<&K>) -> Option<K> {
    let palette = Palette::from_ui(ui);
    let size = vec2(ui.available_width(), ROW_HEIGHT);
    let body = TextStyle::Body.resolve(ui.style());

    let (key, text, detail) = match line {
        Line::Heading(text) => {
            let (area, _) = ui.allocate_exact_size(size, Sense::hover());
            let mut font = body;
            font.family = bold_family();
            let at = pos2(area.left() + 4.0, area.center().y);
            ui.painter().text(at, Align2::LEFT_CENTER, text, font, palette.text_weak);

            return None;
        }
        Line::Choice { key, text, detail } => (key, text, detail),
    };
    let is_chosen = Some(key) == chosen;

    let (area, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::selected(accesskit::Role::ListBoxOption, true, is_chosen, text));

    if is_current || response.hovered() {
        ui.painter().rect_filled(area, 2.0, if is_current { palette.selected } else { palette.hovered });
    }

    let small = TextStyle::Small.resolve(ui.style());
    let right = pos2(area.right() - 8.0, area.center().y);
    let detail = ui.painter().text(right, Align2::RIGHT_CENTER, detail, small, palette.text_weak);

    let left = area.left() + 16.0;
    let width = (detail.left() - 8.0 - left).max(0.0);
    let text = WidgetText::from(text).into_galley(ui, Some(TextWrapMode::Truncate), width, TextStyle::Body);
    let colour = if is_chosen { palette.accent } else { palette.text };
    ui.painter().galley(pos2(left, area.center().y - text.size().y / 2.0), text, colour);

    response.clicked().then(|| key.clone())
}
