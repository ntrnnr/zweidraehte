//! Whether what differs from the defaults of a product is highlighted.
//!
//! It is one switch for every pane and project, offered wherever something
//! can be highlighted, and kept between runs.

use eframe::egui::{Button, Id, Ui, WidgetInfo, accesskit};

use crate::icons;
use crate::language::texts;

/// The least room a bar needs for a button with words on it.
const ROOM_FOR_WORDS: f32 = 480.0;

fn switch() -> Id {
    Id::unique("highlight changes")
}

pub fn highlights_changes(ui: &Ui) -> bool {
    ui.data_mut(|data| data.get_persisted(switch())).unwrap_or(false)
}

/// An icon with what it stands for, where the bar has the room.
pub fn bar_label(ui: &Ui, icon: &str, words: &str) -> String {
    if ui.max_rect().width() < ROOM_FOR_WORDS { icon.to_owned() } else { format!("{icon}  {words}") }
}

pub fn show_switch(ui: &mut Ui) {
    let is_on = highlights_changes(ui);
    let label = bar_label(ui, icons::HIGHLIGHT, texts().highlight_changes);

    let response = ui.add(Button::new(label).selected(is_on).frame_when_inactive(is_on));
    response.widget_info(|| WidgetInfo::selected(accesskit::Role::Button, true, is_on, texts().highlight_changes));

    if response.on_hover_text(texts().highlight_help).clicked() {
        ui.data_mut(|data| data.insert_persisted(switch(), !is_on));
    }
}
