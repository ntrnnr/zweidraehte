//! Small pieces that more than one part of the window uses.

use eframe::egui::{
    Align2, Button, FontId, Response, RichText, Sense, TextStyle, Ui, WidgetInfo, accesskit, pos2, vec2,
};

use crate::theme::Palette;

/// A button of one icon. Its name is what the pointer and a screen reader
/// say of it.
pub fn icon_button(ui: &mut Ui, enabled: bool, icon: &str, name: &str) -> Response {
    let response = ui.add_enabled(enabled, Button::new(RichText::new(icon).size(17.0)).frame_when_inactive(false));
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, enabled, name));

    response.on_hover_text(name)
}

/// An icon button that switches something on and off.
pub fn toggle_button(ui: &mut Ui, is_on: &mut bool, icon: &str, name: &str) -> Response {
    let button = Button::new(RichText::new(icon).size(17.0)).selected(*is_on).frame_when_inactive(*is_on);
    let response = ui.add(button);

    if response.clicked() {
        *is_on = !*is_on;
    }

    let is_on = *is_on;
    response.widget_info(|| WidgetInfo::selected(accesskit::Role::Button, true, is_on, name));
    response.on_hover_text(name)
}

/// A tab of a pane: icon, title, and how many rows are in it. The active one
/// is underlined.
pub fn tab_button(ui: &mut Ui, is_active: bool, icon: &str, title: &str, count: usize) -> Response {
    let palette = Palette::from_ui(ui);
    let body = TextStyle::Body.resolve(ui.style());
    let small = TextStyle::Small.resolve(ui.style());

    let measure = |text: String, font: &FontId| ui.painter().layout_no_wrap(text, font.clone(), palette.text);
    let label = measure(format!("{icon} {title}"), &body);
    let number = measure(count.to_string(), &small);

    let width = label.size().x + number.size().x + 26.0;
    let (area, response) = ui.allocate_exact_size(vec2(width, ui.available_height()), Sense::click());
    response.widget_info(|| WidgetInfo::selected(accesskit::Role::Tab, true, is_active, title));

    if response.hovered() {
        ui.painter().rect_filled(area, 0.0, palette.hovered);
    }

    let colour = if is_active { palette.accent } else { palette.text };
    let left = area.left() + 8.0;
    let text =
        ui.painter().text(pos2(left, area.center().y), Align2::LEFT_CENTER, format!("{icon} {title}"), body, colour);
    ui.painter().text(pos2(text.right() + 8.0, area.center().y), Align2::LEFT_CENTER, count, small, palette.text_weak);

    if is_active {
        let line = area.with_min_y(area.bottom() - 2.0);
        ui.painter().rect_filled(line, 0.0, palette.accent);
    }

    response
}
