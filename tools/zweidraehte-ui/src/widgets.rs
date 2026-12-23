//! Small pieces that more than one part of the window uses.

use eframe::egui::{
    Align, Align2, Button, Color32, CornerRadius, FontId, Frame, Layout, Panel, Pos2, Rect, Response, RichText, Sense,
    StrokeKind, TextStyle, TextWrapMode, Ui, WidgetInfo, WidgetText, accesskit, pos2, vec2,
};

use crate::icons::{self, Icon};
use crate::language::texts;
use crate::theme::Palette;

/// A button of one icon. Its name is what the pointer and a screen reader
/// say of it.
pub fn icon_button(ui: &mut Ui, enabled: bool, icon: &str, name: &str) -> Response {
    let response = ui.add_enabled(enabled, Button::new(RichText::new(icon).size(17.0)).frame_when_inactive(false));
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, enabled, name));

    response.on_hover_text(name)
}

/// A button in a toolbar: icon and text, with a frame while it is on.
pub fn tool_button(ui: &mut Ui, is_on: bool, icon: &str, text: &str) -> Response {
    let button = Button::new(format!("{icon}  {text}")).selected(is_on).frame_when_inactive(is_on);
    let response = ui.add(button);

    response.widget_info(|| WidgetInfo::selected(accesskit::Role::Button, true, is_on, text));
    response
}

/// A line across the window that says something until it is dismissed.
/// Returns whether that was just done.
pub fn message_bar(ui: &mut Ui, id: &str, icon: &str, colour: Color32, text: &str) -> bool {
    let palette = Palette::from_ui(ui);
    let frame = Frame::new().fill(palette.panel).inner_margin(8);

    let shown = Panel::top(id.to_owned()).frame(frame).show(ui, |ui| {
        ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
            let is_dismissed = icon_button(ui, true, icons::CLOSE, texts().dismiss).clicked();

            ui.with_layout(Layout::left_to_right(Align::Min).with_main_wrap(true), |ui| {
                ui.label(RichText::new(icon).color(colour));
                ui.label(RichText::new(text).color(colour));
            });

            is_dismissed
        })
        .inner
    });

    shown.inner
}

/// A number on a grey ground, with its right edge at `right`. Returns where
/// it is.
pub fn badge(ui: &Ui, right: Pos2, number: usize) -> Rect {
    let palette = Palette::from_ui(ui);
    let font = TextStyle::Small.resolve(ui.style());
    let text = ui.painter().layout_no_wrap(number.to_string(), font, palette.text);

    let size = vec2(text.size().x + 10.0, 17.0);
    let area = Rect::from_min_size(pos2(right.x - size.x, right.y - size.y / 2.0), size);
    ui.painter().rect_filled(area, 2.0, palette.strip);
    ui.painter().rect_stroke(area, 2.0, palette.border_stroke(), StrokeKind::Inside);
    ui.painter().galley(area.center() - text.size() / 2.0, text, palette.text);

    area
}

/// A tab above a table: icon, title, and how many rows are in it. The active
/// one is raised out of the strip and open towards what is below it.
pub fn tab_button(ui: &mut Ui, is_active: bool, icon: Icon, title: &str, count: usize) -> Response {
    const ICON: f32 = 22.0;
    const PADDING: f32 = 10.0;

    let palette = Palette::from_ui(ui);
    let title_text =
        WidgetText::from(title).into_galley(ui, Some(TextWrapMode::Extend), f32::INFINITY, TextStyle::Body);
    let digits = count.to_string().len() as f32;
    let width = PADDING + ICON + title_text.size().x + 8.0 + 10.0 + digits * 8.0 + PADDING;

    let (area, response) = ui.allocate_exact_size(vec2(width, ui.available_height()), Sense::click());
    response.widget_info(|| WidgetInfo::selected(accesskit::Role::Tab, true, is_active, title));

    let raised = area.with_min_y(area.top() + 4.0);
    if is_active {
        let corners = CornerRadius { nw: 3, ne: 3, sw: 0, se: 0 };
        ui.painter().rect(raised, corners, palette.panel, palette.border_stroke(), StrokeKind::Inside);

        let foot = raised.with_min_y(raised.bottom() - 1.0).shrink2(vec2(1.0, 0.0));
        ui.painter().rect_filled(foot, 0.0, palette.panel);
    } else if response.hovered() {
        ui.painter().rect_filled(raised, 0.0, palette.hovered);
    }

    let middle = raised.center().y;
    let left = area.left() + PADDING;
    let icon_font = FontId::new(16.0, icon.family());
    ui.painter().text(pos2(left, middle), Align2::LEFT_CENTER, icon.glyph, icon_font, palette.tint(icon.tint));

    let top = middle - title_text.size().y / 2.0;
    ui.painter().galley(pos2(left + ICON, top), title_text, palette.text);
    badge(ui, pos2(area.right() - PADDING, middle), count);

    response
}
