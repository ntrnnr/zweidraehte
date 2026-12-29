//! Small pieces that more than one part of the window uses.

use eframe::egui::style::ScrollAnimation;
use std::sync::Arc;

use eframe::egui::{
    Align, Align2, Button, Color32, Context, CornerRadius, DragAndDrop, FontId, Frame, Galley, Id, Label, LayerId,
    Layout, Order, Panel, Pos2, Rect, Response, RichText, Sense, StrokeKind, TextStyle, TextWrapMode, Ui, UiBuilder,
    Vec2, WidgetInfo, WidgetText, accesskit, pos2, vec2,
};

use crate::columns::DraggedColumn;
use crate::icons::{self, Icon};
use crate::language::texts;
use crate::theme::Palette;

/// A button of one icon. Its name is what the pointer and a screen reader
/// say of it.
pub fn icon_button(ui: &mut Ui, enabled: bool, icon: &str, name: &str) -> Response {
    let response = ui.add_enabled(enabled, Button::new(RichText::new(icon).size(17.0)).frame_when_inactive(false));

    name_button(response, name)
}

/// The same in a line of text, which it makes no higher.
pub fn small_button(ui: &mut Ui, icon: &str, name: &str) -> Response {
    let icon = RichText::new(icon).size(15.0);

    name_button(ui.add(Button::new(icon).small().frame_when_inactive(false)), name)
}

/// Say what a button of one icon does.
pub fn name_button(response: Response, name: &str) -> Response {
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, response.enabled(), name));

    response.on_hover_text(name)
}

pub const BAR_HEIGHT: f32 = 32.0;

/// Draw `contents` on a place that `ui` has already given out.
///
/// `Ui::scope_builder` would go on behind the contents. They are smaller than
/// their place, so whatever comes next would overlap it.
pub fn draw_on<R>(ui: &mut Ui, builder: UiBuilder, contents: impl FnOnce(&mut Ui) -> R) -> R {
    contents(&mut ui.new_child(builder))
}

/// A bar across the top of a tree, a table or the properties.
pub fn bar<R>(ui: &mut Ui, fill: Color32, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let palette = Palette::from_ui(ui);
    let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), BAR_HEIGHT), Sense::hover());

    ui.painter().rect_filled(area, 0.0, fill);
    ui.painter().hline(area.x_range(), area.bottom() - 0.5, palette.border_stroke());

    let inside = area.shrink2(vec2(8.0, 0.0));
    let builder = UiBuilder::new().max_rect(inside).layout(Layout::left_to_right(Align::Center));
    draw_on(ui, builder, contents)
}

/// How wide and high a [`round_button`] is.
pub const ROUND_BUTTON: f32 = 22.0;

/// A small button on the edge of a panel that hides or shows it.
pub fn round_button(ui: &mut Ui, icon: &str, name: &str) -> Response {
    let palette = Palette::from_ui(ui);
    let (area, response) = ui.allocate_exact_size(Vec2::splat(ROUND_BUTTON), Sense::click());
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, true, name));

    let fill = if response.hovered() { palette.hovered } else { palette.surface };
    ui.painter().circle(area.center(), ROUND_BUTTON / 2.0 - 0.5, fill, palette.border_stroke());
    ui.painter().text(area.center(), Align2::CENTER_CENTER, icon, FontId::proportional(13.0), palette.text);

    response.on_hover_text(name)
}

/// A line across the window that says something until it is dismissed.
/// Returns whether that was just done.
pub fn message_bar(ui: &mut Ui, id: &str, icon: &str, colour: Color32, text: &str) -> bool {
    let palette = Palette::from_ui(ui);
    let frame = Frame::new().fill(palette.panel).inner_margin(8);

    // The text goes first, with room left for the button. The other way round
    // the panel would be as high as a text of several lines makes it twice.
    let shown = Panel::top(id.to_owned()).frame(frame).show(ui, |ui| {
        ui.horizontal_top(|ui| {
            ui.label(RichText::new(icon).color(colour));

            let width = ui.available_width() - 40.0;
            let text = Label::new(RichText::new(text).color(colour)).wrap();
            ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(width);
                ui.add(text);
            });

            icon_button(ui, true, icons::CLOSE, texts().dismiss).clicked()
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

/// A tab of a pane: icon, title, and how many rows are in its table. The active
/// one is raised out of the strip and open towards what is below it.
pub fn tab_button(ui: &mut Ui, is_active: bool, icon: Icon, title: &str, count: Option<usize>) -> Response {
    draw_tab(ui, is_active, icon, title, count, true)
}

/// Draw `tabs` in a row, and let the user choose `active` among them. Where
/// there is no room for all of their titles, only the active one has its own.
pub fn choose_tab<T: Copy + PartialEq>(ui: &mut Ui, active: &mut T, tabs: &[(T, Icon, &str)]) {
    let width_of = |title: &str| TAB_PADDING + TAB_ICON + tab_title(ui, title).size().x + TAB_PADDING;
    let gaps = ui.spacing().item_spacing.x * tabs.len().saturating_sub(1) as f32;
    let has_room = tabs.iter().map(|(_, _, title)| width_of(title)).sum::<f32>() + gaps <= ui.available_width();

    let mut chosen = *active;
    for &(tab, icon, title) in tabs {
        let is_active = *active == tab;
        let button = draw_tab(ui, is_active, icon, title, None, has_room || is_active);

        if button.on_hover_text(title).clicked() {
            chosen = tab;
        }
    }
    *active = chosen;
}

const TAB_ICON: f32 = 22.0;
const TAB_PADDING: f32 = 10.0;

fn tab_title(ui: &Ui, title: &str) -> Arc<Galley> {
    WidgetText::from(title).into_galley(ui, Some(TextWrapMode::Extend), f32::INFINITY, TextStyle::Body)
}

fn draw_tab(
    ui: &mut Ui,
    is_active: bool,
    icon: Icon,
    title: &str,
    count: Option<usize>,
    shows_title: bool,
) -> Response {
    let palette = Palette::from_ui(ui);
    let title_text = tab_title(ui, if shows_title { title } else { "" });
    let badge_width = count.map_or(0.0, |count| 18.0 + count.to_string().len() as f32 * 8.0);
    let width = TAB_PADDING + TAB_ICON + title_text.size().x + badge_width + TAB_PADDING;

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
    let left = area.left() + TAB_PADDING;
    let icon_font = FontId::new(16.0, icon.family());
    ui.painter().text(pos2(left, middle), Align2::LEFT_CENTER, icon.glyph, icon_font, palette.tint(icon.tint));

    let top = middle - title_text.size().y / 2.0;
    ui.painter().galley(pos2(left + TAB_ICON, top), title_text, palette.text);
    if let Some(count) = count {
        badge(ui, pos2(area.right() - TAB_PADDING, middle), count);
    }

    response
}

/// Scroll to `row` from inside [`ScrollArea::show_rows`], where the first row
/// drawn is `first` and there is no space between the rows.
///
/// A row in sight stays where it is, and the one next to the edge comes in by
/// itself, so walking through the rows moves them one at a time. Anything
/// further away goes to the middle, to be seen with what is around it.
///
/// This leaves it to the scroll area to stop at the end of its contents. An
/// offset set from outside can be past the end, and springs back from there.
///
/// [`ScrollArea::show_rows`]: eframe::egui::ScrollArea::show_rows
pub fn scroll_to_row(ui: &Ui, first: usize, row: usize, height: f32) {
    let in_sight = ui.clip_rect();
    let top = ui.max_rect().top() + (row as f32 - first as f32) * height;
    let area = Rect::from_x_y_ranges(in_sight.x_range(), top..=top + height);

    let is_near = in_sight.expand2(vec2(0.0, height + 1.0)).contains_rect(area);
    let align = if is_near { None } else { Some(Align::Center) };
    ui.scroll_to_rect_animation(area, align, ScrollAnimation::none());
}

/// Scroll from inside a scroll area while something is dragged along its
/// upper or lower edge, to get to a row that is not in sight. A column has
/// nothing to look for there.
pub fn scroll_while_dragging(ui: &Ui) {
    if DragAndDrop::has_any_payload(ui.ctx()) && !DragAndDrop::has_payload_of_type::<DraggedColumn>(ui.ctx()) {
        scroll_at_edges(ui, Vec2::Y);
    }
}

/// The same for a column, along the left and the right edge.
pub fn scroll_while_dragging_column(ui: &Ui) {
    if DragAndDrop::has_payload_of_type::<DraggedColumn>(ui.ctx()) {
        scroll_at_edges(ui, Vec2::X);
    }
}

/// Scroll along `axis` where the pointer is close to an edge of what is in
/// sight.
fn scroll_at_edges(ui: &Ui, axis: Vec2) {
    const EDGE: f32 = 26.0;
    /// Points in a second.
    const SPEED: f32 = 420.0;

    let in_sight = ui.clip_rect();
    let Some(pointer) = ui.ctx().pointer_latest_pos().filter(|at| in_sight.contains(*at)) else { return };

    let direction = if (pointer - in_sight.min).dot(axis) < EDGE {
        1.0
    } else if (in_sight.max - pointer).dot(axis) < EDGE {
        -1.0
    } else {
        return;
    };

    let distance = direction * SPEED * ui.input(|input| input.stable_dt.min(0.1));
    ui.scroll_with_delta_animation(axis * distance, ScrollAnimation::none());
    ui.ctx().request_repaint();
}

/// Draw the name of what is being dragged beside the pointer.
pub fn show_beside_pointer(context: &Context, icon: Option<Icon>, label: &str) {
    let Some(pointer) = context.pointer_interact_pos() else { return };

    let palette = Palette::from_context(context);
    let painter = context.layer_painter(LayerId::new(Order::Tooltip, Id::unique("dragged")));
    let font = TextStyle::Body.resolve(&context.global_style());
    let text = painter.layout_no_wrap(label.to_owned(), font.clone(), palette.text);
    let indent = if icon.is_some() { 30.0 } else { 8.0 };

    // Above the pointer, since a tooltip goes below it.
    let size = vec2(text.size().x + indent + 8.0, 26.0);
    let area = Rect::from_min_size(pos2(pointer.x + 14.0, pointer.y - size.y - 4.0), size);
    painter.rect(area, 3.0, palette.panel, palette.border_stroke(), StrokeKind::Inside);

    if let Some(icon) = icon {
        let icon_at = pos2(area.left() + 8.0, area.center().y);
        let icon_font = FontId::new(font.size + 3.0, icon.family());
        painter.text(icon_at, Align2::LEFT_CENTER, icon.glyph, icon_font, palette.tint(icon.tint));
    }
    painter.galley(pos2(area.left() + indent, area.center().y - text.size().y / 2.0), text, palette.text);
}

#[cfg(test)]
mod tests {
    use eframe::egui::Ui;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::*;
    use crate::theme::{DEFAULT_COLOUR, install};

    #[test]
    fn a_message_is_as_high_as_its_text() {
        let text = "a/long/path/without/a/single/space/".repeat(12);
        let mut harness = Harness::builder()
            .with_size([900.0, 600.0])
            .with_context_setup(|context| install(context, DEFAULT_COLOUR))
            .build_ui(|ui: &mut Ui| {
                message_bar(ui, "message", icons::PROBLEM, Color32::RED, &text);
                ui.label("below");
            });
        harness.run();

        let below = harness.get_by_label("below").rect().top();
        assert!((60.0..150.0).contains(&below), "the bar ends at {below}");
        assert!(harness.get_by_label(texts().dismiss).rect().right() <= 900.0);
    }
}
