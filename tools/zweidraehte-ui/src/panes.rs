//! What panes look like, whatever is in them: the lines between them, the
//! choice of what one shows, and the buttons that split and close it.

use eframe::egui::{
    Align, Align2, Button, Color32, CursorIcon, FontId, Layout as Arrangement, Popup, Rect, Sense, TextStyle, Ui,
    UiBuilder, Vec2, WidgetInfo, accesskit, pos2, vec2,
};

use crate::icons::{self, Icon};
use crate::language::texts;
use crate::layout::{Direction, Divider, Layout, PaneId};
use crate::theme::{Palette, bold_family};
use crate::widgets::{BAR_HEIGHT, bar, icon_button};

/// A pane smaller than twice this cannot be split further.
const MIN_PANE: Vec2 = vec2(300.0, 150.0);

/// What the buttons of a pane do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneButton {
    Split(Direction),
    Close,
}

/// Draw `contents` into `area`, cut off at its edges.
pub fn within<R>(ui: &mut Ui, name: (&str, PaneId), area: Rect, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let builder = UiBuilder::new().id_salt(name).max_rect(area).layout(Arrangement::top_down(Align::Min));

    ui.scope_builder(builder, |ui| {
        ui.set_clip_rect(area.intersect(ui.clip_rect()));
        ui.spacing_mut().item_spacing.y = 0.0;
        contents(ui)
    })
    .inner
}

/// Draw the lines between panes, and move those that are dragged. This comes
/// after the panes: the lines go over them, so that they can be grabbed where a
/// scroll bar ends next to them.
pub fn show_dividers(ui: &Ui, layout: &mut Layout, dividers: &[Divider]) {
    for (index, divider) in dividers.iter().enumerate() {
        let cursor = match divider.direction {
            Direction::Below => CursorIcon::ResizeVertical,
            Direction::Beside => CursorIcon::ResizeHorizontal,
        };
        let moved = splitter(ui, ("panes", index), divider.area, cursor);

        let distance = if divider.direction == Direction::Below { moved.y } else { moved.x };
        if distance != 0.0 {
            layout.drag(divider, distance);
        }
    }
}

/// A line that can be dragged. Returns how far it was moved.
pub fn splitter(ui: &Ui, name: (&str, usize), area: Rect, cursor: CursorIcon) -> Vec2 {
    let palette = Palette::from_ui(ui);
    let response = ui.interact(area, ui.scope_id().with(("splitter", name)), Sense::drag()).on_hover_cursor(cursor);

    let is_active = response.hovered() || response.dragged();
    ui.painter().rect_filled(area, 0.0, if is_active { palette.accent } else { palette.border });

    response.drag_delta()
}

/// The buttons at the right end of the head of a pane, from the right to the
/// left. `size` is that of the whole pane.
pub fn show_pane_buttons(ui: &mut Ui, size: Vec2, has_others: bool) -> Option<PaneButton> {
    ui.spacing_mut().item_spacing.x = 2.0;
    ui.spacing_mut().button_padding.x = 4.0;
    let mut button = None;

    if has_others && icon_button(ui, true, icons::CLOSE, texts().close_pane).clicked() {
        button = Some(PaneButton::Close);
    }

    let is_wide = size.x >= 2.0 * MIN_PANE.x;
    if icon_button(ui, is_wide, icons::SPLIT_BESIDE, texts().split_pane_beside).clicked() {
        button = Some(PaneButton::Split(Direction::Beside));
    }

    let is_high = size.y >= 2.0 * MIN_PANE.y;
    if icon_button(ui, is_high, icons::SPLIT_BELOW, texts().split_pane_below).clicked() {
        button = Some(PaneButton::Split(Direction::Below));
    }

    button
}

/// The head of a pane that is no tree, right of the selector: `tabs`, and the
/// buttons at its right edge. `size` is that of the pane.
pub fn show_head(ui: &mut Ui, size: Vec2, has_others: bool, tabs: impl FnOnce(&mut Ui)) -> Option<PaneButton> {
    let strip = Palette::from_ui(ui).strip;

    bar(ui, strip, |ui| {
        ui.with_layout(Arrangement::right_to_left(Align::Center), |ui| {
            let button = show_pane_buttons(ui, size, has_others);

            ui.with_layout(Arrangement::left_to_right(Align::Center), |ui| {
                // A narrow pane cuts them off before the buttons.
                ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
                tabs(ui);
            });

            button
        })
        .inner
    })
}

/// The head of a tree: what it shows, and all across it the menu for the
/// others.
pub fn show_selector<T: Copy + PartialEq>(
    ui: &mut Ui,
    shown: T,
    choices: &[T],
    look: impl Fn(T) -> (Icon, &'static str),
) -> Option<T> {
    let palette = Palette::from_ui(ui);
    let (area, response) = ui.allocate_exact_size(vec2(ui.available_width(), BAR_HEIGHT), Sense::click());
    let (icon, label) = look(shown);
    let name = (texts().view_named)(label);
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, true, &name));

    let fill = if response.hovered() { palette.hovered } else { palette.panel };
    ui.painter().rect_filled(area, 0.0, fill);
    ui.painter().hline(area.x_range(), area.bottom() - 0.5, palette.border_stroke());

    let text = |x: f32, align: Align2, text: &str, font: FontId, colour: Color32| {
        ui.painter().text(pos2(x, area.center().y), align, text, font, colour);
    };
    let size = TextStyle::Body.resolve(ui.style()).size;
    text(
        area.left() + 10.0,
        Align2::LEFT_CENTER,
        icon.glyph,
        FontId::new(17.0, icon.family()),
        palette.tint(icon.tint),
    );
    text(area.left() + 34.0, Align2::LEFT_CENTER, label, FontId::new(size, bold_family()), palette.text);
    text(area.right() - 10.0, Align2::RIGHT_CENTER, icons::COLLAPSE, FontId::proportional(14.0), palette.text_weak);

    let mut chosen = None;
    Popup::menu(&response).width(area.width()).show(|ui| {
        for &other in choices {
            let (icon, label) = look(other);
            let icon = icon.text(&palette, 16.0);

            if ui.add(Button::selectable(other == shown, (icon, label))).clicked() {
                chosen = Some(other);
                ui.close();
            }
        }
    });

    chosen
}
