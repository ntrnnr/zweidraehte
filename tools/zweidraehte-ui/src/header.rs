//! The header of a table: columns are dragged by it, and its menu hides them.
//!
//! What it does to the columns is in their [`ColumnChoices`]. This is shared by
//! [`Table`](crate::table::Table) and the list of telegrams, which draws rows
//! that it does not keep.

use std::borrow::Cow;

use eframe::egui::containers::menu::menu_style;
use eframe::egui::{
    Align, Button, Checkbox, Color32, DragAndDrop, Layout, PointerButton, Popup, PopupAnchor, PopupCloseBehavior,
    PopupKind, Response, SetOpenCommand, Stroke, TextStyle, Ui,
};
use egui_extras::{Column as TableColumn, TableBuilder};

use crate::columns::{Beside, Column, ColumnChoices, DraggedColumn, MIN_WIDTH};
use crate::language::texts;
use crate::theme::Palette;
use crate::widgets::show_beside_pointer;

/// What the user did with the header of a column, which goes by its place among
/// the columns as the program made them.
#[derive(Debug, Clone, Copy)]
pub enum HeaderAction {
    Click(usize),
    /// The other mouse button.
    Menu(usize),
    /// A column was dropped beside another one.
    Drop(usize, Beside),
}

/// Give `builder` the columns that are `visible`.
///
/// The last one takes the room that is left, so the rows reach the edge of the
/// pane.
pub fn with_columns<'a>(
    mut builder: TableBuilder<'a>,
    choices: &ColumnChoices,
    columns: &[Column],
    visible: &[usize],
) -> TableBuilder<'a> {
    for &index in visible {
        let width = choices.width(&columns[index]);
        let width = if Some(&index) == visible.last() {
            TableColumn::remainder().at_least(width)
        } else {
            TableColumn::initial(width).at_least(MIN_WIDTH)
        };

        builder = builder.column(width.clip(true));
    }

    builder
}

/// What was done with the header of `column`, which `response` is from.
pub fn handle_header(response: &Response, table: &'static str, index: usize, column: &Column) -> Option<HeaderAction> {
    if let Some((dragged, target)) = drag_column(response, table, index, column) {
        Some(HeaderAction::Drop(dragged, target))
    } else if response.clicked() {
        Some(HeaderAction::Click(index))
    } else if response.secondary_clicked() {
        Some(HeaderAction::Menu(index))
    } else {
        None
    }
}

/// Let a column be dragged by its header, and others be dropped beside it.
/// Returns what a drop asks for: the column that was dragged, and where to.
fn drag_column(response: &Response, table: &'static str, index: usize, column: &Column) -> Option<(usize, Beside)> {
    let context = &response.ctx;
    let this = DraggedColumn { table, column: index };

    if response.drag_started_by(PointerButton::Primary) && column.can_be_hidden() {
        DragAndDrop::set_payload(context, this);
    }
    if response.dragged() && DragAndDrop::payload::<DraggedColumn>(context).is_some_and(|dragged| *dragged == this) {
        show_beside_pointer(context, None, column.title);
    }

    let dragged = response.dnd_hover_payload::<DraggedColumn>().filter(|dragged| dragged.table == table)?;
    if *dragged == this {
        return None;
    }

    // Nothing goes in front of the icon of the row.
    let area = response.rect;
    let is_before = column.can_be_hidden() && context.pointer_latest_pos().is_some_and(|at| at.x < area.center().x);
    let (x, target) =
        if is_before { (area.left() + 1.0, Beside::Before(index)) } else { (area.right() - 1.0, Beside::After(index)) };

    let palette = Palette::from_context(context);
    let painter = context.layer_painter(response.layer_id).with_clip_rect(response.interact_rect);
    painter.vline(x, area.y_range(), Stroke::new(3.0, palette.accent));

    response.dnd_release_payload::<DraggedColumn>().map(|dragged| (dragged.column, target))
}

/// The menu of the header, which `opens` at the pointer. It stays open while
/// columns are ticked, even where the one it was opened on goes.
pub fn show_header_menu(ui: &Ui, opens: bool, contents: impl FnOnce(&mut Ui)) {
    let id = ui.scope_id().with("header menu");

    Popup::new(id, ui.ctx().clone(), PopupAnchor::PointerFixed, ui.layer_id())
        .kind(PopupKind::Menu)
        .layout(Layout::top_down_justified(Align::Min))
        .style(menu_style)
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .open_memory(opens.then_some(SetOpenCommand::Bool(true)))
        .show(contents);
}

/// The part of the menu that is about all columns: which ones there are, and
/// how wide. They are fitted to the `texts` of each.
pub fn show_column_choices<'a, T: Iterator<Item = Cow<'a, str>>>(
    ui: &mut Ui,
    choices: &mut ColumnChoices,
    columns: &[Column],
    texts_of: impl Fn(usize) -> T,
) {
    for column in columns.iter().filter(|column| column.can_be_hidden()) {
        let mut is_shown = choices.is_shown(column);
        let can_change = !is_shown || choices.can_hide_one(columns);

        if ui.add_enabled(can_change, Checkbox::new(&mut is_shown, column.title)).changed() {
            choices.toggle(columns, column);
        }
    }
    ui.separator();

    if ui.button(texts().fit_widths).clicked() {
        fit_widths(ui, choices, columns, texts_of);
        ui.close();
    }
    if ui.add_enabled(!choices.is_default(), Button::new(texts().default_columns)).clicked() {
        choices.reset();
        ui.close();
    }
}

fn fit_widths<'a, T: Iterator<Item = Cow<'a, str>>>(
    ui: &Ui,
    choices: &mut ColumnChoices,
    columns: &[Column],
    texts_of: impl Fn(usize) -> T,
) {
    /// Room for the arrow of the column that is sorted by.
    const ARROW: f32 = 20.0;

    let width_of = |text: &str, style: TextStyle| {
        let font = style.resolve(ui.style());
        ui.painter().layout_no_wrap(text.to_owned(), font, Color32::PLACEHOLDER).size().x
    };

    // A column of icons has the width of an icon.
    for (index, column) in columns.iter().enumerate().filter(|(_, column)| column.is_of_texts()) {
        let title = width_of(column.title, TextStyle::Button) + ARROW;
        let widths = texts_of(index).map(|text| width_of(&text, TextStyle::Body));

        choices.fit(column, widths.fold(title, f32::max));
    }
}
