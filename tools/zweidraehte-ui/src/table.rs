//! A table that sorts, filters, and draws only the rows in sight.
//!
//! Like the tree, it knows nothing of projects: a row carries a key of the
//! caller's choice and one [`Cell`] for each [`Column`].

use std::cmp::Ordering;
use std::collections::HashSet;
use std::hash::Hash;
use std::slice;

use eframe::egui::containers::menu::menu_style;
use eframe::egui::{
    Align, Button, Checkbox, Color32, DragAndDrop, EventFilter, Id, Key, Label, Layout, Modifiers, PointerButton,
    Popup, PopupAnchor, PopupCloseBehavior, PopupKind, Response, RichText, ScrollArea, Sense, SetOpenCommand, Stroke,
    TextEdit, TextStyle, Ui, WidgetInfo, accesskit, vec2,
};
use egui_extras::{Column as TableColumn, TableBuilder};

use crate::columns::{Beside, Column, ColumnChoices, DraggedColumn, MIN_WIDTH};
use crate::highlight::{highlights_changes, show_switch};
use crate::icons::{self, Icon};
use crate::language::texts;
use crate::theme::{Palette, strong};
use crate::widgets::{scroll_while_dragging, scroll_while_dragging_column, show_beside_pointer};

#[derive(Debug, Clone)]
pub struct Cell {
    pub text: String,
    order: Order,
    icon: Option<Icon>,
    /// Whether it differs from what the product says.
    is_changed: bool,
}

/// What a cell sorts by, where its text would sort wrongly: `1.1.10` comes
/// after `1.1.9`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Order {
    Number(u64),
    Text(String),
    /// Nothing is after everything, so sorting a column brings up the rows
    /// that have something in it.
    Empty,
}

impl Cell {
    pub fn text(text: impl Into<String>) -> Self {
        let text = text.into();
        let order = if text.is_empty() { Order::Empty } else { Order::Text(text.to_lowercase()) };

        Self { text, order, icon: None, is_changed: false }
    }

    /// A text that sorts as `number`: an address or a count.
    pub fn numbered(number: impl Into<u64>, text: impl Into<String>) -> Self {
        Self { text: text.into(), order: Order::Number(number.into()), icon: None, is_changed: false }
    }

    /// An icon where `icon` is given. Rows with one sort before those without.
    pub fn icon(icon: Option<Icon>) -> Self {
        let order = if icon.is_some() { Order::Number(0) } else { Order::Empty };

        Self { text: String::new(), order, icon, is_changed: false }
    }

    /// An icon that sorts as `number`.
    pub fn numbered_icon(number: u64, icon: Icon) -> Self {
        Self { order: Order::Number(number), ..Self::icon(Some(icon)) }
    }

    pub fn changed(mut self, is_changed: bool) -> Self {
        self.is_changed = is_changed;
        self
    }
}

#[derive(Debug, Clone)]
pub struct Row<K> {
    pub key: K,
    pub cells: Vec<Cell>,
}

#[derive(Debug)]
pub struct Table<K> {
    /// Tells what the table lists. Tables of one ID share the choices the
    /// user made about their columns.
    id: &'static str,
    columns: Vec<Column>,
    rows: Vec<Row<K>>,

    filter: String,
    sort_column: usize,
    descending: bool,
    /// The rows that pass the filter, in the order they are shown. `None`
    /// where the rows, the filter or the order changed since.
    shown: Option<Vec<usize>>,

    /// The row the user went to last, which the arrow keys go on from.
    selected: Option<K>,
    /// All rows that are selected, with that one. Several are only selected
    /// while they are in sight, or scrolled out of it: what the filter hides
    /// is not to be deleted along with the rest.
    selection: HashSet<K>,
    /// Where a range starts that is selected with Shift.
    anchor: Option<K>,
    reveal: bool,
    /// Whether to offer the switch that highlights changed cells.
    has_switch: bool,
    /// What stands there while the table has no rows.
    empty_note: Option<String>,
    /// What the cells were last [filled](Self::fill) with.
    filled: Option<(u64, u64)>,

    /// The revision of the choices that are drawn, and the one the grid was
    /// last laid out anew for. They part when the user drags a column here,
    /// since a grid laid out anew would end the drag.
    followed: u64,
    laid_out: u64,
    /// The column the menu of the header was opened on.
    menu_column: usize,
}

/// What the user did with a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowAction<'a, K> {
    Select(&'a K),
    /// Go to what the row stands for: a double click, or Enter.
    Open(&'a K),
}

const ROW_HEIGHT: f32 = 22.0;
const FILTER_WIDTH: f32 = 200.0;

impl<K: Clone + Eq + Hash> Table<K> {
    /// A table sorted by its first column.
    pub fn new(id: &'static str, columns: Vec<Column>, rows: Vec<Row<K>>) -> Self {
        debug_assert!(rows.iter().all(|row| row.cells.len() == columns.len()), "a cell for each column");

        Self {
            id,
            columns,
            rows,
            filter: String::new(),
            sort_column: 0,
            descending: false,
            shown: None,
            selected: None,
            selection: HashSet::new(),
            anchor: None,
            reveal: false,
            has_switch: false,
            empty_note: None,
            filled: None,
            followed: 0,
            laid_out: 0,
            menu_column: 0,
        }
    }

    /// Start sorted by another column than the first.
    pub fn sorted_by(mut self, column: usize) -> Self {
        self.sort_column = column;
        self
    }

    /// Offer to highlight the cells that are changed.
    pub fn with_switch(mut self) -> Self {
        self.has_switch = true;
        self
    }

    /// Fill `column` with what `cell` returns for each row. That is for what
    /// changes all the time and is not in the project, for which the table
    /// would be made anew. It does nothing as long as `revision` is the same.
    pub fn fill(&mut self, column: &str, revision: (u64, u64), cell: impl Fn(&K) -> Cell) {
        if self.filled.replace(revision) == Some(revision) {
            return;
        }
        let Some(column) = self.columns.iter().position(|known| known.id == column) else { return };

        let mut is_changed = false;
        for row in &mut self.rows {
            let cell = cell(&row.key);
            is_changed |= cell.text != row.cells[column].text;
            row.cells[column] = cell;
        }
        if is_changed && (self.sort_column == column || !self.filter.is_empty()) {
            self.shown = None;
        }
    }

    /// Say `note` while there is no row, where that takes explaining.
    pub fn with_empty_note(mut self, note: impl Into<String>) -> Self {
        self.empty_note = Some(note.into());
        self
    }

    /// Filter, sort and select as `other` does, which showed the same thing
    /// before the project changed.
    pub fn look_like(&mut self, other: Self) {
        self.filter = other.filter;
        self.sort_column = other.sort_column;
        self.descending = other.descending;
        self.followed = other.followed;
        self.laid_out = other.laid_out;

        let keys: HashSet<&K> = self.rows.iter().map(|row| &row.key).collect();
        self.selected = other.selected.filter(|key| keys.contains(key));
        self.anchor = other.anchor.filter(|key| keys.contains(key));
        self.selection = other.selection.into_iter().filter(|key| keys.contains(key)).collect();
        self.arrange();
    }

    pub fn id(&self) -> &'static str {
        self.id
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Select the row of `key` and scroll to it.
    pub fn select(&mut self, key: K) {
        self.select_only(key);
        self.reveal = true;
    }

    /// Have no row selected.
    pub fn deselect(&mut self) {
        self.selected = None;
        self.anchor = None;
        self.selection.clear();
    }

    /// Call the selected rows by the keys that `rename` gives them, which the
    /// table will have once it is made anew.
    pub fn rename_selected(&mut self, rename: impl Fn(&K) -> K) {
        self.selection = self.selection.iter().map(&rename).collect();
        self.selected = self.selected.as_ref().map(&rename);
        self.anchor = self.anchor.as_ref().map(&rename);
    }

    /// The row the user went to last.
    pub fn selected(&self) -> Option<&K> {
        self.selected.as_ref()
    }

    /// All rows that are selected, in the order they are shown.
    pub fn selection(&self) -> Vec<K> {
        match &self.shown {
            Some(shown) => self.selection_in(shown),
            None => self.selection_in(&self.filtered_and_sorted()),
        }
    }

    fn selection_in(&self, shown: &[usize]) -> Vec<K> {
        // One alone counts also while the filter hides it.
        if self.selection.len() <= 1 {
            return self.selected.iter().cloned().collect();
        }

        let keys = shown.iter().map(|&row| &self.rows[row].key);
        keys.filter(|key| self.selection.contains(*key)).cloned().collect()
    }

    // ================================================================================
    // Selecting
    // ================================================================================

    fn select_only(&mut self, key: K) {
        self.selection = HashSet::from([key.clone()]);
        self.anchor = Some(key.clone());
        self.selected = Some(key);
    }

    /// What a click does with `modifiers`: Ctrl adds the row or takes it away,
    /// and Shift selects all from where the last click without it was.
    fn click(&mut self, row: usize, shown: &[usize], modifiers: Modifiers) {
        let key = self.rows[row].key.clone();

        if modifiers.shift {
            self.select_up_to(key, shown, modifiers.command);
        } else if !modifiers.command {
            self.select_only(key);
        } else if self.selection.remove(&key) {
            self.anchor = Some(key);
            self.keep_one_selected(shown);
        } else {
            self.selection.insert(key.clone());
            self.anchor = Some(key.clone());
            self.selected = Some(key);
        }
    }

    /// Select the rows between the anchor and `key`, and with `adds` leave the
    /// others selected.
    fn select_up_to(&mut self, key: K, shown: &[usize], adds: bool) {
        let place = |key: &K| shown.iter().position(|&row| self.rows[row].key == *key);
        let ends = self.anchor.as_ref().and_then(place).zip(place(&key));
        let Some((from, to)) = ends else { return self.select_only(key) };

        let range = shown[from.min(to)..=from.max(to)].iter().map(|&row| self.rows[row].key.clone());
        let range: Vec<K> = range.collect();
        if !adds {
            self.selection.clear();
        }
        self.selection.extend(range);
        self.selected = Some(key);
    }

    fn select_all(&mut self, shown: &[usize]) {
        self.selection = shown.iter().map(|&row| self.rows[row].key.clone()).collect();
        self.keep_one_selected(shown);
    }

    /// See to it that the row the user went to last is one of those selected.
    fn keep_one_selected(&mut self, shown: &[usize]) {
        if self.selected.as_ref().is_some_and(|key| self.selection.contains(key)) {
            return;
        }

        self.selected = shown.iter().map(|&row| &self.rows[row].key).find(|key| self.selection.contains(*key)).cloned();
    }

    /// Filter and sort the rows. Of several that are selected, those that are
    /// hidden now are no longer.
    fn arrange(&mut self) {
        let shown = self.filtered_and_sorted();

        if self.selection.len() > 1 {
            let in_sight: HashSet<&K> = shown.iter().map(|&row| &self.rows[row].key).collect();
            self.selection.retain(|key| in_sight.contains(key));
        }
        self.keep_one_selected(&shown);
        self.shown = Some(shown);
    }

    /// Show the rows that contain every word of `filter`, in any column. A
    /// hidden one counts as well: a serial number is still worth finding.
    pub fn set_filter(&mut self, filter: impl Into<String>) {
        self.filter = filter.into();
        self.shown = None;
    }

    /// Sort by `column`; the other way round where it is that already.
    pub fn sort_by(&mut self, column: usize) {
        self.sort_in(column, self.sort_column == column && !self.descending);
    }

    fn sort_in(&mut self, column: usize, descending: bool) {
        self.descending = descending;
        self.sort_column = column;
        self.shown = None;
    }

    fn filtered_and_sorted(&self) -> Vec<usize> {
        let filter = self.filter.to_lowercase();
        let words: Vec<&str> = filter.split_whitespace().collect();

        let passes = |row: &Row<K>| {
            words.iter().all(|word| row.cells.iter().any(|cell| cell.text.to_lowercase().contains(word)))
        };

        let mut shown: Vec<usize> =
            self.rows.iter().enumerate().filter(|(_, row)| passes(row)).map(|(index, _)| index).collect();

        let order_of = |index: usize| &self.rows[index].cells[self.sort_column].order;

        // The sort is stable, so rows that are equal here stay in the order
        // the caller gave them, which is by address.
        shown.sort_by(|&first, &second| match (order_of(first), order_of(second)) {
            (Order::Empty, Order::Empty) => Ordering::Equal,
            (Order::Empty, _) => Ordering::Greater,
            (_, Order::Empty) => Ordering::Less,
            (first, second) if self.descending => second.cmp(first),
            (first, second) => first.cmp(second),
        });

        shown
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    /// The bar above the table: what it lists, and the filter.
    pub fn show_bar(&mut self, ui: &mut Ui, title: &str) {
        let palette = Palette::from_ui(ui);

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if !self.filter.is_empty() && ui.button(icons::CLOSE).on_hover_text(texts().show_all_rows).clicked() {
                self.set_filter("");
            }

            let hint = format!("{} {}", icons::SEARCH, texts().filter);
            // The button above comes and goes, so the field needs a name of
            // its own to keep the focus.
            let field = TextEdit::singleline(&mut self.filter).id_salt("filter").hint_text(hint);
            let field = ui.add(field.desired_width(FILTER_WIDTH));
            ui.ctx().accesskit_node_builder(field.id, |node| node.set_label(texts().filter));

            if field.changed() {
                self.shown = None;
            }

            if let Some(shown) = self.shown.as_ref().filter(|_| !self.filter.is_empty()) {
                let of_all = (texts().shown_of_all)(shown.len(), self.rows.len());
                ui.label(RichText::new(of_all).small().color(palette.text_weak));
            }

            if self.has_switch {
                show_switch(ui);
            }

            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add(Label::new(strong(title)).truncate());
            });
        });
    }

    /// Draw the table below the bar, and return what the user did in it.
    pub fn show(&mut self, ui: &mut Ui) -> Option<RowAction<'_, K>> {
        self.show_rows(ui, None)
    }

    /// [`Self::show`], and hand each row that is drawn to `on_row`, to give it
    /// a menu or to let it be dragged. It also gets the rows that this is about:
    /// all that are selected where the row is one of them, else the row alone.
    ///
    /// Several rows can only be selected here. A table that does nothing with
    /// a row has no use for that.
    pub fn show_with(&mut self, ui: &mut Ui, mut on_row: impl FnMut(&Response, &K, &[K])) -> Option<RowAction<'_, K>> {
        self.show_rows(ui, Some(&mut on_row))
    }

    fn show_rows(&mut self, ui: &mut Ui, on_row: Option<OnRow<'_, K>>) -> Option<RowAction<'_, K>> {
        if self.shown.is_none() {
            self.arrange();
        }
        let shown = self.shown.take().unwrap_or_default();
        let takes_several = on_row.is_some();

        if shown.is_empty() {
            let note = self.empty_note.as_deref().unwrap_or(texts().nothing_here);
            let text = if self.rows.is_empty() { note } else { texts().no_row_matches };
            ui.centered_and_justified(|ui| ui.weak(text));

            self.shown = Some(shown);
            return None;
        }

        let mut choices = ColumnChoices::load(ui, self.id);
        let before = choices.revision();
        if choices.revision() != self.followed {
            self.followed = choices.revision();
            self.laid_out = self.followed;
        }

        let focus = ui.scope_id().with("table");
        let from_keys = self.handle_keys(ui, focus, &shown, takes_several);

        let clicked = ScrollArea::horizontal()
            .auto_shrink(false)
            .show(ui, |ui| self.show_grid(ui, &shown, &mut choices, on_row))
            .inner;

        // The panes that show the same columns follow with the next frame.
        self.followed = choices.revision();
        let opens_menu = matches!(clicked, Some(Click::Menu(_)));
        self.show_header_menu(ui, &mut choices, opens_menu.then_some(SetOpenCommand::Bool(true)));
        if let Some(Click::Drop(column, target)) = clicked {
            choices.move_column(&self.columns, column, target);
        }

        if choices.revision() != before {
            choices.store(ui, self.id);
            ui.ctx().request_repaint();
        }

        if clicked.is_some() {
            ui.memory_mut(|memory| memory.request_focus(focus));
        }

        let modifiers = if takes_several { ui.input(|input| input.modifiers) } else { Modifiers::NONE };
        let opens = match clicked {
            Some(Click::Row(row)) => {
                self.click(row, &shown, modifiers);
                Some(false)
            }
            // The menu is about all rows that are selected, if this is one.
            Some(Click::RowMenu(row)) => {
                if !self.selection.contains(&self.rows[row].key) {
                    self.select_only(self.rows[row].key.clone());
                }
                Some(false)
            }
            Some(Click::RowTwice(row)) => {
                self.select_only(self.rows[row].key.clone());
                Some(true)
            }
            Some(Click::Header(_) | Click::Menu(_) | Click::Drop(..)) => None,
            None => from_keys,
        };
        self.shown = Some(shown);

        match clicked {
            Some(Click::Header(column)) => self.sort_by(column),
            Some(Click::Menu(column)) => self.menu_column = column,
            _ => {}
        }

        let opens = opens?;
        let key = self.selected.as_ref()?;

        Some(if opens { RowAction::Open(key) } else { RowAction::Select(key) })
    }

    /// Up and down move the selection, or extend it with Shift, and Enter opens
    /// it. Returns whether to open it, where one of them was pressed.
    fn handle_keys(&mut self, ui: &mut Ui, focus: Id, shown: &[usize], takes_several: bool) -> Option<bool> {
        ui.interact(ui.max_rect(), focus, Sense::focusable_noninteractive());

        if !ui.memory(|memory| memory.has_focus(focus)) {
            return None;
        }

        // Otherwise egui takes the arrow keys to move the focus itself.
        let arrows = EventFilter { vertical_arrows: true, ..EventFilter::default() };
        ui.memory_mut(|memory| memory.set_focus_lock_filter(focus, arrows));

        // With Alt or Ctrl a key means something else.
        let pressed_with =
            |modifiers, key| ui.input(|input| input.modifiers.matches_exact(modifiers) && input.key_pressed(key));
        let pressed = |key| pressed_with(Modifiers::NONE, key);

        if takes_several && pressed_with(Modifiers::COMMAND, Key::A) {
            self.select_all(shown);
            return Some(false);
        }

        let current = self.position_of_selected(shown)?;
        if pressed(Key::Enter) {
            return Some(true);
        }

        let extends = |key| takes_several && pressed_with(Modifiers::SHIFT, key);
        let is_extended = extends(Key::ArrowDown) || extends(Key::ArrowUp);

        let target = if pressed(Key::ArrowDown) || extends(Key::ArrowDown) {
            current + 1
        } else if pressed(Key::ArrowUp) || extends(Key::ArrowUp) {
            current.checked_sub(1)?
        } else {
            return None;
        };

        let key = self.rows[*shown.get(target)?].key.clone();
        if is_extended {
            self.select_up_to(key, shown, false);
        } else {
            self.select_only(key);
        }
        self.reveal = true;
        Some(false)
    }

    /// Where the selected row stands among those shown.
    fn position_of_selected(&self, shown: &[usize]) -> Option<usize> {
        let selected = self.selected.as_ref()?;

        shown.iter().position(|&row| self.rows[row].key == *selected)
    }

    fn show_grid(
        &mut self,
        ui: &mut Ui,
        shown: &[usize],
        choices: &mut ColumnChoices,
        mut on_row: Option<OnRow<'_, K>>,
    ) -> Option<Click> {
        let palette = Palette::from_ui(ui);
        let mut clicked = None;
        let mut visible = choices.arranged(&self.columns);
        visible.retain(|&index| choices.is_shown(&self.columns[index]));
        let chosen = self.selection_in(shown);

        scroll_while_dragging_column(ui);

        let highlights = highlights_changes(ui);
        let mut builder = TableBuilder::new(ui)
            .id_salt(("grid", self.laid_out))
            .striped(true)
            .resizable(true)
            .sense(Sense::click_and_drag())
            .auto_shrink(false)
            .cell_layout(Layout::left_to_right(Align::Center));

        // The last column takes the room that is left, so the rows reach the
        // edge of the pane.
        for &index in &visible {
            let width = choices.width(&self.columns[index]);
            let width = if Some(&index) == visible.last() {
                TableColumn::remainder().at_least(width)
            } else {
                TableColumn::initial(width).at_least(MIN_WIDTH)
            };

            builder = builder.column(width.clip(true));
        }

        if std::mem::take(&mut self.reveal)
            && let Some(position) = self.position_of_selected(shown)
        {
            builder = builder.scroll_to_row(position, None);
        }

        let table = builder.header(ROW_HEIGHT, |mut header| {
            for &index in &visible {
                let column = &self.columns[index];
                let is_sorted = index == self.sort_column;

                let (_, response) = header.col(|ui| {
                    ui.add(Label::new(strong(column.icon.unwrap_or(column.title))).truncate());

                    if is_sorted {
                        let arrow = if self.descending { icons::DESCENDING } else { icons::ASCENDING };
                        ui.label(RichText::new(arrow).small().color(palette.accent));
                    }
                });

                response
                    .widget_info(|| WidgetInfo::selected(accesskit::Role::ColumnHeader, true, is_sorted, column.title));

                let response = if column.icon.is_some() { response.on_hover_text(column.title) } else { response };

                if let Some(target) = drag_column(&response, self.id, index, column) {
                    clicked = Some(target);
                } else if response.clicked() {
                    clicked = Some(Click::Header(index));
                } else if response.secondary_clicked() {
                    clicked = Some(Click::Menu(index));
                }
            }
        });

        table.body(|mut body| {
            scroll_while_dragging(body.ui_mut());

            // A width that differs was dragged. The last column only takes
            // the room that is left, which is nobody's choice.
            let resizable = visible.iter().zip(body.widths()).take(visible.len() - 1);
            for (&index, &width) in resizable {
                let column = &self.columns[index];
                if (width - choices.width(column)).abs() > 0.5 {
                    choices.set_width(column, width);
                }
            }

            // Only the rows in sight get here.
            body.rows(ROW_HEIGHT, shown.len(), |mut drawn| {
                let index = shown[drawn.index()];
                let row = &self.rows[index];
                let is_selected = self.selection.contains(&row.key);
                drawn.set_selected(is_selected);

                for cell in visible.iter().map(|&index| &row.cells[index]) {
                    drawn.col(|ui| {
                        if cell.is_changed && highlights {
                            ui.painter().rect_filled(ui.max_rect().expand2(vec2(4.0, 0.0)), 0.0, palette.highlight);
                        }

                        let text = match cell.icon {
                            Some(icon) => icon.text(&palette, 15.0),
                            None => RichText::new(&cell.text),
                        };
                        ui.add(Label::new(text).truncate());
                    });
                }

                let response = drawn.response();
                response.widget_info(|| {
                    let texts =
                        visible.iter().map(|&index| row.cells[index].text.as_str()).filter(|text| !text.is_empty());
                    let texts: Vec<&str> = texts.collect();

                    WidgetInfo::selected(accesskit::Role::Row, true, is_selected, texts.join(" "))
                });

                // Two clicks with Ctrl select a row and take it away again.
                if response.double_clicked() && response.ctx.input(|input| input.modifiers.is_none()) {
                    clicked = Some(Click::RowTwice(index));
                } else if response.clicked() {
                    clicked = Some(Click::Row(index));
                } else if response.secondary_clicked() {
                    clicked = Some(Click::RowMenu(index));
                }

                if let Some(on_row) = &mut on_row {
                    let about = if is_selected { &chosen } else { slice::from_ref(&row.key) };
                    on_row(&response, &row.key, about);
                }
            });
        });

        clicked
    }

    /// The menu of the header: how to sort by the column it was opened on,
    /// and which columns there are. It stays open while columns are ticked,
    /// even where the one it was opened on goes.
    fn show_header_menu(&mut self, ui: &mut Ui, choices: &mut ColumnChoices, open: Option<SetOpenCommand>) {
        let id = ui.scope_id().with("header menu");

        Popup::new(id, ui.ctx().clone(), PopupAnchor::PointerFixed, ui.layer_id())
            .kind(PopupKind::Menu)
            .layout(Layout::top_down_justified(Align::Min))
            .style(menu_style)
            .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
            .open_memory(open)
            .show(|ui| self.show_header_choices(ui, choices));
    }

    fn show_header_choices(&mut self, ui: &mut Ui, choices: &mut ColumnChoices) {
        let column = self.columns[self.menu_column];
        let is_sorted = self.sort_column == self.menu_column;

        for (descending, label) in [(false, texts().sort_ascending), (true, texts().sort_descending)] {
            if ui.selectable_label(is_sorted && self.descending == descending, label).clicked() {
                self.sort_in(self.menu_column, descending);
                ui.close();
            }
        }
        if column.can_be_hidden() && ui.button(texts().reset_width).clicked() {
            choices.reset_width(&column);
            ui.close();
        }
        ui.separator();

        for column in self.columns.iter().filter(|column| column.can_be_hidden()) {
            let mut is_shown = choices.is_shown(column);
            let can_change = !is_shown || choices.can_hide_one(&self.columns);

            if ui.add_enabled(can_change, Checkbox::new(&mut is_shown, column.title)).changed() {
                choices.toggle(&self.columns, column);
            }
        }
        ui.separator();

        if ui.button(texts().fit_widths).clicked() {
            self.fit_widths(ui, choices);
            ui.close();
        }
        if ui.add_enabled(!choices.is_default(), Button::new(texts().default_columns)).clicked() {
            choices.reset();
            ui.close();
        }
    }

    fn fit_widths(&self, ui: &Ui, choices: &mut ColumnChoices) {
        /// Room for the arrow of the column that is sorted by.
        const ARROW: f32 = 20.0;

        let width_of = |text: &str, style: TextStyle| {
            let font = style.resolve(ui.style());
            ui.painter().layout_no_wrap(text.to_owned(), font, Color32::PLACEHOLDER).size().x
        };

        // A column of icons has the width of an icon.
        for (index, column) in self.columns.iter().enumerate().filter(|(_, column)| column.is_of_texts()) {
            let title = width_of(column.title, TextStyle::Button) + ARROW;
            let texts = self.rows.iter().map(|row| width_of(&row.cells[index].text, TextStyle::Body));

            choices.fit(column, texts.fold(title, f32::max));
        }
    }
}

/// Let a column be dragged by its header, and others be dropped beside it.
/// Returns what a drop asks for.
fn drag_column(response: &Response, table: &'static str, index: usize, column: &Column) -> Option<Click> {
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

    response.dnd_release_payload::<DraggedColumn>().map(|dragged| Click::Drop(dragged.column, target))
}

type OnRow<'a, K> = &'a mut dyn FnMut(&Response, &K, &[K]);

/// What was clicked: a column by its place in `columns`, or a row by its place in `rows`.
#[derive(Clone, Copy)]
enum Click {
    Header(usize),
    /// The other mouse button on a header.
    Menu(usize),
    /// A column was dropped beside another one.
    Drop(usize, Beside),
    Row(usize),
    /// The other mouse button on a row.
    RowMenu(usize),
    RowTwice(usize),
}

#[cfg(test)]
mod tests {
    use eframe::egui;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::*;
    use crate::theme::{DEFAULT_COLOUR, install};

    const COLUMNS: [Column; 2] = [Column::new("address", "Address", 80.0), Column::new("name", "Name", 120.0)];

    fn devices(names: &[(u16, &str)]) -> Table<u16> {
        let rows = names
            .iter()
            .map(|&(number, name)| Row {
                key: number,
                cells: vec![Cell::numbered(number, format!("1.1.{number}")), Cell::text(name)],
            })
            .collect();

        Table::new("devices", COLUMNS.to_vec(), rows)
    }

    fn shown_keys(table: &Table<u16>) -> Vec<u16> {
        table.filtered_and_sorted().into_iter().map(|row| table.rows[row].key).collect()
    }

    fn harness<'a>(table: Table<u16>) -> Harness<'a, Table<u16>> {
        Harness::builder()
            .with_size([400.0, 300.0])
            .with_context_setup(|context| install(context, DEFAULT_COLOUR))
            .build_ui_state(
                |ui: &mut egui::Ui, table: &mut Table<u16>| {
                    table.show(ui);
                },
                table,
            )
    }

    #[test]
    fn addresses_sort_by_number_and_rows_without_a_value_stay_last() {
        let mut table = devices(&[(10, "Dimmer"), (9, ""), (100, "actuator")]);
        assert_eq!(shown_keys(&table), [9, 10, 100]);

        table.sort_by(1);
        assert_eq!(shown_keys(&table), [100, 10, 9]);

        table.sort_by(1);
        assert_eq!(shown_keys(&table), [10, 100, 9]);
    }

    #[test]
    fn a_filter_wants_every_word_in_any_column() {
        let mut table = devices(&[(1, "Kitchen light"), (2, "Kitchen blind"), (3, "Hall light")]);

        table.set_filter("LIGHT 1.1");
        assert_eq!(shown_keys(&table), [1, 3]);

        table.set_filter("light kitchen");
        assert_eq!(shown_keys(&table), [1]);

        table.set_filter("cellar");
        assert!(shown_keys(&table).is_empty());
    }

    #[test]
    fn a_table_of_1000_rows_draws_only_those_in_sight() {
        let names: Vec<(u16, &str)> = (0..1000).map(|number| (number, "Device")).collect();
        let mut harness = harness(devices(&names));
        harness.run();

        let drawn = harness.query_all_by_role(accesskit::Role::Row).count();
        assert!((5..20).contains(&drawn), "{drawn} rows drawn");
        assert!(harness.query_by_label("1.1.0 Device").is_some());
        assert!(harness.query_by_label("1.1.500 Device").is_none());

        // Scrolled to the middle it still draws a window full, of other rows.
        harness.state_mut().select(500);
        harness.run();

        let drawn = harness.query_all_by_role(accesskit::Role::Row).count();
        assert!((5..20).contains(&drawn), "{drawn} rows drawn after scrolling");
        assert!(harness.query_by_label("1.1.500 Device").is_some());
        assert!(harness.query_by_label("1.1.0 Device").is_none());
    }

    #[test]
    fn clicks_and_arrow_keys_select_rows_and_a_header_sorts() {
        let mut harness = harness(devices(&[(1, "Relay"), (2, "Dimmer"), (3, "Button")]));
        harness.run();

        harness.get_by_label("1.1.1 Relay").click();
        harness.run();
        assert_eq!(harness.state().selected(), Some(&1));

        harness.key_press(Key::ArrowDown);
        harness.run();
        assert_eq!(harness.state().selected(), Some(&2));

        // By name the dimmer is in the middle, between button and relay.
        harness.get_by_role_and_label(accesskit::Role::ColumnHeader, "Name").click();
        harness.run();
        harness.key_press(Key::ArrowDown);
        harness.run();
        assert_eq!(harness.state().selected(), Some(&1));
    }

    /// A table whose rows can be acted upon, so that several can be selected.
    fn harness_for_several<'a>(table: Table<u16>) -> Harness<'a, Table<u16>> {
        Harness::builder()
            .with_size([400.0, 300.0])
            .with_context_setup(|context| install(context, DEFAULT_COLOUR))
            .build_ui_state(
                |ui: &mut egui::Ui, table: &mut Table<u16>| {
                    table.show_with(ui, |_, _, _| {});
                },
                table,
            )
    }

    fn click_with(harness: &mut Harness<'_, Table<u16>>, row: &str, modifiers: Modifiers) {
        harness.get_by_label(row).click_modifiers(modifiers);
        harness.run();
    }

    #[test]
    fn several_rows_are_selected_with_ctrl_and_shift() {
        let names: Vec<(u16, &str)> = (1..=6).map(|number| (number, "Lamp")).collect();
        let mut harness = harness_for_several(devices(&names));
        harness.run();
        let selection = |harness: &Harness<'_, Table<u16>>| harness.state().selection();

        click_with(&mut harness, "1.1.4 Lamp", Modifiers::NONE);
        click_with(&mut harness, "1.1.2 Lamp", Modifiers::COMMAND);
        assert_eq!(selection(&harness), [2, 4], "in the order shown");
        assert_eq!(harness.state().selected(), Some(&2));

        // From the last one that was clicked without Shift.
        click_with(&mut harness, "1.1.3 Lamp", Modifiers::SHIFT);
        assert_eq!(selection(&harness), [2, 3]);
        click_with(&mut harness, "1.1.1 Lamp", Modifiers::SHIFT);
        assert_eq!(selection(&harness), [1, 2]);

        harness.key_press_modifiers(Modifiers::SHIFT, Key::ArrowDown);
        harness.run();
        harness.key_press_modifiers(Modifiers::SHIFT, Key::ArrowDown);
        harness.run();
        assert_eq!(selection(&harness), [2, 3]);

        // The one the user went to last is taken away, another one steps in.
        click_with(&mut harness, "1.1.3 Lamp", Modifiers::COMMAND);
        assert_eq!((selection(&harness), harness.state().selected()), (vec![2], Some(&2)));

        harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
        harness.run();
        assert_eq!(selection(&harness), [1, 2, 3, 4, 5, 6]);

        // The other mouse button leaves a selection it is used on.
        harness.get_by_label("1.1.5 Lamp").click_secondary();
        harness.run();
        assert_eq!(selection(&harness).len(), 6);

        click_with(&mut harness, "1.1.5 Lamp", Modifiers::NONE);
        assert_eq!(selection(&harness), [5]);
        harness.get_by_label("1.1.6 Lamp").click_secondary();
        harness.run();
        assert_eq!(selection(&harness), [6]);
    }

    #[test]
    fn of_several_selected_rows_a_filter_leaves_only_those_it_shows() {
        let mut table = devices(&[(1, "Lamp"), (2, "Blind"), (3, "Lamp")]);
        table.arrange();
        table.select_all(&[0, 1, 2]);
        table.click(1, &[0, 1, 2], Modifiers::SHIFT);
        table.select_all(&[0, 1, 2]);
        assert_eq!(table.selected(), Some(&2));

        table.set_filter("lamp");
        table.arrange();
        assert_eq!((table.selection(), table.selected()), (vec![1, 3], Some(&1)));

        // The same after an edit that a row has gone with.
        let mut edited = devices(&[(2, "Blind"), (3, "Lamp")]);
        edited.look_like(table);
        assert_eq!((edited.selection(), edited.selected()), (vec![3], Some(&3)));
    }

    #[test]
    fn a_table_that_does_nothing_with_rows_selects_one() {
        let mut harness = harness(devices(&[(1, "Relay"), (2, "Dimmer")]));
        harness.run();

        click_with(&mut harness, "1.1.1 Relay", Modifiers::NONE);
        click_with(&mut harness, "1.1.2 Dimmer", Modifiers::COMMAND);
        assert_eq!(harness.state().selection(), [2]);
    }

    #[test]
    fn a_column_is_dragged_to_another_place() {
        let mut harness = harness(devices(&[(1, "Relay"), (2, "Dimmer")]));
        harness.run();
        let header = |harness: &Harness<'_, Table<u16>>, title| {
            harness.get_by_role_and_label(accesskit::Role::ColumnHeader, title).rect()
        };

        let (from, to) = (header(&harness, "Name"), header(&harness, "Address"));
        let start = egui::pos2(from.left() + 20.0, from.center().y);
        harness.drag_at(start);
        harness.step();
        for step in 1..=8 {
            harness.hover_at(start + (egui::pos2(to.left() + 8.0, to.center().y) - start) * (step as f32 / 8.0));
            harness.step();
        }
        harness.drop_at(egui::pos2(to.left() + 8.0, to.center().y));
        harness.run();

        assert!(header(&harness, "Name").left() < header(&harness, "Address").left());
        harness.get_by_label("Relay 1.1.1");
        assert_eq!(harness.state().sort_column, 0, "a drag does not sort");
    }

    #[test]
    fn the_menu_of_the_header_hides_columns_and_sorts() {
        let mut harness = harness(devices(&[(1, "Relay"), (2, "Dimmer")]));
        harness.run();

        harness.get_by_role_and_label(accesskit::Role::ColumnHeader, "Name").click_secondary();
        harness.run();
        harness.get_by_label("Sort descending").click();
        harness.run();
        assert_eq!(shown_keys(harness.state()), [1, 2]);
        assert!(harness.query_by_label("Sort descending").is_none(), "the menu is closed");

        // The column the menu was opened on goes, the menu does not.
        harness.get_by_role_and_label(accesskit::Role::ColumnHeader, "Name").click_secondary();
        harness.run();
        harness.get_by_role_and_label(accesskit::Role::CheckBox, "Name").click();
        harness.run();
        assert!(harness.query_by_role_and_label(accesskit::Role::ColumnHeader, "Name").is_none());

        harness.get_by_label("Default columns").click();
        harness.run();
        harness.get_by_role_and_label(accesskit::Role::ColumnHeader, "Name");
    }

    #[test]
    fn a_dragged_width_is_kept_by_the_column_and_followed_by_other_panes() {
        let table = || devices(&[(1, "Relay"), (2, "Dimmer")]);
        let mut harness = Harness::builder()
            .with_size([400.0, 400.0])
            .with_context_setup(|context| install(context, DEFAULT_COLOUR))
            .build_ui_state(
                |ui: &mut egui::Ui, tables: &mut [Table<u16>; 2]| {
                    for (index, table) in tables.iter_mut().enumerate() {
                        ui.push_id(index, |ui| {
                            ui.allocate_ui(egui::vec2(400.0, 150.0), |ui| table.show(ui));
                        });
                    }
                },
                [table(), table()],
            );
        harness.run();

        let name_starts = |harness: &Harness<'_, [Table<u16>; 2]>| -> Vec<f32> {
            harness
                .query_all_by_role_and_label(accesskit::Role::ColumnHeader, "Name")
                .map(|header| header.rect().left())
                .collect()
        };
        let before = name_starts(&harness);
        let header = harness
            .query_all_by_role_and_label(accesskit::Role::ColumnHeader, "Name")
            .next()
            .expect("there are two tables")
            .rect();

        let line = egui::pos2(header.left() - 1.0, header.center().y);
        harness.drag_at(line);
        harness.run();
        harness.hover_at(line + egui::vec2(30.0, 0.0));
        harness.run();
        harness.hover_at(line + egui::vec2(60.0, 0.0));
        harness.run();
        harness.drop_at(line + egui::vec2(60.0, 0.0));
        harness.run();

        let after = name_starts(&harness);
        assert!(after[0] > before[0] + 50.0, "{before:?} {after:?}");
        assert!((after[0] - after[1]).abs() < 1.0, "{after:?}");
    }
}
