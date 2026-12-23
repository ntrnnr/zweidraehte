//! A table that sorts, filters, and draws only the rows in sight.
//!
//! Like the tree, it knows nothing of projects: a row carries a key of the
//! caller's choice and one [`Cell`] for each [`Column`].

use std::cmp::Ordering;

use eframe::egui::containers::menu::menu_style;
use eframe::egui::{
    Align, Button, Checkbox, Color32, EventFilter, Id, Key, Label, Layout, Popup, PopupAnchor, PopupCloseBehavior,
    PopupKind, Response, RichText, ScrollArea, Sense, SetOpenCommand, TextEdit, TextStyle, Ui, WidgetInfo, accesskit,
    vec2,
};
use egui_extras::{Column as TableColumn, TableBuilder};

use crate::columns::{Column, ColumnChoices, MIN_WIDTH};
use crate::highlight::{highlights_changes, show_switch};
use crate::icons::{self, Icon};
use crate::language::texts;
use crate::theme::{Palette, strong};
use crate::widgets::scroll_while_dragging;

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

    selected: Option<K>,
    reveal: bool,
    /// Whether to offer the switch that highlights changed cells.
    has_switch: bool,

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

impl<K: Clone + PartialEq> Table<K> {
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
            reveal: false,
            has_switch: false,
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

    /// Filter, sort and select as `other` does, which showed the same thing
    /// before the project changed.
    pub fn look_like(&mut self, other: Self) {
        self.filter = other.filter;
        self.sort_column = other.sort_column;
        self.descending = other.descending;
        self.followed = other.followed;
        self.laid_out = other.laid_out;
        self.selected = other.selected.filter(|key| self.rows.iter().any(|row| row.key == *key));
        self.shown = None;
    }

    pub fn id(&self) -> &'static str {
        self.id
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Select the row of `key` and scroll to it.
    pub fn select(&mut self, key: K) {
        self.selected = Some(key);
        self.reveal = true;
    }

    pub fn selected(&self) -> Option<&K> {
        self.selected.as_ref()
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
    /// a menu or to let it be dragged.
    pub fn show_with(&mut self, ui: &mut Ui, mut on_row: impl FnMut(&Response, &K)) -> Option<RowAction<'_, K>> {
        self.show_rows(ui, Some(&mut on_row))
    }

    fn show_rows(&mut self, ui: &mut Ui, on_row: Option<OnRow<'_, K>>) -> Option<RowAction<'_, K>> {
        let shown = self.shown.take().unwrap_or_else(|| self.filtered_and_sorted());

        if shown.is_empty() {
            let text = if self.rows.is_empty() { texts().nothing_here } else { texts().no_row_matches };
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
        let from_keys = self.handle_keys(ui, focus, &shown);

        let clicked = ScrollArea::horizontal()
            .auto_shrink(false)
            .show(ui, |ui| self.show_grid(ui, &shown, &mut choices, on_row))
            .inner;

        // The panes that show the same columns follow with the next frame.
        self.followed = choices.revision();
        let opens_menu = matches!(clicked, Some(Click::Menu(_)));
        self.show_header_menu(ui, &mut choices, opens_menu.then_some(SetOpenCommand::Bool(true)));

        if choices.revision() != before {
            choices.store(ui, self.id);
            ui.ctx().request_repaint();
        }
        self.shown = Some(shown);

        if clicked.is_some() {
            ui.memory_mut(|memory| memory.request_focus(focus));
        }

        let action = match clicked {
            Some(Click::Header(column)) => {
                self.sort_by(column);
                None
            }
            Some(Click::Menu(column)) => {
                self.menu_column = column;
                None
            }
            Some(Click::Row(row)) => Some((row, false)),
            Some(Click::RowTwice(row)) => Some((row, true)),
            None => from_keys,
        };

        let (row, opens) = action?;
        let key = &self.rows[row].key;
        self.selected = Some(key.clone());

        Some(if opens { RowAction::Open(key) } else { RowAction::Select(key) })
    }

    /// Up and down move the selection, Enter opens it. Returns the row, and
    /// whether to open it.
    fn handle_keys(&mut self, ui: &mut Ui, focus: Id, shown: &[usize]) -> Option<(usize, bool)> {
        ui.interact(ui.max_rect(), focus, Sense::focusable_noninteractive());

        if !ui.memory(|memory| memory.has_focus(focus)) {
            return None;
        }

        // Otherwise egui takes the arrow keys to move the focus itself.
        let arrows = EventFilter { vertical_arrows: true, ..EventFilter::default() };
        ui.memory_mut(|memory| memory.set_focus_lock_filter(focus, arrows));

        let current = self.position_of_selected(shown)?;
        // With Alt or Ctrl a key means something else.
        let pressed = |key| ui.input(|input| input.modifiers.is_none() && input.key_pressed(key));

        if pressed(Key::Enter) {
            return Some((shown[current], true));
        }

        let target = if pressed(Key::ArrowDown) {
            current + 1
        } else if pressed(Key::ArrowUp) {
            current.checked_sub(1)?
        } else {
            return None;
        };

        let row = *shown.get(target)?;
        self.selected = Some(self.rows[row].key.clone());
        self.reveal = true;
        Some((row, false))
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
        let visible: Vec<usize> =
            (0..self.columns.len()).filter(|&index| choices.is_shown(&self.columns[index])).collect();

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

                if response.clicked() {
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
                let is_selected = self.selected.as_ref() == Some(&row.key);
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

                if response.double_clicked() {
                    clicked = Some(Click::RowTwice(index));
                } else if response.clicked() || response.secondary_clicked() {
                    clicked = Some(Click::Row(index));
                }

                if let Some(on_row) = &mut on_row {
                    on_row(&response, &row.key);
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

type OnRow<'a, K> = &'a mut dyn FnMut(&Response, &K);

/// What was clicked: a column by its place in `columns`, or a row by its place in `rows`.
enum Click {
    Header(usize),
    /// The other mouse button on a header.
    Menu(usize),
    Row(usize),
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
        harness.state_mut().selected = Some(500);
        harness.state_mut().reveal = true;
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
