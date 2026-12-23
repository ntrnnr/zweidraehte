//! A table that sorts, filters, and draws only the rows in sight.
//!
//! Like the tree, it knows nothing of projects: a row carries a key of the
//! caller's choice and one [`Cell`] for each [`Column`].

use std::cmp::Ordering;

use eframe::egui::{
    Align, EventFilter, Id, Key, Label, Layout, RichText, ScrollArea, Sense, TextEdit, Ui, WidgetInfo, accesskit,
};
use egui_extras::{Column as TableColumn, TableBuilder};

use crate::icons::{self, Icon};
use crate::theme::{Palette, strong};

#[derive(Debug, Clone, Copy)]
pub struct Column {
    pub title: &'static str,
    /// The width to start with; the user can drag it.
    pub width: f32,
}

#[derive(Debug, Clone)]
pub struct Cell {
    pub text: String,
    order: Order,
    icon: Option<Icon>,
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

        Self { text, order, icon: None }
    }

    /// A text that sorts as `number`: an address or a count.
    pub fn numbered(number: impl Into<u64>, text: impl Into<String>) -> Self {
        Self { text: text.into(), order: Order::Number(number.into()), icon: None }
    }

    /// An icon where `icon` is given. Rows with one sort before those without.
    pub fn icon(icon: Option<Icon>) -> Self {
        let order = if icon.is_some() { Order::Number(0) } else { Order::Empty };

        Self { text: String::new(), order, icon }
    }
}

#[derive(Debug, Clone)]
pub struct Row<K> {
    pub key: K,
    pub cells: Vec<Cell>,
}

#[derive(Debug)]
pub struct Table<K> {
    columns: &'static [Column],
    rows: Vec<Row<K>>,

    filter: String,
    sort_column: usize,
    descending: bool,
    /// The rows that pass the filter, in the order they are shown. `None`
    /// where the rows, the filter or the order changed since.
    shown: Option<Vec<usize>>,

    selected: Option<K>,
    reveal: bool,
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
    pub fn new(columns: &'static [Column], rows: Vec<Row<K>>) -> Self {
        debug_assert!(rows.iter().all(|row| row.cells.len() == columns.len()), "a cell for each column");

        Self {
            columns,
            rows,
            filter: String::new(),
            sort_column: 0,
            descending: false,
            shown: None,
            selected: None,
            reveal: false,
        }
    }

    /// Start sorted by another column than the first.
    pub fn sorted_by(mut self, column: usize) -> Self {
        self.sort_column = column;
        self
    }

    /// Filter, sort and select as `other` does, which showed the same thing
    /// before the project changed.
    pub fn look_like(&mut self, other: Self) {
        self.filter = other.filter;
        self.sort_column = other.sort_column;
        self.descending = other.descending;
        self.selected = other.selected.filter(|key| self.rows.iter().any(|row| row.key == *key));
        self.shown = None;
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn selected(&self) -> Option<&K> {
        self.selected.as_ref()
    }

    /// Show the rows that contain every word of `filter`, in any column.
    pub fn set_filter(&mut self, filter: impl Into<String>) {
        self.filter = filter.into();
        self.shown = None;
    }

    /// Sort by `column`; the other way round where it is that already.
    pub fn sort_by(&mut self, column: usize) {
        self.descending = self.sort_column == column && !self.descending;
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
            if !self.filter.is_empty() && ui.button(icons::CLOSE).on_hover_text("Show all rows").clicked() {
                self.set_filter("");
            }

            let hint = format!("{} Filter", icons::SEARCH);
            let field = ui.add(TextEdit::singleline(&mut self.filter).hint_text(hint).desired_width(FILTER_WIDTH));

            if field.changed() {
                self.shown = None;
            }

            if let Some(shown) = self.shown.as_ref().filter(|_| !self.filter.is_empty()) {
                let of_all = format!("{} of {}", shown.len(), self.rows.len());
                ui.label(RichText::new(of_all).small().color(palette.text_weak));
            }

            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add(Label::new(strong(title)).truncate());
            });
        });
    }

    /// Draw the table below the bar, and return what the user did in it.
    pub fn show(&mut self, ui: &mut Ui) -> Option<RowAction<'_, K>> {
        let shown = self.shown.take().unwrap_or_else(|| self.filtered_and_sorted());

        if shown.is_empty() {
            let text = if self.rows.is_empty() { "Nothing here." } else { "No row matches the filter." };
            ui.centered_and_justified(|ui| ui.weak(text));

            self.shown = Some(shown);
            return None;
        }

        let focus = ui.scope_id().with("table");
        let from_keys = self.handle_keys(ui, focus, &shown);

        let clicked = ScrollArea::horizontal().auto_shrink(false).show(ui, |ui| self.show_grid(ui, &shown)).inner;
        self.shown = Some(shown);

        if clicked.is_some() {
            ui.memory_mut(|memory| memory.request_focus(focus));
        }

        let action = match clicked {
            Some(Click::Header(column)) => {
                self.sort_by(column);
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

    fn show_grid(&mut self, ui: &mut Ui, shown: &[usize]) -> Option<Click> {
        let palette = Palette::from_ui(ui);
        let mut clicked = None;

        let mut builder = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .auto_shrink(false)
            .cell_layout(Layout::left_to_right(Align::Center));

        // The last column takes the room that is left, so the rows reach the
        // edge of the pane.
        for (index, column) in self.columns.iter().enumerate() {
            let width = if index + 1 == self.columns.len() {
                TableColumn::remainder().at_least(column.width)
            } else {
                TableColumn::initial(column.width).at_least(24.0)
            };

            builder = builder.column(width.clip(true));
        }

        if std::mem::take(&mut self.reveal)
            && let Some(position) = self.position_of_selected(shown)
        {
            builder = builder.scroll_to_row(position, None);
        }

        let table = builder.header(ROW_HEIGHT, |mut header| {
            for (index, column) in self.columns.iter().enumerate() {
                let is_sorted = index == self.sort_column;

                let (_, response) = header.col(|ui| {
                    ui.add(Label::new(strong(column.title)).truncate());

                    if is_sorted {
                        let arrow = if self.descending { icons::DESCENDING } else { icons::ASCENDING };
                        ui.label(RichText::new(arrow).small().color(palette.accent));
                    }
                });

                response
                    .widget_info(|| WidgetInfo::selected(accesskit::Role::ColumnHeader, true, is_sorted, column.title));

                if response.clicked() {
                    clicked = Some(Click::Header(index));
                }
            }
        });

        table.body(|body| {
            // Only the rows in sight get here.
            body.rows(ROW_HEIGHT, shown.len(), |mut drawn| {
                let index = shown[drawn.index()];
                let row = &self.rows[index];
                let is_selected = self.selected.as_ref() == Some(&row.key);
                drawn.set_selected(is_selected);

                for cell in &row.cells {
                    drawn.col(|ui| {
                        let text = match cell.icon {
                            Some(icon) => icon.text(&palette, 15.0),
                            None => RichText::new(&cell.text),
                        };
                        ui.add(Label::new(text).truncate());
                    });
                }

                let response = drawn.response();
                response.widget_info(|| {
                    let texts = row.cells.iter().map(|cell| cell.text.as_str()).filter(|text| !text.is_empty());
                    let texts: Vec<&str> = texts.collect();

                    WidgetInfo::selected(accesskit::Role::Row, true, is_selected, texts.join(" "))
                });

                if response.double_clicked() {
                    clicked = Some(Click::RowTwice(index));
                } else if response.clicked() {
                    clicked = Some(Click::Row(index));
                }
            });
        });

        clicked
    }
}

/// What was clicked: a column by its number, or a row by its place in `rows`.
enum Click {
    Header(usize),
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

    const COLUMNS: &[Column] = &[Column { title: "Address", width: 80.0 }, Column { title: "Name", width: 120.0 }];

    fn devices(names: &[(u16, &str)]) -> Table<u16> {
        let rows = names
            .iter()
            .map(|&(number, name)| Row {
                key: number,
                cells: vec![Cell::numbered(number, format!("1.1.{number}")), Cell::text(name)],
            })
            .collect();

        Table::new(COLUMNS, rows)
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
}
