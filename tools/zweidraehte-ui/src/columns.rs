//! The columns of a table, and what the user did to them: hid some, made
//! others wider, and dragged them into another order.
//!
//! That is kept by the ID of the table, so the list of devices looks the same
//! in every pane and project, and after a restart.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use eframe::egui::{Id, Ui};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy)]
pub struct Column {
    /// What the column is remembered by, in whatever language.
    pub id: &'static str,
    /// Empty for the icon of the row, which is part of the row more than a
    /// column, and stays where it is.
    pub title: &'static str,
    /// Stands in the header where the title has no room: an icon, or an
    /// abbreviation.
    pub icon: Option<&'static str>,
    /// The width to start with; the user can drag it.
    pub width: f32,
    /// Whether the column is there before the user asks for it.
    pub is_shown: bool,
}

pub const MIN_WIDTH: f32 = 24.0;

/// A column made as wide as its texts stops here, or one long description
/// would push everything else out of sight.
const MAX_FITTED_WIDTH: f32 = 480.0;

impl Column {
    pub const fn new(id: &'static str, title: &'static str, width: f32) -> Self {
        Self { id, title, icon: None, width, is_shown: true }
    }

    /// The icon of the row.
    pub const fn of_icons() -> Self {
        Self::new("icon", "", MIN_WIDTH)
    }

    /// A column of icons, with one in its header.
    pub const fn headed_by(id: &'static str, title: &'static str, icon: &'static str) -> Self {
        Self { id, title, icon: Some(icon), width: MIN_WIDTH, is_shown: true }
    }

    /// A narrow column with an abbreviation in its header, which explains it
    /// while the pointer is on it.
    pub const fn abbreviated(id: &'static str, title: &'static str, short: &'static str) -> Self {
        Self { width: 32.0, ..Self::headed_by(id, title, short) }
    }

    /// A column for some users only, which the menu of the header offers.
    pub const fn on_demand(mut self) -> Self {
        self.is_shown = false;
        self
    }

    pub fn is_of_texts(&self) -> bool {
        !self.title.is_empty() && self.icon.is_none()
    }

    pub fn can_be_hidden(&self) -> bool {
        !self.title.is_empty()
    }
}

/// A column that is dragged by its header. It can go wherever its table is
/// shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DraggedColumn {
    pub table: &'static str,
    /// Its place among the columns as the program made them.
    pub column: usize,
}

/// Where a dragged column goes: to one side of another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beside {
    Before(usize),
    After(usize),
}

/// What the user changed about the columns of a table. Those not mentioned
/// are as the program made them, new ones included.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ColumnChoices {
    /// The columns that are shown or hidden other than they were made.
    shown: BTreeMap<String, bool>,
    widths: BTreeMap<String, f32>,
    /// All columns but that of the icon, once one of them was moved.
    order: Vec<String>,
    /// Counts the changes, so that a pane notices those made in another.
    revision: u64,
}

impl ColumnChoices {
    fn key(table: &str) -> Id {
        Id::unique(("columns", table))
    }

    pub fn load(ui: &Ui, table: &str) -> Self {
        ui.data_mut(|data| data.get_persisted(Self::key(table))).unwrap_or_default()
    }

    pub fn store(self, ui: &Ui, table: &str) {
        ui.data_mut(|data| data.insert_persisted(Self::key(table), self));
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_default(&self) -> bool {
        self.shown.is_empty() && self.widths.is_empty() && self.order.is_empty()
    }

    pub fn is_shown(&self, column: &Column) -> bool {
        !column.can_be_hidden() || self.shown.get(column.id).copied().unwrap_or(column.is_shown)
    }

    /// Hide `column`, or show it again. The last one with a title stays.
    pub fn toggle(&mut self, columns: &[Column], column: &Column) {
        let is_shown = !self.is_shown(column);
        if !is_shown && !self.can_hide_one(columns) {
            return;
        }

        if is_shown == column.is_shown {
            self.shown.remove(column.id);
        } else {
            self.shown.insert(column.id.to_owned(), is_shown);
        }
        self.revision += 1;
    }

    pub fn can_hide_one(&self, columns: &[Column]) -> bool {
        columns.iter().filter(|column| column.can_be_hidden() && self.is_shown(column)).count() > 1
    }

    /// The places of `columns` in the order they are shown, with those that
    /// are hidden. A column that the program got since the user moved one goes
    /// behind the one it was made to follow.
    pub fn arranged(&self, columns: &[Column]) -> Vec<usize> {
        let place = |id: &String| columns.iter().position(|column| column.can_be_hidden() && column.id == id);
        let mut arranged: Vec<usize> = self.order.iter().filter_map(place).collect();

        for index in 0..columns.len() {
            if !arranged.contains(&index) {
                let before = arranged.iter().position(|&other| other + 1 == index);
                arranged.insert(before.map_or(0, |place| place + 1), index);
            }
        }

        arranged
    }

    /// The places of those of `columns` that are shown, in their order.
    pub fn visible(&self, columns: &[Column]) -> Vec<usize> {
        let mut visible = self.arranged(columns);
        visible.retain(|&index| self.is_shown(&columns[index]));

        visible
    }

    /// Put a column beside another one. The icon of the row stays in front.
    pub fn move_column(&mut self, columns: &[Column], moved: usize, target: Beside) {
        let (Beside::Before(other) | Beside::After(other)) = target;
        if moved == other || !columns[moved].can_be_hidden() {
            return;
        }

        let before = self.arranged(columns);
        let mut arranged = before.clone();
        arranged.retain(|&index| index != moved);
        let Some(place) = arranged.iter().position(|&index| index == other) else { return };
        arranged.insert(if matches!(target, Beside::After(_)) { place + 1 } else { place }, moved);
        arranged.sort_by_key(|&index| columns[index].can_be_hidden());

        if arranged == before {
            return;
        }

        let is_as_made = arranged.is_sorted();
        let ids = arranged.into_iter().map(|index| columns[index]).filter(Column::can_be_hidden);
        self.order = if is_as_made { Vec::new() } else { ids.map(|column| column.id.to_owned()).collect() };
        self.revision += 1;
    }

    pub fn width(&self, column: &Column) -> f32 {
        self.widths.get(column.id).copied().unwrap_or(column.width).max(MIN_WIDTH)
    }

    pub fn set_width(&mut self, column: &Column, width: f32) {
        self.widths.insert(column.id.to_owned(), width);
        self.revision += 1;
    }

    /// Remember the `widths` that the `visible` columns were drawn with.
    ///
    /// One that differs was dragged. The last column only takes the room that
    /// is left, which is nobody's choice.
    pub fn follow_widths(&mut self, columns: &[Column], visible: &[usize], widths: &[f32]) {
        for (&index, &width) in visible.iter().zip(widths).take(visible.len().saturating_sub(1)) {
            let column = &columns[index];
            if (width - self.width(column)).abs() > 0.5 {
                self.set_width(column, width);
            }
        }
    }

    /// Make `column` as wide as its widest text.
    pub fn fit(&mut self, column: &Column, text_width: f32) {
        self.set_width(column, text_width.ceil().clamp(MIN_WIDTH, MAX_FITTED_WIDTH));
    }

    pub fn reset_width(&mut self, column: &Column) {
        self.widths.remove(column.id);
        self.revision += 1;
    }

    /// Forget all but the count, or a pane could take the change for one it
    /// has seen.
    pub fn reset(&mut self) {
        *self = Self { revision: self.revision + 1, ..Self::default() };
    }
}

/// Which choices a grid is drawn with. Its hash tells one that is laid out
/// anew from the one before, for the ID of the grid.
#[derive(Debug, Clone, Copy, Default)]
pub struct GridRevision {
    /// The revision that is drawn, and the one the grid was last laid out anew
    /// for. They part when the user drags a column here, since a grid laid out
    /// anew would end the drag.
    followed: u64,
    laid_out: u64,
}

impl GridRevision {
    /// Take over what was chosen since, here or in another pane. Returns
    /// whether the grid is laid out anew for it.
    pub fn follow(&mut self, choices: &ColumnChoices) -> bool {
        let is_new = choices.revision() != self.followed;
        if is_new {
            self.followed = choices.revision();
            self.laid_out = self.followed;
        }

        is_new
    }

    /// The grid already shows what was dragged in it. The panes with the same
    /// columns follow in the next frame.
    pub fn was_drawn(&mut self, choices: &ColumnChoices) {
        self.followed = choices.revision();
    }
}

impl Hash for GridRevision {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.laid_out.hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COLUMNS: [Column; 3] =
        [Column::of_icons(), Column::new("address", "Address", 80.0), Column::new("name", "Name", 120.0)];

    #[test]
    fn the_icon_and_the_last_column_with_a_title_stay() {
        let mut choices = ColumnChoices::default();
        for column in &COLUMNS {
            choices.toggle(&COLUMNS, column);
        }

        assert_eq!(COLUMNS.map(|column| choices.is_shown(&column)), [true, false, true]);
    }

    #[test]
    fn a_column_on_demand_is_hidden_until_it_is_chosen() {
        let comment = Column::new("comment", "Comment", 100.0).on_demand();
        let columns = [COLUMNS[1], comment];
        let mut choices = ColumnChoices::default();
        assert!(!choices.is_shown(&comment));

        choices.toggle(&columns, &comment);
        assert!(choices.is_shown(&comment));

        choices.toggle(&columns, &comment);
        assert!(!choices.is_shown(&comment) && choices.is_default());
    }

    #[test]
    fn a_moved_column_stays_beside_the_other_and_the_icon_in_front() {
        let columns = [COLUMNS[0], COLUMNS[1], COLUMNS[2], Column::new("room", "Room", 80.0)];
        let mut choices = ColumnChoices::default();

        choices.move_column(&columns, 3, Beside::Before(1));
        assert_eq!(choices.arranged(&columns), [0, 3, 1, 2]);

        choices.move_column(&columns, 2, Beside::Before(0));
        assert_eq!(choices.arranged(&columns), [0, 2, 3, 1]);

        // Where it is already is no change, and as it was made is no choice.
        let revision = choices.revision();
        choices.move_column(&columns, 2, Beside::Before(3));
        assert_eq!(choices.revision(), revision);
        choices.move_column(&columns, 1, Beside::Before(2));
        choices.move_column(&columns, 3, Beside::After(2));
        assert!(choices.is_default());
    }

    #[test]
    fn a_column_made_later_goes_behind_the_one_it_was_made_to_follow() {
        let mut choices = ColumnChoices::default();
        choices.move_column(&COLUMNS, 2, Beside::Before(1));

        let room = Column::new("room", "Room", 80.0);
        assert_eq!(choices.arranged(&[COLUMNS[0], COLUMNS[1], room, COLUMNS[2]]), [0, 3, 1, 2]);

        // One that is gone is skipped.
        assert_eq!(choices.arranged(&[COLUMNS[0], COLUMNS[1]]), [0, 1]);
    }

    #[test]
    fn the_default_is_a_change_that_other_panes_notice() {
        let mut choices = ColumnChoices::default();
        choices.set_width(&COLUMNS[2], 300.0);
        let before = choices.revision();

        choices.reset();

        assert!(choices.is_default());
        assert_eq!(choices.width(&COLUMNS[2]), 120.0);
        assert!(choices.revision() > before);
    }
}
