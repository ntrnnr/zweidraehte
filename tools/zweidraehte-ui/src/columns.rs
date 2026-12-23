//! The columns of a table, and what the user did to them: hid some, and made
//! others wider.
//!
//! That is kept by the ID of the table, so the list of devices looks the same
//! in every pane and project, and after a restart.

use std::collections::BTreeMap;

use eframe::egui::{Id, Ui};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy)]
pub struct Column {
    /// What the column is remembered by, in whatever language.
    pub id: &'static str,
    /// Empty for the icon of the row, which is part of the row more than a
    /// column, and stays where it is.
    pub title: &'static str,
    /// Stands in the header where the title has no room.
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

/// What the user changed about the columns of a table. Those not mentioned
/// are as the program made them, new ones included.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ColumnChoices {
    /// The columns that are shown or hidden other than they were made.
    shown: BTreeMap<String, bool>,
    widths: BTreeMap<String, f32>,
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
        self.shown.is_empty() && self.widths.is_empty()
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

    pub fn width(&self, column: &Column) -> f32 {
        self.widths.get(column.id).copied().unwrap_or(column.width).max(MIN_WIDTH)
    }

    pub fn set_width(&mut self, column: &Column, width: f32) {
        self.widths.insert(column.id.to_owned(), width);
        self.revision += 1;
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
