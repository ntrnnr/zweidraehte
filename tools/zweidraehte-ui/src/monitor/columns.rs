//! What the columns of the list of telegrams say.
//!
//! Those that few people need are hidden until they are chosen in the menu of
//! the header. They are for comparing telegrams with each other: what a single
//! one has in these fields is seen below the list.

use zweidraehte_dissect::{Dissection, Field, FieldKey};
use zweidraehte_editor::monitor::{Entry, Openings};

use super::fields::frame_octets;
use super::filter::Rows;
use super::list::{Line, dissect, entry_of, time_of};
use super::names::Names;
use crate::columns::Column;
use crate::icons;
use crate::language::texts;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListColumn {
    Number,
    Time,
    Source,
    Destination,
    Service,
    Priority,
    HopCount,
    Repeated,
    Transport,
    SecureSequence,
    Length,
    Value,
    Octets,
}

/// An entry of the recording, taken apart for its row.
pub struct RowContents<'a> {
    pub number: u64,
    pub line: Line,
    entry: &'a Entry,
    /// `None` for what is no telegram.
    dissection: Option<Dissection>,
    names: &'a Names,
    has_date: bool,
}

impl<'a> RowContents<'a> {
    /// The contents of row `index` of `rows`.
    pub fn new(rows: &Rows<'a>, index: usize, openings: &Openings, names: &'a Names, has_date: bool) -> Self {
        let number = rows.number(index);
        let entry = entry_of(rows.recording, number).expect("a dropped entry has no row");
        let dissection = dissect(entry, openings.get(number), names);

        Self { number, line: Line::of(entry, dissection.as_ref()), entry, dissection, names, has_date }
    }

    /// The outermost field that is called `key` in an expression.
    fn field(&self, key: &str) -> Option<&Field> {
        let key = FieldKey::find(key);

        self.dissection.as_ref()?.fields().find(|field| Some(field.key) == key)
    }

    fn field_text(&self, key: &str) -> String {
        self.field(key).map(|field| field.shown_value().to_string()).unwrap_or_default()
    }
}

impl ListColumn {
    /// In the order they are shown until the user moves one.
    pub const ALL: [Self; 13] = [
        Self::Number,
        Self::Time,
        Self::Source,
        Self::Destination,
        Self::Service,
        Self::Priority,
        Self::HopCount,
        Self::Repeated,
        Self::Transport,
        Self::SecureSequence,
        Self::Length,
        Self::Value,
        Self::Octets,
    ];

    /// The column before the user changes it. The times need more room where
    /// they have a date.
    pub fn as_made(self, has_dates: bool) -> Column {
        let texts = texts();

        match self {
            Self::Number => Column::new("number", texts.monitor_number, 70.0),
            Self::Time => Column::new("time", texts.monitor_time, if has_dates { 175.0 } else { 100.0 }),
            Self::Source => Column::new("source", texts.monitor_source, 200.0),
            Self::Destination => Column::new("destination", texts.monitor_destination, 220.0),
            Self::Service => Column::new("service", texts.monitor_service, 210.0),
            Self::Priority => Column::new("priority", texts.monitor_priority, 80.0).on_demand(),
            Self::HopCount => Column::new("hop count", texts.monitor_hop_count, 85.0).on_demand(),
            Self::Repeated => Column::new("repeated", texts.monitor_repeated, 85.0).on_demand(),
            Self::Transport => Column::new("transport", texts.monitor_transport, 170.0).on_demand(),
            Self::SecureSequence => Column::new("secure sequence", texts.monitor_secure_sequence, 180.0).on_demand(),
            Self::Length => Column::new("length", texts.monitor_length, 65.0).on_demand(),
            Self::Value => Column::new("value", texts.monitor_value, 160.0),
            Self::Octets => Column::new("octets", texts.monitor_octets, 320.0).on_demand(),
        }
    }

    /// Empty where a frame has no such field, such as an acknowledgement.
    pub fn text(self, row: &RowContents<'_>) -> String {
        let line = &row.line;

        match self {
            Self::Number => (row.number + 1).to_string(),
            Self::Time => time_of(row.entry, row.has_date),
            Self::Source => line.source_text(row.names),
            Self::Destination => line.destination_text(row.names),
            Self::Service => {
                // Otherwise one that was decrypted would look like any other.
                // The same for what this program has to do with itself.
                let marks = [(line.is_own, icons::PROGRAM_DEVICE), (line.is_secured, icons::SECURITY)];
                let marks = marks.into_iter().filter(|(is_shown, _)| *is_shown).map(|(_, icon)| icon);

                marks.chain([&*line.service]).collect::<Vec<_>>().join(" ")
            }
            Self::Priority => {
                let priority = row.dissection.as_ref().and_then(|dissection| dissection.summary.priority);

                priority.map(|priority| priority.to_string()).unwrap_or_default()
            }
            Self::HopCount => row.field_text("ldata.hop_count"),
            Self::Repeated => {
                let is_repeated = row.dissection.as_ref().is_some_and(|dissection| dissection.summary.is_repeated);

                if is_repeated { texts().monitor_is_repeated.to_owned() } else { String::new() }
            }
            Self::Transport => {
                let texts = [row.field_text("tpci"), row.field_text("tpci.sequence")];

                texts.into_iter().filter(|text| !text.is_empty()).collect::<Vec<_>>().join(" ")
            }
            Self::SecureSequence => row.field_text("secure.sequence"),
            // As the frame says it, and as a filter compares it. How many
            // octets were received depends on what the interface puts in front.
            Self::Length => row.field_text("ldata.length"),
            Self::Value => line.value.clone(),
            Self::Octets => row.dissection.as_ref().map(frame_octets).unwrap_or_default(),
        }
    }
}
