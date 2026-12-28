//! The list of recorded telegrams.
//!
//! Only the rows in sight are taken apart, and anew in every frame. So nothing
//! is kept beside the recording, however long it is.
//!
//! This is no [`Table`](crate::table::Table): that one sorts and filters copies
//! of its rows, all of them each time one is added.

use chrono::{DateTime, Local};
use eframe::egui::{
    Align, EventFilter, Id, Key, Label, Layout, Margin, Modifiers, RichText, Sense, Ui, WidgetInfo, accesskit,
};
use egui_extras::{Column, TableBuilder};
use zweidraehte_dissect::{Destination, Opening, Severity, Value};
use zweidraehte_editor::error_message;
use zweidraehte_editor::monitor::{Entry, Event, Openings, Recording};

use super::names::Names;
use crate::icons;
use crate::language::texts;
use crate::theme::{Palette, strong};

const ROW_HEIGHT: f32 = 22.0;
/// How far from the end the list still counts as being there.
const NEAR_END: f32 = 1.0;

#[derive(Default)]
pub struct List {
    /// The number of the entry in the recording, which stays the same when
    /// others are dropped.
    selected: Option<u64>,
    reveal: bool,
    /// Whether the list was drawn with entries before. It starts at its end,
    /// also where there is a long recording already.
    has_started: bool,
    scroll: Scroll,
}

/// Where the list was scrolled to in the last frame.
struct Scroll {
    offset: f32,
    is_at_end: bool,
    /// How many entries the recording had dropped by then.
    dropped: u64,
}

impl Default for Scroll {
    fn default() -> Self {
        Self { offset: 0.0, is_at_end: true, dropped: 0 }
    }
}

/// What a row says.
struct Row {
    cells: [String; 6],
    /// How bad what it tells is; `None` for an ordinary telegram.
    severity: Option<Severity>,
}

impl List {
    /// Draw the entries of `recording`, and return the number of the one that
    /// was just selected.
    ///
    /// The list follows its end until it is scrolled up, and again once it is
    /// scrolled down to the end.
    pub fn show(&mut self, ui: &mut Ui, recording: &Recording, openings: &Openings, names: &Names) -> Option<u64> {
        if recording.is_empty() {
            ui.centered_and_justified(|ui| ui.weak(texts().monitor_empty));
            return None;
        }

        let focus = ui.scope_id().with("telegrams");
        let from_keys = self.handle_keys(ui, focus, recording);

        let mut table = TableBuilder::new(ui)
            .id_salt("telegrams")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            // Nothing above and below, so that a row is as high as it says.
            .cell_margin(Margin::symmetric(4, 0))
            .auto_shrink(false)
            .stick_to_bottom(true)
            .animate_scrolling(false)
            .cell_layout(Layout::left_to_right(Align::Center));
        for width in [70.0, 100.0, 200.0, 220.0, 210.0] {
            table = table.column(Column::initial(width).at_least(30.0).clip(true));
        }
        table = table.column(Column::remainder().at_least(80.0).clip(true));

        if std::mem::take(&mut self.reveal)
            && let Some(index) = self.selected.and_then(|number| index_of(recording, number))
        {
            table = table.scroll_to_row(index, None);
        } else if !std::mem::replace(&mut self.has_started, true) {
            table = table.scroll_to_row(recording.len() - 1, Some(Align::BOTTOM));
        } else if let Some(offset) = self.scroll.offset_after(recording.dropped()) {
            table = table.vertical_scroll_offset(offset);
        }

        let mut clicked = None;
        let table = table.header(ROW_HEIGHT, |mut header| {
            for title in [
                texts().monitor_number,
                texts().monitor_time,
                texts().monitor_source,
                texts().monitor_destination,
                texts().monitor_service,
                texts().monitor_value,
            ] {
                header.col(|ui| {
                    ui.add(Label::new(strong(title)).truncate());
                });
            }
        });

        let shown = table.body(|mut body| {
            let palette = Palette::from_ui(body.ui_mut());

            body.rows(ROW_HEIGHT, recording.len(), |mut drawn| {
                let index = drawn.index();
                let number = recording.dropped() + index as u64;
                let entry = recording.get(index).expect("the table has a row for each entry");
                let row = describe(number, entry, openings.get(number), names);
                let is_selected = self.selected == Some(number);
                drawn.set_selected(is_selected);

                let colour = match row.severity {
                    Some(Severity::Error) => palette.error,
                    Some(Severity::Warning) => palette.warning,
                    _ => palette.text,
                };
                for cell in &row.cells {
                    drawn.col(|ui| {
                        ui.add(Label::new(RichText::new(cell).color(colour)).truncate());
                    });
                }

                let response = drawn.response();
                response.widget_info(|| {
                    let texts: Vec<&str> =
                        row.cells.iter().map(String::as_str).filter(|text| !text.is_empty()).collect();

                    WidgetInfo::selected(accesskit::Role::Row, true, is_selected, texts.join(" "))
                });
                if response.clicked() {
                    clicked = Some(number);
                }
            });
        });

        self.scroll = Scroll {
            offset: shown.state.clamped_offset().y,
            is_at_end: shown.state.clamped_offset().y + shown.inner_rect.height() >= shown.content_size.y - NEAR_END,
            dropped: recording.dropped(),
        };

        if clicked.is_some() {
            self.selected = clicked;
            ui.memory_mut(|memory| memory.request_focus(focus));
        }

        clicked.or(from_keys)
    }

    /// The arrow keys go on from the row that is selected; Home and End go to
    /// the first and the last one.
    fn handle_keys(&mut self, ui: &mut Ui, focus: Id, recording: &Recording) -> Option<u64> {
        ui.interact(ui.max_rect(), focus, Sense::focusable_noninteractive());

        if !ui.memory(|memory| memory.has_focus(focus)) {
            return None;
        }

        // Otherwise egui takes the arrow keys to move the focus itself.
        let arrows = EventFilter { vertical_arrows: true, ..EventFilter::default() };
        ui.memory_mut(|memory| memory.set_focus_lock_filter(focus, arrows));

        let pressed = |key| ui.input(|input| input.modifiers.matches_exact(Modifiers::NONE) && input.key_pressed(key));
        let first = recording.dropped();
        let last = first + recording.len() as u64 - 1;
        // One that is gone by now was before the first.
        let current = self.selected?.max(first);

        let number = if pressed(Key::ArrowDown) {
            (current + 1).min(last)
        } else if pressed(Key::ArrowUp) {
            current.saturating_sub(1).max(first)
        } else if pressed(Key::Home) {
            first
        } else if pressed(Key::End) {
            last
        } else {
            return None;
        };

        self.selected = Some(number);
        self.reveal = true;
        Some(number)
    }
}

impl Scroll {
    /// Where to scroll to, so that the rows in sight stay where they are
    /// although others in front of them were dropped. `None` where there is
    /// nothing to do.
    fn offset_after(&self, dropped: u64) -> Option<f32> {
        let gone = dropped.saturating_sub(self.dropped);

        (gone > 0 && !self.is_at_end).then(|| (self.offset - gone as f32 * ROW_HEIGHT).max(0.0))
    }
}

fn index_of(recording: &Recording, number: u64) -> Option<usize> {
    usize::try_from(number.checked_sub(recording.dropped())?).ok()
}

/// The cells of entry `number`: number, time, source, destination, service and
/// value.
fn describe(number: u64, entry: &Entry, opening: Option<&Opening>, names: &Names) -> Row {
    let number = (number + 1).to_string();
    let time = DateTime::<Local>::from(entry.time).format("%H:%M:%S%.3f").to_string();
    let nobody = || (String::new(), String::new());

    let ((source, destination), service, value, severity) = match &entry.event {
        Event::Frame(telegram) => {
            let dissection = names.dissect(telegram, opening);
            let summary = dissection.summary;
            let source = summary.source.map(|address| names.individual(address)).unwrap_or_default();
            let destination =
                summary.destination.map(|destination| describe_destination(destination, names)).unwrap_or_default();

            // What is wrong with a telegram matters more than its value, which
            // then may be wrong as well.
            let worst = dissection.findings.iter().max_by_key(|finding| finding.kind.severity());
            let worst = worst.filter(|finding| finding.kind.severity() > Severity::Note);
            let value = match worst {
                Some(finding) => (texts().finding)(&finding.kind),
                None => summary.value_text.or(summary.value.as_ref().map(describe_value)).unwrap_or_default(),
            };

            // Otherwise one that was decrypted would look like any other.
            let service = match summary.is_secured {
                true => format!("{} {}", icons::SECURITY, summary.service),
                false => summary.service.into_owned(),
            };

            ((source, destination), service, value, worst.map(|finding| finding.kind.severity()))
        }
        Event::Connected(source) => (nobody(), texts().monitor_connected.to_owned(), source.interface.clone(), None),
        Event::FramesLost(count) => {
            let count = count.map(texts().monitor_lost_count).unwrap_or_default();

            (nobody(), texts().monitor_lost.to_owned(), count, Some(Severity::Error))
        }
        Event::Disconnected(error) => {
            (nobody(), texts().monitor_disconnected.to_owned(), error_message(&**error), Some(Severity::Error))
        }
        // One that was added since is at least not hidden.
        other => (nobody(), format!("{other:?}"), String::new(), None),
    };

    Row { cells: [number, time, source, destination, service, value], severity }
}

fn describe_destination(destination: Destination, names: &Names) -> String {
    match destination {
        Destination::Individual(address) => names.individual(address),
        Destination::Group(address) => names.group(address),
        Destination::Broadcast => texts().monitor_broadcast.to_owned(),
        Destination::SystemBroadcast => texts().monitor_system_broadcast.to_owned(),
        Destination::PollGroup(group) => (texts().monitor_poll_group)(group),
        Destination::Zone(zone) => (texts().monitor_zone)(zone),
        _ => String::new(),
    }
}

/// The octets of a value. What they mean takes a datapoint type.
fn describe_value(value: &Value) -> String {
    match value {
        Value::Short(value) => format!("{value:02X}"),
        Value::Octets(octets) => octets.iter().map(|octet| format!("{octet:02X}")).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    }
}
