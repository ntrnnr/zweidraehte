//! Which entries of the recording a list shows.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use eframe::egui::{Button, RichText, TextEdit, Ui};
use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::Destination;
use zweidraehte_editor::monitor::Recording;

use super::Monitor;
use super::list::Line;
use super::names::Names;
use crate::icons;
use crate::language::texts;
use crate::theme::Palette;

const FIELD_WIDTH: f32 = 160.0;

/// How long going through the recording may hold up a frame of the window. A
/// long one takes several, and the list fills up meanwhile.
const LIMIT: Duration = Duration::from_millis(5);

/// What a telegram has to be about. An address in the words would also find
/// `1.1.50` with `1.1.5`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// It is from or to this device.
    Device(IndividualAddress),
    Group(GroupAddress),
    Service(String),
}

/// The entries with all words that were typed, of the telegrams that meet all
/// conditions.
///
/// Their numbers are kept, as the recording is too long to be taken apart in
/// every frame.
#[derive(Default)]
pub struct Filter {
    words: String,
    conditions: Vec<Condition>,

    /// The numbers of the entries that pass, in their order.
    passed: VecDeque<u64>,
    /// How many of them the recording has dropped since.
    dropped: u64,
    /// The first entry that is still to be looked at.
    next: u64,
    basis: Basis,
}

/// What the entries were looked at with. All of them have their turn again
/// when it differs.
#[derive(Default, PartialEq, Eq)]
struct Basis {
    clears: u64,
    names: u64,
    keys: u64,
}

/// The rows of a list: the whole recording, or what passes a filter.
pub struct Rows<'a> {
    pub recording: &'a Recording,
    /// `None` without a filter.
    filter: Option<&'a Filter>,
}

impl Condition {
    fn is_met(&self, line: &Line) -> bool {
        match self {
            Self::Device(address) => {
                line.source == Some(*address) || line.destination == Some(Destination::Individual(*address))
            }
            Self::Group(address) => line.destination == Some(Destination::Group(*address)),
            Self::Service(service) => line.service == *service,
        }
    }

    pub fn label(&self, names: &Names) -> String {
        match self {
            Self::Device(address) => names.individual(*address),
            Self::Group(address) => names.group(*address),
            Self::Service(service) => service.clone(),
        }
    }
}

impl Filter {
    fn is_active(&self) -> bool {
        !self.conditions.is_empty() || !self.words.trim().is_empty()
    }

    /// Show only what also meets `condition`.
    pub fn add(&mut self, condition: Condition) {
        // No telegram has two services.
        if matches!(condition, Condition::Service(_)) {
            self.conditions.retain(|other| !matches!(other, Condition::Service(_)));
        }
        if !self.conditions.contains(&condition) {
            self.conditions.push(condition);
        }
        self.restart();
    }

    fn restart(&mut self) {
        self.passed.clear();
        self.dropped = 0;
        self.next = 0;
    }

    /// Look at what `monitor` has recorded since. Returns whether that is done.
    pub fn follow(&mut self, monitor: &Monitor) -> bool {
        let basis = Basis { clears: monitor.clears, names: monitor.names.revision(), keys: monitor.keys.revision() };
        if basis != self.basis {
            self.basis = basis;
            self.restart();
        }
        if !self.is_active() {
            return true;
        }

        let recording = monitor.capture.recording();
        while self.passed.front().is_some_and(|number| *number < recording.dropped()) {
            self.passed.pop_front();
            self.dropped += 1;
        }
        self.next = self.next.max(recording.dropped());

        let words = self.words.to_lowercase();
        let words: Vec<&str> = words.split_whitespace().collect();
        let start = Instant::now();

        // One that is still to be decrypted may turn out to be something else.
        while monitor.openings.has_reached(self.next) {
            let index = (self.next - recording.dropped()) as usize;
            let Some(entry) = recording.get(index) else { return true };
            let line = Line::new(entry, monitor.openings.get(self.next), &monitor.names);

            if self.conditions.iter().all(|condition| condition.is_met(&line)) && line.has_all(&words, &monitor.names) {
                self.passed.push_back(self.next);
            }
            self.next += 1;

            if start.elapsed() >= LIMIT {
                return false;
            }
        }

        true
    }

    /// The field for the words, and each condition with a button to remove it.
    /// Returns whether other entries are to be shown.
    pub fn show(&mut self, ui: &mut Ui, recorded: usize, names: &Names) -> bool {
        let palette = Palette::from_ui(ui);

        let hint = format!("{} {}", icons::SEARCH, texts().filter);
        let field = TextEdit::singleline(&mut self.words).id_salt("filter").hint_text(hint);
        let field = ui.add(field.desired_width(FIELD_WIDTH));
        ui.ctx().accesskit_node_builder(field.id, |node| node.set_label(texts().filter));
        let mut is_changed = field.changed();

        let mut removed = None;
        for (index, condition) in self.conditions.iter().enumerate() {
            let label = Button::new(format!("{}  {}", condition.label(names), icons::CLOSE)).selected(true);
            if ui.add(label).on_hover_text(texts().monitor_no_longer_only).clicked() {
                removed = Some(index);
            }
        }
        if let Some(index) = removed {
            self.conditions.remove(index);
            is_changed = true;
        }

        if self.is_active() {
            if ui.button(icons::CLOSE).on_hover_text(texts().monitor_clear_filter).clicked() {
                self.words.clear();
                self.conditions.clear();
                is_changed = true;
            }
            let shown = (texts().shown_of_all)(self.passed.len(), recorded);
            ui.label(RichText::new(shown).small().color(palette.text_weak));
        }

        if is_changed {
            self.restart();
            ui.ctx().request_repaint();
        }

        is_changed
    }

    pub fn rows<'a>(&'a self, recording: &'a Recording) -> Rows<'a> {
        Rows { recording, filter: self.is_active().then_some(self) }
    }
}

impl Rows<'_> {
    pub fn len(&self) -> usize {
        self.filter.map_or(self.recording.len(), |filter| filter.passed.len())
    }

    /// How many rows are gone from the front.
    pub fn dropped(&self) -> u64 {
        self.filter.map_or(self.recording.dropped(), |filter| filter.dropped)
    }

    /// The number of the entry in a row.
    pub fn number(&self, row: usize) -> u64 {
        match self.filter {
            Some(filter) => filter.passed[row],
            None => self.recording.dropped() + row as u64,
        }
    }

    /// The row of entry `number`, or else that of the next one there is, which
    /// is one after the last if there is none.
    pub fn find(&self, number: u64) -> Result<usize, usize> {
        match self.filter {
            Some(filter) => filter.passed.binary_search(&number),
            None => match number.checked_sub(self.recording.dropped()) {
                Some(row) if row < self.len() as u64 => Ok(row as usize),
                Some(_) => Err(self.len()),
                None => Err(0),
            },
        }
    }
}
