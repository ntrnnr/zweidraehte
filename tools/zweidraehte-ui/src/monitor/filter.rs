//! Which entries of the recording a list shows.

use std::cell::OnceCell;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use eframe::egui::{Button, Label, RichText, TextEdit, Ui};
use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::{Destination, Expression, ExpressionError, ExpressionErrorKind};
use zweidraehte_editor::monitor::Recording;

use super::Monitor;
use super::list::{Line, dissect};
use super::names::Names;
use super::suggestions::{Known, Suggestions};
use crate::icons;
use crate::language::texts;
use crate::theme::Palette;

const FIELD_WIDTH: f32 = 240.0;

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
    /// It is from an operation of this program, or not.
    Own(bool),
}

/// The entries that meet what was typed and all conditions.
///
/// Their numbers are kept, as the recording is too long to be taken apart in
/// every frame.
#[derive(Default)]
pub struct Filter {
    /// What was typed.
    text: String,
    /// What it means, or meant when it was last understood: half of an
    /// expression is no reason to show everything.
    expression: Option<Expression>,
    error: Option<ExpressionError>,
    suggestions: Suggestions,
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
            Self::Own(is_own) => line.is_own == *is_own,
        }
    }

    pub fn label(&self, names: &Names) -> String {
        match self {
            Self::Device(address) => names.individual(*address),
            Self::Group(address) => names.group(*address),
            Self::Service(service) => service.clone(),
            Self::Own(true) => texts().monitor_only_own.to_owned(),
            Self::Own(false) => texts().monitor_without_own.to_owned(),
        }
    }
}

impl Filter {
    fn is_active(&self) -> bool {
        !self.conditions.is_empty() || self.expression.is_some()
    }

    /// Show only what also meets `condition`.
    pub fn add(&mut self, condition: Condition) {
        // No telegram has two services, or is ours and is not.
        self.conditions.retain(|other| {
            !matches!(
                (&condition, other),
                (Condition::Service(_), Condition::Service(_)) | (Condition::Own(_), Condition::Own(_))
            )
        });
        if !self.conditions.contains(&condition) {
            self.conditions.push(condition);
        }
        self.restart();
    }

    /// Show only what also meets `expression`. It is added to the text, where
    /// it can be read and changed.
    pub fn narrow(&mut self, expression: &str) {
        self.text = match &self.expression {
            // What is not understood cannot be added to.
            Some(before) if self.error.is_none() => {
                let text = self.text.trim();
                let text = if before.is_alternative() { format!("({text})") } else { text.to_owned() };

                format!("{text} and {expression}")
            }
            _ => expression.to_owned(),
        };
        self.understand();
        self.restart();
    }

    fn understand(&mut self) {
        self.error = None;
        if self.text.trim().is_empty() {
            self.expression = None;
            return;
        }

        match self.text.parse() {
            Ok(expression) => self.expression = Some(expression),
            Err(error) => self.error = Some(error),
        }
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

        let start = Instant::now();

        // One that is still to be decrypted may turn out to be something else.
        while monitor.openings.has_reached(self.next) {
            let index = (self.next - recording.dropped()) as usize;
            let Some(entry) = recording.get(index) else { return true };
            let dissection = dissect(entry, monitor.openings.get(self.next), &monitor.names);
            let line = Line::of(entry, dissection.as_ref());
            // An expression may have no words at all. The number and the time
            // of an entry do not count: they have about any number in them.
            let columns = OnceCell::new();
            let has_word = |word: &str| {
                let columns: &[String; 4] = columns.get_or_init(|| line.columns(&monitor.names));

                columns.iter().any(|column| column.contains(word))
            };
            let is_met = |expression: &Expression| expression.is_met(dissection.as_ref(), &has_word);

            if self.conditions.iter().all(|condition| condition.is_met(&line))
                && self.expression.as_ref().is_none_or(is_met)
            {
                self.passed.push_back(self.next);
            }
            self.next += 1;

            if start.elapsed() >= LIMIT {
                return false;
            }
        }

        true
    }

    /// The field for the text, and each condition with a button to remove it.
    /// Returns whether other entries are to be shown.
    pub fn show(&mut self, ui: &mut Ui, known: &Known<'_>) -> bool {
        let palette = Palette::from_ui(ui);
        let id = ui.scope_id().with("filter");
        let is_completed = self.suggestions.handle_keys(ui, id, &mut self.text);

        let hint = format!("{} {}", icons::SEARCH, texts().filter);
        let is_typing = ui.memory(|memory| memory.has_focus(id));
        // Somebody who is still typing knows that something is missing.
        let error = self.error.as_ref().map(|error| &error.kind);
        let error = error.filter(|error| !(is_typing && **error == ExpressionErrorKind::Incomplete)).cloned();

        let colour = error.as_ref().map(|_| palette.error);
        let field = TextEdit::singleline(&mut self.text).id(id).hint_text(hint).text_color_opt(colour);
        let mut field = ui.add(field.desired_width(FIELD_WIDTH));
        // It would cover the suggestions.
        if !is_typing {
            field = field.on_hover_text(texts().monitor_filter_help);
        }
        ui.ctx().accesskit_node_builder(field.id, |node| node.set_label(texts().filter));
        let is_completed = is_completed | self.suggestions.show(ui, &field, &mut self.text, known);
        let mut is_changed = field.changed() || is_completed;
        if is_changed {
            self.understand();
        }
        if let Some(error) = error {
            ui.label(RichText::new((texts().filter_error)(&error)).small().color(palette.error));
        }

        let mut removed = None;
        for (index, condition) in self.conditions.iter().enumerate() {
            let label = Button::new(format!("{}  {}", condition.label(known.names), icons::CLOSE)).selected(true);
            if ui.add(label).on_hover_text(texts().monitor_no_longer_only).clicked() {
                removed = Some(index);
            }
        }
        if let Some(index) = removed {
            self.conditions.remove(index);
            is_changed = true;
        }

        let can_clear = self.is_active() || self.error.is_some();
        if can_clear && ui.button(icons::CLOSE).on_hover_text(texts().monitor_clear_filter).clicked() {
            self.text.clear();
            self.understand();
            self.conditions.clear();
            is_changed = true;
        }
        if self.is_active() {
            let shown = (texts().shown_of_all)(self.passed.len(), known.recording.len());
            // In a full toolbar the count goes to the next row as a whole
            // instead of breaking between its words.
            ui.add(Label::new(RichText::new(shown).small().color(palette.text_weak)).extend());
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
    pub fn is_filtered(&self) -> bool {
        self.filter.is_some()
    }

    /// A recording of what is shown.
    pub fn to_recording(&self) -> Recording {
        match self.filter {
            Some(filter) => self.recording.only(filter.passed.iter().copied()),
            None => self.recording.clone(),
        }
    }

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
