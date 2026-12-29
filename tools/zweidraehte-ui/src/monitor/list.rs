//! The list of recorded telegrams.
//!
//! Only the rows in sight are taken apart, and anew in every frame. So nothing
//! is kept beside the recording, however long it is.
//!
//! This is no [`Table`](crate::table::Table): that one sorts and filters copies
//! of its rows, all of them each time one is added.

use std::borrow::Cow;
use std::ops::Range;

use chrono::{DateTime, Local, NaiveDate};
use eframe::egui::containers::menu::menu_style;
use eframe::egui::{
    self, Align, Button, EventFilter, Id, Key, Label, Layout, Margin, Modifiers, Popup, PopupAnchor, PopupKind,
    RichText, ScrollArea, Sense, SetOpenCommand, Ui, WidgetInfo, accesskit,
};
use egui_extras::TableBuilder;
use zweidraehte_client::IndividualAddress;
use zweidraehte_dissect::{Destination, Dissection, Opening, Severity};
use zweidraehte_editor::error_message;
use zweidraehte_editor::monitor::{Entry, Event, Openings, Recording};

use super::columns::{ListColumn, RowContents};
use super::composer::Composer;
use super::filter::{Condition, Rows};
use super::names::{Names, octets_of};
use crate::columns::{Column, ColumnChoices, GridRevision};
use crate::header::{HeaderAction, handle_header, show_column_choices, show_header_menu, with_columns};
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::settings::expert_mode;
use crate::theme::{Palette, strong};
use crate::widgets::scroll_while_dragging_column;

const ROW_HEIGHT: f32 = 22.0;
/// What the choices about the columns are kept by.
const TABLE: &str = "telegrams";
/// The services that the form for sending knows.
const GROUP_SERVICES: [&str; 3] = ["A_GroupValue_Read", "A_GroupValue_Response", "A_GroupValue_Write"];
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
    /// Whether the times had their dates in the last frame.
    has_dates: bool,
    grid: GridRevision,
    scroll: Scroll,
    /// The rows that were in sight in the last frame.
    in_sight: Range<usize>,
    /// The column that the menu of the header was opened on.
    menu_column: usize,
    /// The entry that the menu was opened on. The row may be gone from there
    /// while telegrams come in.
    menu: u64,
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

/// What was clicked in the grid.
enum Click {
    Header(HeaderAction),
    /// An entry, by its number.
    Entry(u64),
    /// The other mouse button on an entry.
    EntryMenu(u64),
}

/// What an entry says in one line.
pub struct Line {
    pub source: Option<IndividualAddress>,
    pub destination: Option<Destination>,
    pub service: Cow<'static, str>,
    pub value: String,
    pub is_secured: bool,
    pub is_own: bool,
    /// How bad what it tells is; `None` for an ordinary telegram.
    severity: Option<Severity>,
}

/// What the user wants with an entry, which goes by its number.
pub enum ListAction {
    Select(u64),
    /// Show only what is like this.
    Filter(Condition),
    /// Go to a device or a group address in the project.
    GoTo(Item),
    CopyText(u64),
    CopyOctets(u64),
    /// Fill in the form for sending with what is in this.
    SendAgain(u64),
    /// The same for a telegram of any kind, in the expert mode.
    Edit(u64),
}

impl List {
    /// Go to the end, or to what is selected, as there are other rows.
    pub fn restart(&mut self) {
        self.has_started = false;
        self.reveal = true;
    }

    /// Draw `rows`, and return what the user did with them.
    ///
    /// The list follows its end until it is scrolled up, and again once it is
    /// scrolled down to the end.
    pub fn show(&mut self, ui: &mut Ui, rows: &Rows<'_>, openings: &Openings, names: &Names) -> Option<ListAction> {
        if rows.len() == 0 {
            let is_filtered = !rows.recording.is_empty();
            let note = if is_filtered { texts().no_row_matches } else { texts().monitor_empty };
            ui.centered_and_justified(|ui| ui.weak(note));
            return None;
        }

        let focus = ui.scope_id().with("telegrams");
        let from_keys = self.handle_keys(ui, focus, rows);

        // An old recording has nothing else that says when it was made, and one
        // that goes on over midnight has some times twice.
        let has_dates = is_from_another_day(rows.recording, Local::now().date_naive());
        let mut is_another_table = std::mem::replace(&mut self.has_dates, has_dates) != has_dates;

        let columns = ListColumn::ALL.map(|column| column.as_made(has_dates));
        let mut choices = ColumnChoices::load(ui, TABLE);
        let before = choices.revision();
        is_another_table |= self.grid.follow(&choices);

        let clicked = ScrollArea::horizontal()
            .auto_shrink(false)
            .show(ui, |ui| self.show_grid(ui, rows, openings, names, &columns, &mut choices, is_another_table))
            .inner;

        self.grid.was_drawn(&choices);
        if let Some(Click::Header(HeaderAction::Menu(column))) = clicked {
            self.menu_column = column;
        }
        let opens_menu = matches!(clicked, Some(Click::Header(HeaderAction::Menu(_))));
        show_header_menu(ui, opens_menu, |ui| {
            if ui.button(texts().reset_width).clicked() {
                choices.reset_width(&columns[self.menu_column]);
                ui.close();
            }
            ui.separator();

            // To take all entries apart for this could take long, so the
            // columns are only made to fit what is in sight.
            show_column_choices(ui, &mut choices, &columns, |column| {
                self.in_sight.clone().filter(|&index| index < rows.len()).map(move |index| {
                    let row = RowContents::new(rows, index, openings, names, has_dates);

                    Cow::Owned(ListColumn::ALL[column].text(&row))
                })
            });
        });
        // A click has nothing to sort by: the entries stay in their order.
        if let Some(Click::Header(HeaderAction::Drop(column, target))) = clicked {
            choices.move_column(&columns, column, target);
        }

        if choices.revision() != before {
            choices.store(ui, TABLE);
            ui.ctx().request_repaint();
        }

        let (clicked, opens_menu) = match clicked {
            Some(Click::Entry(number)) => (Some(number), false),
            Some(Click::EntryMenu(number)) => (Some(number), true),
            Some(Click::Header(_)) | None => (None, false),
        };
        if let Some(number) = clicked {
            self.selected = clicked;
            if opens_menu {
                self.menu = number;
            }
            ui.memory_mut(|memory| memory.request_focus(focus));
        }
        let from_menu = self.show_menu(ui, opens_menu, rows.recording, openings, names);

        clicked.map(ListAction::Select).or(from_menu).or(from_keys)
    }

    #[expect(clippy::too_many_arguments, reason = "it is a part of `show`")]
    fn show_grid(
        &mut self,
        ui: &mut Ui,
        rows: &Rows<'_>,
        openings: &Openings,
        names: &Names,
        columns: &[Column],
        choices: &mut ColumnChoices,
        is_another_table: bool,
    ) -> Option<Click> {
        let has_dates = self.has_dates;
        let visible = choices.visible(columns);

        scroll_while_dragging_column(ui);

        let table = TableBuilder::new(ui)
            .id_salt((TABLE, has_dates, self.grid))
            .striped(true)
            .resizable(true)
            .sense(Sense::click_and_drag())
            // Nothing above and below, so that a row is as high as it says.
            .cell_margin(Margin::symmetric(4, 0))
            .auto_shrink(false)
            .stick_to_bottom(true)
            .animate_scrolling(false)
            .cell_layout(Layout::left_to_right(Align::Center));
        let mut table = with_columns(table, choices, columns, &visible);

        if std::mem::take(&mut self.reveal)
            && let Some(index) = self.selected.and_then(|number| rows.find(number).ok())
        {
            self.has_started = true;
            table = table.scroll_to_row(index, None);
        } else if !std::mem::replace(&mut self.has_started, true) {
            table = table.scroll_to_row(rows.len() - 1, Some(Align::BOTTOM));
        } else if let Some(offset) = self.scroll.offset_after(rows.dropped()) {
            table = table.vertical_scroll_offset(offset);
        } else if is_another_table {
            // It does not know yet where the one before was scrolled to.
            table = if self.scroll.is_at_end {
                table.scroll_to_row(rows.len() - 1, Some(Align::BOTTOM))
            } else {
                table.vertical_scroll_offset(self.scroll.offset)
            };
        }

        let mut clicked = None;
        let mut in_sight: Option<Range<usize>> = None;
        let table = table.header(ROW_HEIGHT, |mut header| {
            for &index in &visible {
                let column = &columns[index];
                let (_, response) = header.col(|ui| {
                    ui.add(Label::new(strong(column.title)).truncate());
                });
                response.widget_info(|| WidgetInfo::labeled(accesskit::Role::ColumnHeader, true, column.title));

                if let Some(action) = handle_header(&response, TABLE, index, column) {
                    clicked = Some(Click::Header(action));
                }
            }
        });

        let shown = table.body(|mut body| {
            let palette = Palette::from_ui(body.ui_mut());
            choices.follow_widths(columns, &visible, body.widths());

            body.rows(ROW_HEIGHT, rows.len(), |mut drawn| {
                let index = drawn.index();
                in_sight = Some(in_sight.as_ref().map_or(index, |rows| rows.start)..index + 1);

                let row = RowContents::new(rows, index, openings, names, has_dates);
                let number = row.number;
                let is_selected = self.selected == Some(number);
                drawn.set_selected(is_selected);

                let colour = match row.line.severity {
                    Some(Severity::Error) => palette.error,
                    Some(Severity::Warning) => palette.warning,
                    _ => palette.text,
                };
                let cells: Vec<String> = visible.iter().map(|&column| ListColumn::ALL[column].text(&row)).collect();
                for cell in &cells {
                    drawn.col(|ui| {
                        ui.add(Label::new(RichText::new(cell).color(colour)).truncate());
                    });
                }

                let response = drawn.response();
                response.widget_info(|| {
                    let texts: Vec<&str> = cells.iter().map(String::as_str).filter(|text| !text.is_empty()).collect();

                    WidgetInfo::selected(accesskit::Role::Row, true, is_selected, texts.join(" "))
                });
                if response.clicked() {
                    clicked = Some(Click::Entry(number));
                } else if response.secondary_clicked() {
                    clicked = Some(Click::EntryMenu(number));
                }
            });
        });

        self.scroll = Scroll {
            offset: shown.state.clamped_offset().y,
            is_at_end: shown.state.clamped_offset().y + shown.inner_rect.height() >= shown.content_size.y - NEAR_END,
            dropped: rows.dropped(),
        };
        self.in_sight = in_sight.unwrap_or_default();

        clicked
    }

    /// The menu of a telegram on the other mouse button.
    fn show_menu(
        &self,
        ui: &Ui,
        opens: bool,
        recording: &Recording,
        openings: &Openings,
        names: &Names,
    ) -> Option<ListAction> {
        let number = self.menu;
        let entry = entry_of(recording, number).filter(|entry| matches!(entry.event, Event::Frame(_)))?;
        let mut chosen = None;

        // It is not that of the row, which moves on or is dropped.
        Popup::new(ui.scope_id().with("menu"), ui.ctx().clone(), PopupAnchor::PointerFixed, ui.layer_id())
            .kind(PopupKind::Menu)
            .layout(Layout::top_down_justified(Align::Min))
            .style(menu_style)
            .open_memory(opens.then_some(SetOpenCommand::Bool(true)))
            .show(|ui| {
                let line = Line::new(entry, openings.get(number), names);
                let source = line.source.map(Condition::Device);
                let destination = match line.destination {
                    Some(Destination::Individual(address)) => Some(Condition::Device(address)),
                    Some(Destination::Group(address)) => Some(Condition::Group(address)),
                    _ => None,
                };
                let ends: Vec<Condition> = source.into_iter().chain(destination).collect();

                let mut has_places = false;
                for end in &ends {
                    let item = match end {
                        Condition::Device(address) => names.device(*address),
                        Condition::Group(address) => names.net(*address),
                        Condition::Service(_) | Condition::Own(_) => None,
                    };
                    let Some(item) = item else { continue };

                    has_places = true;
                    if ui.button((texts().monitor_go_to)(&end.label(names))).clicked() {
                        chosen = Some(ListAction::GoTo(item));
                    }
                }
                if has_places {
                    ui.separator();
                }

                let service = line.service.into_owned();
                for condition in ends.into_iter().chain([Condition::Service(service.clone())]) {
                    if ui.button((texts().monitor_only)(&condition.label(names))).clicked() {
                        chosen = Some(ListAction::Filter(condition));
                    }
                }
                // Without any there is nothing to tell apart.
                if recording.iter().any(|entry| matches!(&entry.event, Event::Frame(frame) if frame.is_own)) {
                    for condition in [Condition::Own(true), Condition::Own(false)] {
                        if ui.button(condition.label(names)).clicked() {
                            chosen = Some(ListAction::Filter(condition));
                        }
                    }
                }
                ui.separator();

                if ui.button(format!("{} {}", icons::COPY, texts().monitor_copy_text)).clicked() {
                    chosen = Some(ListAction::CopyText(number));
                }
                if ui.button(format!("{} {}", icons::COPY, texts().monitor_copy_octets)).clicked() {
                    chosen = Some(ListAction::CopyOctets(number));
                }

                // Other services take more than an address and a value.
                // A secured one would go out without its protection.
                let is_group_value = GROUP_SERVICES.contains(&&*service);
                let is_sent_by_value =
                    is_group_value && !line.is_secured && matches!(line.destination, Some(Destination::Group(_)));
                if is_sent_by_value || expert_mode() {
                    ui.separator();
                }
                if is_sent_by_value && ui.button(format!("{} {} …", icons::SEND, texts().send_again)).clicked() {
                    chosen = Some(ListAction::SendAgain(number));
                }
                if expert_mode()
                    && let Event::Frame(telegram) = &entry.event
                {
                    let dissection = names.dissect(telegram, openings.get(number));
                    let edit = Button::new(format!("{} {} …", icons::SEND, texts().send_edit));
                    let edit = ui.add_enabled(Composer::takes(&dissection), edit);
                    if edit.on_disabled_hover_text(texts().send_edit_impossible).clicked() {
                        chosen = Some(ListAction::Edit(number));
                    }
                }
            });

        chosen
    }

    /// The arrow keys go on from the row that is selected; Home and End go to
    /// the first and the last one. What copies a text elsewhere copies the
    /// telegram.
    fn handle_keys(&mut self, ui: &mut Ui, focus: Id, rows: &Rows<'_>) -> Option<ListAction> {
        ui.interact(ui.max_rect(), focus, Sense::focusable_noninteractive());

        if !ui.memory(|memory| memory.has_focus(focus)) {
            return None;
        }

        // Otherwise egui takes the arrow keys to move the focus itself.
        let arrows = EventFilter { vertical_arrows: true, ..EventFilter::default() };
        ui.memory_mut(|memory| memory.set_focus_lock_filter(focus, arrows));

        let pressed = |key| ui.input(|input| input.modifiers.matches_exact(Modifiers::NONE) && input.key_pressed(key));
        let last = rows.len() - 1;
        let selected = self.selected?;
        if ui.input(|input| input.events.contains(&egui::Event::Copy)) {
            return Some(ListAction::CopyText(selected));
        }

        // One that is not shown any more was between two others.
        let (above, below) = match rows.find(selected) {
            Ok(row) => (row.saturating_sub(1), row + 1),
            Err(row) => (row.saturating_sub(1), row),
        };
        let row = if pressed(Key::ArrowDown) {
            below.min(last)
        } else if pressed(Key::ArrowUp) {
            above
        } else if pressed(Key::Home) {
            0
        } else if pressed(Key::End) {
            last
        } else {
            return None;
        };

        let number = rows.number(row);
        self.selected = Some(number);
        self.reveal = true;
        Some(ListAction::Select(number))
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

/// Entry `number`, unless the recording has dropped it.
pub fn entry_of(recording: &Recording, number: u64) -> Option<&Entry> {
    recording.get(usize::try_from(number.checked_sub(recording.dropped())?).ok()?)
}

/// The fields of an entry, if it is a telegram.
pub fn dissect(entry: &Entry, opening: Option<&Opening>, names: &Names) -> Option<Dissection> {
    match &entry.event {
        Event::Frame(telegram) => Some(names.dissect(telegram, opening)),
        _ => None,
    }
}

impl Line {
    pub fn new(entry: &Entry, opening: Option<&Opening>, names: &Names) -> Self {
        Self::of(entry, dissect(entry, opening, names).as_ref())
    }

    /// The same for an entry that [`dissect`] took apart already.
    pub fn of(entry: &Entry, dissection: Option<&Dissection>) -> Self {
        let line = |service: &str, value, severity| Self {
            source: None,
            destination: None,
            service: service.to_owned().into(),
            value,
            is_secured: false,
            is_own: false,
            severity,
        };

        match &entry.event {
            Event::Frame(telegram) => {
                let Dissection { summary, findings, .. } = dissection.expect("a telegram was taken apart");

                // What is wrong with a telegram matters more than its value,
                // which then may be wrong as well.
                let worst = findings.iter().max_by_key(|finding| finding.kind.severity());
                let worst = worst.filter(|finding| finding.kind.severity() > Severity::Note);
                let value = match worst {
                    Some(finding) => (texts().finding)(&finding.kind),
                    None => summary.value_text.clone().or(summary.value.as_ref().map(octets_of)).unwrap_or_default(),
                };

                Self {
                    source: summary.source,
                    destination: summary.destination,
                    service: summary.service.clone(),
                    value,
                    is_secured: summary.is_secured,
                    is_own: telegram.is_own,
                    severity: worst.map(|finding| finding.kind.severity()),
                }
            }
            Event::Connected(source) => line(texts().monitor_connected, source.interface.clone(), None),
            Event::FramesLost(count) => {
                let count = count.map(texts().monitor_lost_count).unwrap_or_default();

                line(texts().monitor_lost, count, Some(Severity::Error))
            }
            Event::Disconnected(error) => {
                line(texts().monitor_disconnected, error_message(&**error), Some(Severity::Error))
            }
            // One that was added since is at least not hidden.
            other => line(&format!("{other:?}"), String::new(), None),
        }
    }

    pub fn source_text(&self, names: &Names) -> String {
        self.source.map(|address| names.individual(address)).unwrap_or_default()
    }

    pub fn destination_text(&self, names: &Names) -> String {
        self.destination.map(|destination| describe_destination(destination, names)).unwrap_or_default()
    }

    /// The columns in small letters, for a filter to look for words in.
    /// The number and the time do not count: they have about any number in them.
    pub fn columns(&self, names: &Names) -> [String; 4] {
        [&self.source_text(names), &self.destination_text(names), &*self.service, &self.value]
            .map(|cell| cell.to_lowercase())
    }

    /// Everything in one line, as it is copied.
    pub fn as_text(&self, entry: &Entry, names: &Names) -> String {
        let cells = [
            time_of(entry, true),
            self.source_text(names),
            self.destination_text(names),
            self.service.to_string(),
            self.value.clone(),
        ];

        cells.into_iter().filter(|cell| !cell.is_empty()).collect::<Vec<_>>().join("  ")
    }
}

pub fn time_of(entry: &Entry, has_date: bool) -> String {
    let format = if has_date { "%Y-%m-%d %H:%M:%S%.3f" } else { "%H:%M:%S%.3f" };

    DateTime::<Local>::from(entry.time).format(format).to_string()
}

/// Whether some of the recording is not from `today`. Its entries are in the
/// order of their times, so the first and the last one tell.
fn is_from_another_day(recording: &Recording, today: NaiveDate) -> bool {
    let ends = [recording.iter().next(), recording.iter().next_back()];

    ends.into_iter().flatten().any(|entry| DateTime::<Local>::from(entry.time).date_naive() != today)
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
