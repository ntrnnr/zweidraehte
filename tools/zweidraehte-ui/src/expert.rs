//! What a download of a device would do, octet by octet and step by step.
//!
//! These tabs of a device are for looking into the tools themselves, and are
//! there only in the expert mode. They show plans and change nothing. The
//! plan is made on another thread from the project as it is edited, so a
//! view may show the one before for a moment.

use std::collections::{BTreeMap, BTreeSet};
use std::iter::once;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use eframe::egui::{Align, Button, CentralPanel, Frame, Grid, Label, Layout, Panel, RichText, ScrollArea, Ui};
use zweidraehte_download::build::{PlacedRow, PlacedTable, RowContent, TableKind, key_octets};
use zweidraehte_download::interp::{Rehearsal, Service};
use zweidraehte_download::{AddressSpace, DeviceContents, Image, ImageRange, ResourceLocation};
use zweidraehte_editor::product::{ComObjectRow, DownloadPlan, MemoryAnnotation, MemorySegment, PlannedPart, Recorded};
use zweidraehte_editor::{DeviceReading, Session};
use zweidraehte_project::{LoadedPart, ProjectDeviceId};
use zweidraehte_proto::address::GroupAddress;
use zweidraehte_proto::com_object::ComObjectFlags;

use crate::columns::Column;
use crate::comparison::object_security;
use crate::contents::{name_or, priority_label};
use crate::hex::{Hex, Owner};
use crate::icons;
use crate::language::texts;
use crate::status::shown_time;
use crate::table::{Cell, Row, RowAction, Table};
use crate::theme::{Palette, strong};
use crate::tree::{Node, TreeState};
use crate::widgets::bar;

/// What one of the tabs shows of the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aspect {
    Memory,
    Tables,
    Procedure,
}

/// Go to the memory tab and mark some octets there.
#[derive(Debug, Clone, Copy)]
pub struct ShowOctets {
    pub part: LoadedPart,
    pub range: ImageRange,
}

/// A place in the tree beside the octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Place {
    Segment(usize),
    /// A table of the part, by its position.
    Table(usize),
    Program(usize),
}

/// What the plan is compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reference {
    /// What the project has on record of the last download.
    LastDownload,
    /// What the device was found to hold.
    Device,
}

/// The octets of the plan next to those of the other side.
struct Compared {
    /// Has the other side in its record.
    segment: MemorySegment,
    differing: Vec<bool>,
}

/// Some bits of a segment that belong to one thing.
struct Region {
    octets: Range<usize>,
    /// Whether the other side has something else there.
    differs: bool,
}

pub struct PlanView {
    aspect: Aspect,
    device: ProjectDeviceId,
    plan: Option<Arc<DownloadPlan>>,
    part: LoadedPart,
    shows_keys: bool,
    reading: Option<Arc<DeviceReading>>,
    /// The choice of the user. [`Self::reference`] is what there is.
    wanted: Reference,
    has_only_differences: bool,

    // Memory
    /// One for each segment of the part.
    compared: Rc<[Compared]>,
    segment: usize,
    places: Vec<Node<Place>>,
    place: Place,
    tree: TreeState<Place>,
    owners: Vec<Owner>,
    hidden: Vec<Range<u32>>,
    regions: Vec<Region>,
    marked: Option<Range<usize>>,
    cursor: Option<usize>,
    reveal: Option<usize>,

    // Tables
    table: TableKind,

    /// The regions of the segment, the rows of the table or the steps of
    /// the procedure.
    rows: Table<usize>,
}

const TREE_WIDTH: f32 = 230.0;

impl PlanView {
    pub fn new(session: &Session, device: &ProjectDeviceId, aspect: Aspect) -> Self {
        let mut view = Self {
            aspect,
            device: device.clone(),
            plan: None,
            part: LoadedPart::Application,
            shows_keys: false,
            reading: None,
            wanted: Reference::LastDownload,
            has_only_differences: false,
            compared: Rc::new([]),
            segment: 0,
            places: Vec::new(),
            place: Place::Segment(0),
            tree: TreeState::default(),
            owners: Vec::new(),
            hidden: Vec::new(),
            regions: Vec::new(),
            marked: None,
            cursor: None,
            reveal: None,
            table: TableKind::GroupAddresses,
            rows: Table::new("plan", Vec::new(), Vec::new()),
        };
        view.follow(session);

        view
    }

    pub fn is_of_memory(&self) -> bool {
        self.aspect == Aspect::Memory
    }

    pub fn id(&self) -> &'static str {
        match self.aspect {
            Aspect::Memory => "plan_memory",
            Aspect::Tables => "plan_tables",
            Aspect::Procedure => "plan_procedure",
        }
    }

    /// Show the same place as `old`, whose names may be those of before an
    /// edit.
    pub fn look_like(&mut self, old: Self, session: &Session) {
        if self.device != old.device || self.aspect != old.aspect {
            return;
        }

        *self = old;
        self.arrange(session);
    }

    /// Take the plan of the project as it is now, once there is one.
    fn follow(&mut self, session: &Session) {
        let is_same = |old: &Option<Arc<DownloadPlan>>, new| old.as_ref().is_some_and(|old| Arc::ptr_eq(old, new));
        let plan = session.editor().download_plan(&self.device).filter(|plan| !is_same(&self.plan, plan));

        let reading = session.reading(&self.device);
        let has_other_reading = match (&self.reading, reading) {
            (Some(old), Some(new)) => !Arc::ptr_eq(old, new),
            (old, new) => old.is_some() != new.is_some(),
        };
        if plan.is_none() && !has_other_reading {
            return;
        }

        self.reading = reading.cloned();
        if let Some(plan) = plan {
            self.plan = Some(plan.clone());
        }
        self.arrange(session);
    }

    /// Compare with what was read from the device.
    pub fn compare_with_device(&mut self, session: &Session) {
        self.wanted = Reference::Device;
        self.follow(session);
        self.arrange(session);
    }

    /// What `part` is compared with, if there is anything.
    fn reference(&self, part: &PlannedPart) -> Option<Reference> {
        match (self.reading.is_some(), part.is_recorded) {
            (true, false) => Some(Reference::Device),
            (false, true) => Some(Reference::LastDownload),
            (true, true) => Some(self.wanted),
            (false, false) => None,
        }
    }

    fn planned(&self) -> Option<&PlannedPart> {
        let plan = self.plan.as_ref()?;

        plan.part(self.part).or_else(|| plan.parts.first())
    }

    /// Lay out the chosen part of the plan.
    fn arrange(&mut self, session: &Session) {
        let Some(plan) = self.plan.clone() else { return };
        let Some(part) = plan.part(self.part).or_else(|| plan.parts.first()) else { return };
        self.part = part.part;

        let device = self.device.clone();
        let names = Names::new(session, &device);
        let rows = match self.aspect {
            Aspect::Memory => {
                self.segment = self.segment.min(part.segments.len().saturating_sub(1));
                let reference = self.reference(part);
                let reading = self.reading.as_deref().filter(|_| reference == Some(Reference::Device));
                self.compared = part.segments.iter().map(|segment| compare(segment, reference, reading)).collect();
                self.places = places(part, &self.compared);
                self.arrange_segment(part, &names)
            }
            Aspect::Tables => {
                if part.tables.iter().all(|table| table.kind != self.table) {
                    self.table = part.tables.first().map_or(TableKind::GroupAddresses, |table| table.kind);
                }

                let table = part.tables.iter().find(|table| table.kind == self.table);
                let contents = self.reading.as_ref().map(|reading| &reading.contents);
                table.map_or_else(
                    || Table::new("plan_no_table", Vec::new(), Vec::new()),
                    |table| table_rows(part, table, &names, self.shows_keys, contents, self.has_only_differences),
                )
            }
            Aspect::Procedure => step_rows(part),
        };

        let old = std::mem::replace(&mut self.rows, rows);
        if old.id() == self.rows.id() {
            self.rows.look_like(old);
        }
    }

    fn arrange_segment(&mut self, part: &PlannedPart, names: &Names<'_>) -> Table<usize> {
        self.owners = Vec::new();
        self.hidden = Vec::new();
        self.regions = Vec::new();

        let columns = region_columns(self.reference(part));
        let compared = Rc::clone(&self.compared);
        let Some(Compared { segment, differing }) = compared.get(self.segment) else {
            return Table::new("plan_memory", columns, Vec::new());
        };
        self.owners = vec![Owner::Unknown; segment.data.len()];
        if !self.shows_keys {
            self.hidden = key_octets(&segment.placement, segment.size);
        }

        let (regions, mut rows) = regions(part, segment, differing, names, &self.hidden);
        for (owner, region) in &regions {
            for octet in &mut self.owners[region.octets.clone()] {
                *octet = (*octet).max(*owner);
            }
        }
        self.regions = regions.into_iter().map(|(_, region)| region).collect();
        if self.has_only_differences {
            rows.retain(|row| self.regions[row.key].differs);
        }

        // Octets marked in a segment that got shorter are gone.
        let length = segment.data.len();
        self.marked = self.marked.take().filter(|marked| marked.end <= length);
        self.cursor = self.cursor.filter(|cursor| *cursor < length);

        Table::new("plan_memory", columns, rows).sorted_by(1)
    }

    /// Mark `range` in the memory of `part`.
    pub fn go_to(&mut self, session: &Session, target: ShowOctets) {
        // The tab may never have been in sight, and have no plan yet.
        self.follow(session);
        if self.part != target.part {
            self.part = target.part;
            self.arrange(session);
        }
        let Some(part) = self.planned() else { return };

        let Some((index, octets)) = locate(part, &target.range) else { return };
        self.show_segment(session, index);
        self.mark(octets);
    }

    fn show_segment(&mut self, session: &Session, index: usize) {
        self.place = Place::Segment(index);
        if self.segment != index {
            self.marked = None;
            self.cursor = None;
        }

        self.segment = index;
        self.arrange(session);
        self.tree.reveal(&self.places, &self.place);
    }

    fn mark(&mut self, octets: Range<usize>) {
        self.cursor = Some(octets.start);
        self.reveal = Some(octets.start);
        if let Some(index) = self.regions.iter().position(|region| region.octets == octets) {
            self.rows.select(index);
        }
        self.marked = Some(octets);
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    pub fn show(&mut self, ui: &mut Ui, session: &Session) -> Option<ShowOctets> {
        self.follow(session);
        let is_current = session.editor().download_plan(&self.device).is_some();

        let Some(plan) = self.plan.clone() else {
            show_waiting(ui, session);
            return None;
        };

        self.show_head(ui, session, &plan, is_current);
        ui.spacing_mut().item_spacing.y = 0.0;

        let part = plan.part(self.part).or_else(|| plan.parts.first())?;
        if let Some(problem) = part.problem() {
            Frame::new().inner_margin(16).show(ui, |ui| {
                ui.label(strong(texts().no_plan));
                ui.add(Label::new(problem).wrap());
            });
            return None;
        }

        self.show_comparison_bar(ui, session, part);

        match self.aspect {
            Aspect::Memory => {
                self.show_memory(ui, session, part);
                None
            }
            Aspect::Tables => self.show_tables(ui, session, part),
            Aspect::Procedure => self.show_procedure(ui, part),
        }
    }

    /// Which kind of download is shown, and what holds for all of it.
    fn show_head(&mut self, ui: &mut Ui, session: &Session, plan: &DownloadPlan, is_current: bool) {
        let palette = Palette::from_ui(ui);
        let before = (self.part, self.shows_keys);

        bar(ui, palette.panel, |ui| {
            for part in &plan.parts {
                ui.selectable_value(&mut self.part, part.part, part_label(part.part));
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(part) = plan.part(self.part).filter(|part| part.problem().is_none()) {
                    ui.weak(&part.mask_id);
                    ui.weak(format!("APDU {}", part.required_apdu_length));

                    let has_keys = |segment: &MemorySegment| !key_octets(&segment.placement, segment.size).is_empty();
                    if self.aspect != Aspect::Procedure && part.segments.iter().any(has_keys) {
                        ui.checkbox(&mut self.shows_keys, texts().show_keys);
                    }
                }

                if !is_current {
                    match session.editor().status() {
                        Some(status) if status.error.is_none() => _ = ui.spinner(),
                        _ => {}
                    }
                    ui.colored_label(palette.warning, texts().plan_out_of_date);
                }
            });
        });

        if (self.part, self.shows_keys) != before {
            self.arrange(session);
        }
    }

    /// What the plan is compared with, where there is anything.
    fn show_comparison_bar(&mut self, ui: &mut Ui, session: &Session, part: &PlannedPart) {
        // The record of the last download has no tables.
        let reference = match self.aspect {
            Aspect::Memory => self.reference(part),
            Aspect::Tables => self.reading.is_some().then_some(Reference::Device),
            Aspect::Procedure => None,
        };
        let Some(mut chosen) = reference else { return };

        let palette = Palette::from_ui(ui);
        let mut only_differences = self.has_only_differences;
        let read_at = self.reading.as_ref().and_then(|reading| shown_time(reading.read_at)).unwrap_or_default();
        let label = |reference| match reference {
            Reference::LastDownload => texts().with_last_download.to_owned(),
            Reference::Device => (texts().with_device)(&read_at),
        };

        bar(ui, palette.stripe, |ui| {
            ui.label(texts().compared_with);

            if self.aspect == Aspect::Memory && self.reading.is_some() && part.is_recorded {
                for reference in [Reference::LastDownload, Reference::Device] {
                    ui.selectable_value(&mut chosen, reference, label(reference));
                }
            } else {
                ui.label(label(chosen));
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.checkbox(&mut only_differences, texts().only_differences);
            });
        });

        if Some(chosen) != reference || only_differences != self.has_only_differences {
            self.wanted = chosen;
            self.has_only_differences = only_differences;
            self.arrange(session);
        }
    }

    fn show_memory(&mut self, ui: &mut Ui, session: &Session, part: &PlannedPart) {
        let palette = Palette::from_ui(ui);
        let widest = ui.available_width() / 2.0;

        let chosen = Panel::left(ui.scope_id().with("segments"))
            .default_size(TREE_WIDTH.min(widest))
            .size_range(100.0..=widest.max(100.0))
            .frame(Frame::new().fill(palette.panel))
            .show(ui, |ui| self.tree.show(ui, &self.places, &self.place))
            .inner;

        match chosen {
            Some(Place::Segment(index)) => self.show_segment(session, index),
            Some(place) => {
                let range = match place {
                    Place::Table(index) => part.tables[index].range,
                    Place::Program(index) => part.programs[index].range,
                    Place::Segment(_) => unreachable!("a segment is shown above"),
                };

                if let Some((index, octets)) = locate(part, &range) {
                    self.show_segment(session, index);
                    self.mark(octets);
                    self.place = place;
                }
            }
            None => {}
        }

        let compared = Rc::clone(&self.compared);
        let Some(Compared { segment, differing }) = compared.get(self.segment) else {
            ui.centered_and_justified(|ui| ui.weak(texts().nothing_here));
            return;
        };

        let height = ui.available_height();
        Panel::bottom(ui.scope_id().with("regions"))
            .default_size(height * 0.4)
            .size_range(60.0..=(height - 80.0).max(60.0))
            .resizable(true)
            .frame(Frame::new().fill(palette.surface))
            .show(ui, |ui| {
                bar(ui, palette.panel, |ui| self.rows.show_bar(ui, &place_label(&segment.placement)));

                if let Some(RowAction::Select(&index) | RowAction::Open(&index)) = self.rows.show(ui) {
                    let octets = self.regions[index].octets.clone();
                    self.mark(octets);
                }
            });

        CentralPanel::default().frame(Frame::new().fill(palette.surface)).show(ui, |ui| {
            bar(ui, palette.stripe, |ui| self.show_octet(ui, self.reference(part), segment, differing));

            let hex = Hex {
                address: segment.address as usize,
                octets: &segment.data,
                mask: Some(&segment.mask),
                owners: &self.owners,
                hidden: &self.hidden,
                marked: self.marked.clone(),
                cursor: self.cursor,
                differing,
                gap: None,
            };
            let clicked = ui.push_id(self.segment, |ui| hex.show(ui, self.reveal.take())).inner;

            // The narrowest thing the octet is in says the most about it.
            if let Some(offset) = clicked {
                let regions = self.regions.iter().enumerate().filter(|(_, region)| region.octets.contains(&offset));
                let region = regions.min_by_key(|(_, region)| region.octets.len());

                self.cursor = Some(offset);
                self.marked = region.map(|(_, region)| region.octets.clone());
                if let Some((index, _)) = region {
                    self.rows.select(index);
                }
            }
        });
    }

    /// The octet under the cursor in every notation.
    fn show_octet(&self, ui: &mut Ui, reference: Option<Reference>, segment: &MemorySegment, differing: &[bool]) {
        let palette = Palette::from_ui(ui);

        let Some(offset) = self.cursor else {
            ui.weak(if reference.is_some() { texts().differences_are_underlined } else { texts().choose_octet });
            return;
        };

        let mono = |text: String| RichText::new(text).monospace();
        ui.label(mono(place_label(&segment.placement.with_start(segment.address + offset as u32))));

        let (octet, mask) = (segment.data[offset], segment.mask[offset]);
        if mask == 0 {
            ui.weak(texts().not_written);
            return;
        }

        if self.hidden.iter().any(|hidden| hidden.contains(&(offset as u32))) {
            ui.weak(texts().hidden_key);
            return;
        }

        ui.label(mono(format!("{octet:02X}h  {octet}  {octet:08b}b")));
        if mask != 0xFF {
            ui.weak(mono(format!("{} {mask:08b}b", texts().written_bits)));
        }

        if let Some(reference) = reference {
            let other = if segment.recorded_mask[offset] == 0 {
                texts().not_known.to_owned()
            } else {
                format!("{:02X}h", segment.recorded[offset])
            };
            let name = match reference {
                Reference::LastDownload => texts().last_download,
                Reference::Device => texts().on_device,
            };
            let colour = if differing[offset] { palette.warning } else { palette.text_weak };
            ui.colored_label(colour, format!("{name} {other}"));
        }
    }

    fn show_tables(&mut self, ui: &mut Ui, session: &Session, part: &PlannedPart) -> Option<ShowOctets> {
        let palette = Palette::from_ui(ui);
        let nodes: Vec<_> = part
            .tables
            .iter()
            .map(|table| Node::new(table.kind, icons::TABLE, table_label(table.kind)).with_count(table.rows.len()))
            .collect();
        if nodes.is_empty() {
            ui.centered_and_justified(|ui| ui.weak(texts().nothing_here));
            return None;
        }

        let widest = ui.available_width() / 2.0;
        let mut state = TreeState::default();
        let chosen = Panel::left(ui.scope_id().with("tables"))
            .default_size(TREE_WIDTH.min(widest))
            .size_range(100.0..=widest.max(100.0))
            .frame(Frame::new().fill(palette.panel))
            .show(ui, |ui| state.show(ui, &nodes, &self.table))
            .inner;
        if let Some(kind) = chosen {
            self.table = kind;
            self.arrange(session);
        }

        let table = part.tables.iter().find(|table| table.kind == self.table)?;
        let mut target = None;

        CentralPanel::default().frame(Frame::new().fill(palette.surface)).show(ui, |ui| {
            bar(ui, palette.stripe, |ui| {
                if ui.button(texts().show_in_memory).clicked() {
                    target = Some(table.range);
                }
                ui.label(format!("{}  ({})", place_label(&table.range.location), octet_count(table.range.size)));

                for pointer in &table.pointers {
                    ui.weak(format!("{} {}", texts().pointer_at, place_label(&pointer.location)));
                }
            });
            bar(ui, palette.panel, |ui| self.rows.show_bar(ui, table_label(table.kind)));

            // A double click goes to where the row is.
            ui.push_id(self.rows.id(), |ui| {
                if let Some(RowAction::Open(&index)) = self.rows.show(ui) {
                    // The project has no octets for a row of the device.
                    let row = table.rows.get(index);
                    target =
                        row.map(|row| ImageRange::new(table.range.location.offset(i64::from(row.offset)), row.length));
                }
            });
        });

        target.map(|range| ShowOctets { part: part.part, range })
    }

    fn show_procedure(&mut self, ui: &mut Ui, part: &PlannedPart) -> Option<ShowOctets> {
        let palette = Palette::from_ui(ui);
        let height = ui.available_height();
        let mut target = None;

        Panel::bottom(ui.scope_id().with("step"))
            .default_size(height * 0.4)
            .size_range(60.0..=(height - 80.0).max(60.0))
            .resizable(true)
            .frame(Frame::new().fill(palette.panel).inner_margin(10))
            .show(ui, |ui| {
                // Without this the panel gets as small as what is in it.
                ui.set_min_size(ui.available_size());

                let Some(&index) = self.rows.selected() else {
                    ui.weak(texts().choose_step);
                    return;
                };
                let step = &part.procedure.rows[index];

                ui.horizontal(|ui| {
                    ui.label(strong(format!("{}. {}", index + 1, step.operation)));
                    ui.label(step.step.to_string());

                    if let Some(range) = step.transfer
                        && ui.add(Button::new(texts().show_in_memory)).clicked()
                    {
                        target = Some(range);
                    }
                });

                ScrollArea::vertical().id_salt(index).auto_shrink(false).show(ui, |ui| {
                    Grid::new("attributes").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
                        for field in &step.detail {
                            show_name(ui, &field.label);
                            show_value(ui, &field.value);
                            ui.end_row();
                        }

                        if let Some(range) = step.transfer
                            && let Some((segment, octets)) = locate(part, &range)
                        {
                            show_name(ui, texts().octets);
                            let segment = &part.segments[segment];
                            // Keys stay hidden here; the memory shows them.
                            let hidden = key_octets(&segment.placement, segment.size);
                            let octets = octet_text(segment, octets, &hidden, 256);
                            show_value(ui, &octets);
                            ui.end_row();
                        }
                    });

                    if let Some(rehearsal) = &part.rehearsal {
                        show_services(ui, rehearsal, index);
                    }
                });
            });

        CentralPanel::default().frame(Frame::new().fill(palette.surface)).show(ui, |ui| {
            bar(ui, palette.panel, |ui| self.rows.show_bar(ui, texts().load_procedure));

            if let Some(RowAction::Open(&index)) = self.rows.show(ui) {
                target = part.procedure.rows[index].transfer.or(target);
            }
        });

        target.map(|range| ShowOctets { part: part.part, range })
    }
}

/// What step `index` of the procedure does on the bus.
fn show_services(ui: &mut Ui, rehearsal: &Rehearsal, index: usize) {
    ui.add_space(10.0);
    ui.label(strong(texts().bus_services));

    let Some(step) = rehearsal.steps.get(index) else {
        ui.weak(texts().services_not_known);
        return;
    };

    if step.is_skipped {
        ui.weak(texts().step_left_out);
        return;
    }

    let failure = rehearsal.stopped.as_ref().filter(|stopped| stopped.control == index);
    if step.services.is_empty() && failure.is_none() {
        ui.weak(texts().nothing_sent);
        return;
    }

    ui.add(Label::new(RichText::new((texts().about_services)(rehearsal.max_apdu)).weak()).wrap());
    ui.add_space(4.0);

    Grid::new("services").num_columns(4).spacing([16.0, 4.0]).show(ui, |ui| {
        for service in &step.services {
            let name = service.name().unwrap_or(texts().waiting).to_owned();

            // Level with the first line of octets that take several.
            for text in [name, service_target(service), service_amount(service)] {
                ui.with_layout(Layout::top_down(Align::Min), |ui| ui.add(Label::new(text).extend()));
            }
            show_value(ui, &service_octets(service, 64));
            ui.end_row();
        }
    });

    if let Some(failure) = failure {
        ui.colored_label(Palette::from_ui(ui).warning, &failure.message);
    }
}

/// A name in a grid, at the top of a value of more than one line.
fn show_name(ui: &mut Ui, name: &str) {
    ui.with_layout(Layout::top_down(Align::Min), |ui| ui.add(Label::new(RichText::new(name).weak()).extend()));
}

/// The value beside a name in a grid, level with it also where it takes
/// more than one line.
fn show_value(ui: &mut Ui, value: &str) {
    ui.with_layout(Layout::top_down(Align::Min), |ui| {
        ui.add(Label::new(RichText::new(value).monospace()).wrap().selectable(true));
    });
}

fn show_waiting(ui: &mut Ui, session: &Session) {
    let status = session.editor().status();

    // Without a device to plan for there is no plan, and an error says why.
    if let Some(error) = status.and_then(|status| status.error.as_ref()) {
        Frame::new().inner_margin(16).show(ui, |ui| {
            ui.label(strong(texts().no_plan));
            ui.add(Label::new(error).wrap());
        });
        return;
    }

    let progress = status.map_or(0, |status| status.percent());
    ui.centered_and_justified(|ui| ui.weak(format!("{} … {progress} %", texts().planning)));
}

// ================================================================================
// What things are called
// ================================================================================

pub fn part_label(part: LoadedPart) -> &'static str {
    match part {
        LoadedPart::Application => texts().full_download,
        LoadedPart::Parameters => texts().parameters,
        LoadedPart::GroupCommunication => texts().group_communication,
        LoadedPart::MediumConfiguration => texts().medium_configuration,
    }
}

pub fn table_label(kind: TableKind) -> &'static str {
    match kind {
        TableKind::GroupAddresses => texts().address_table,
        TableKind::Associations => texts().association_table,
        TableKind::GroupObjects => texts().object_table,
        TableKind::Filter => texts().filter_table,
        TableKind::GroupKeys => texts().key_table,
        TableKind::SecurityPeers => texts().peer_table,
        TableKind::ObjectSecurity => texts().object_security_table,
        // One that was added there and not here yet.
        _ => "?",
    }
}

/// A location the way a data sheet writes it.
fn place_label(location: &ResourceLocation) -> String {
    let (object, property, start) = (location.object(), location.property_id(), location.start());
    // Most properties are shown from their first octet on.
    let from = if start == 0 { String::new() } else { format!(" +{start}") };

    match location.space() {
        AddressSpace::StandardMemory => format!("{start:04X}h"),
        AddressSpace::RelativeMemory => format!("LSM {object} +{start:04X}h"),
        AddressSpace::RelativeMemoryByObjectType => format!("OT {object} +{start:04X}h"),
        AddressSpace::SystemProperty | AddressSpace::AppProperty => {
            format!("{} {object}, PID {property}{from}", texts().object)
        }
        AddressSpace::Property => format!("OT {object}, PID {property}{from}"),
        space => format!("{} {start:04X}h", space.name()),
    }
}

/// What of the device a service is about.
fn service_target(service: &Service) -> String {
    let place = service.location().map(|location| place_label(&location)).unwrap_or_default();

    match service {
        Service::ReadProperty { start, count, .. } | Service::WriteProperty { start, count, .. } => {
            let elements = match start {
                0 => texts().element_count.to_owned(),
                start => (texts().elements)(*start, start.saturating_add(count.saturating_sub(1))),
            };

            format!("{place}, {elements}")
        }
        Service::MasterReset { erase_code, .. } => (texts().erase_code)(*erase_code),
        Service::Wait { milliseconds } => format!("{milliseconds} ms"),
        _ => place,
    }
}

/// How much a service carries.
fn service_amount(service: &Service) -> String {
    match service {
        Service::ReadMemory { length, .. } => octet_count(*length),
        Service::WriteMemory { data, verify: true, .. } => {
            format!("{}, {}", octet_count(data.len() as u32), texts().verified)
        }
        service => service.data().map(|data| octet_count(data.len() as u32)).unwrap_or_default(),
    }
}

/// At most `most` of the octets a service sends. Keys stay hidden.
fn service_octets(service: &Service, most: usize) -> String {
    let data = service.data().unwrap_or_default();
    let keys = service.key_octets();

    let shown = data.iter().zip(0u32..).take(most).map(|(octet, offset)| {
        if keys.iter().any(|keys| keys.contains(&offset)) { "••".to_owned() } else { format!("{octet:02X}") }
    });
    let mut text = shown.collect::<Vec<_>>().join(" ");

    if data.len() > most {
        text += " …";
    }
    text
}

fn octet_count(count: u32) -> String {
    (texts().octet_count)(count as usize)
}

/// The names the project and the product have for numbers in tables.
struct Names<'a> {
    session: &'a Session,
    device: &'a ProjectDeviceId,
}

impl<'a> Names<'a> {
    fn new(session: &'a Session, device: &'a ProjectDeviceId) -> Self {
        Self { session, device }
    }

    fn parameter(&self, id: &str) -> String {
        let product = self.session.editor().device(self.device);

        product.map_or_else(|| id.to_owned(), |product| product.parameter_label(id).replace(['\r', '\n'], " "))
    }

    fn net(&self, address: GroupAddress) -> String {
        let nets = &self.session.editor().project().nets;
        let net = nets.values().find(|net| net.address == address);

        net.map(|net| name_or(&net.labels, net.id.as_str()).to_owned()).unwrap_or_default()
    }

    fn object_row(&self, number: u16) -> Option<&ComObjectRow> {
        let product = self.session.editor().device(self.device)?;

        product.view().com_object_rows.iter().find(|object| object.number == number)
    }

    /// Empty for an object the parameters have switched off.
    fn object(&self, number: u16) -> String {
        let object = self.object_row(number).map(|object| format!("{} {}", object.name, object.function));

        object.map(|name| name.trim().to_owned()).unwrap_or_default()
    }
}

/// The address a connection number stands for in `tables`.
pub fn connected(tables: &[PlacedTable], connection: u16) -> Option<GroupAddress> {
    let table = tables.iter().find(|table| table.kind == TableKind::GroupAddresses)?;
    let mut addresses = table.rows.iter().filter_map(|row| match row.content {
        RowContent::GroupAddress(address) => Some(address),
        _ => None,
    });

    addresses.nth(usize::from(connection).checked_sub(1)?)
}

// ================================================================================
// What is where in a segment
// ================================================================================

/// The segment that has the start of `range`, and which of its octets.
fn locate(part: &PlannedPart, range: &ImageRange) -> Option<(usize, Range<usize>)> {
    part.segments.iter().enumerate().find_map(|(index, segment)| Some((index, within(segment, range)?)))
}

/// The octets of `segment` that are in `range`.
fn within(segment: &MemorySegment, range: &ImageRange) -> Option<Range<usize>> {
    if !segment.placement.same_address_space(&range.location) {
        return None;
    }

    let start = range.location.start().max(segment.address);
    let end = (u64::from(range.location.start()) + u64::from(range.size))
        .min(u64::from(segment.address) + segment.data.len() as u64);
    let (start, end) = (start - segment.address, end.checked_sub(u64::from(segment.address))?);

    (u64::from(start) < end).then_some(start as usize..end as usize)
}

/// Put `segment` next to what `reference` has in its place. Without one, nothing
/// differs.
///
/// The device was asked for less than a full download writes, so an octet that
/// was not read is no difference. An octet that is not on record is one, because
/// a download writes it.
fn compare(segment: &MemorySegment, reference: Option<Reference>, reading: Option<&DeviceReading>) -> Compared {
    let segment = reading.map_or_else(|| segment.clone(), |reading| segment.compared_with(&reading.contents.image));

    let changes_itself = |offset: usize| {
        let octet = ImageRange::new(segment.placement.with_start(segment.address + offset as u32), 1);

        reading.is_some_and(|reading| reading.contents.own_ranges.iter().any(|range| range.overlaps(&octet)))
    };
    let differs = |offset| match segment.compared(offset) {
        Some(Recorded::Changed) => !changes_itself(offset),
        Some(Recorded::Missing) => reference == Some(Reference::LastDownload),
        Some(Recorded::Same) | None => false,
    };
    let differing = (0..segment.data.len()).map(|offset| reference.is_some() && differs(offset)).collect();

    Compared { segment, differing }
}

/// The segments, and in each the parts of the program and the tables.
fn places(part: &PlannedPart, compared: &[Compared]) -> Vec<Node<Place>> {
    let segments = part.segments.iter().enumerate();

    segments
        .map(|(index, segment)| {
            let programs = part.programs.iter().enumerate().filter_map(|(index, program)| {
                within(segment, &program.range)?;
                let memory_type = program.memory_type.as_deref().unwrap_or_default();
                let label = format!("{} {memory_type}", place_label(&program.range.location));
                let icon = icons::PROGRAM;

                Some((program.range.location, Node::new(Place::Program(index), icon, label.trim_end())))
            });
            let tables = part.tables.iter().enumerate().filter_map(|(index, table)| {
                within(segment, &table.range)?;

                Some((table.range.location, Node::new(Place::Table(index), icons::TABLE, table_label(table.kind))))
            });

            // A table goes below the piece of the program that has it.
            let mut inside: Vec<_> = programs.chain(tables).collect();
            inside.sort_by_key(|(location, _)| *location);

            let differing = compared[index].differing.iter().filter(|differs| **differs).count();
            let label = match differing {
                0 => place_label(&segment.placement),
                count => format!("{} · {}", place_label(&segment.placement), (texts().differing_octets)(count)),
            };

            Node::new(Place::Segment(index), icons::MEMORY, label)
                .with_count(segment.size as usize)
                .with_children(inside.into_iter().map(|(_, node)| node).collect())
        })
        .collect()
}

fn region_columns(reference: Option<Reference>) -> Vec<Column> {
    let other = reference.map(|reference| match reference {
        Reference::LastDownload => texts().with_last_download,
        Reference::Device => texts().device,
    });

    vec![
        Column::of_icons(),
        Column::new("place", texts().place, 110.0),
        Column::new("bits", texts().bits, 60.0),
        Column::new("length", texts().length, 80.0),
        Column::new("name", texts().name, 240.0),
        Column::new("octets", texts().octets, 160.0),
        // Only has something in it where it is different.
        Column::new("other", other.unwrap_or(texts().with_last_download), 160.0),
        Column::new("id", texts().identifier, 220.0).on_demand(),
    ]
}

/// Everything known about `segment`, in the order of its octets.
fn regions(
    part: &PlannedPart,
    segment: &MemorySegment,
    differing: &[bool],
    names: &Names<'_>,
    hidden: &[Range<u32>],
) -> (Vec<(Owner, Region)>, Vec<Row<usize>>) {
    struct Found {
        owner: Owner,
        octets: Range<usize>,
        bits: String,
        length: String,
        name: String,
        value: String,
        /// The value of the other side, where that is different.
        other: Option<String>,
        id: String,
    }

    // The other side as a segment of its own, to be shown the same way.
    let other =
        MemorySegment { data: segment.recorded.clone(), mask: segment.recorded_mask.clone(), ..segment.clone() };

    let whole = |owner, octets: Range<usize>, name: String, id: String| Found {
        owner,
        bits: String::new(),
        length: octet_count(octets.len() as u32),
        name,
        value: octet_text(segment, octets.clone(), hidden, 16),
        other: differing[octets.clone()].contains(&true).then(|| octet_text(&other, octets.clone(), hidden, 16)),
        id,
        octets,
    };
    let mut found = Vec::new();

    for program in &part.programs {
        if let Some(octets) = within(segment, &program.range) {
            let name = format!("{} {}", texts().program_data, program.memory_type.as_deref().unwrap_or_default());
            found.push(whole(Owner::Program, octets, name.trim_end().to_owned(), program.id.clone()));
        }
    }

    for table in &part.tables {
        let label = table_label(table.kind);
        for pointer in &table.pointers {
            if let Some(octets) = within(segment, pointer) {
                let name = format!("{} {label}", texts().pointer_to);
                found.push(whole(Owner::Pointer, octets, name, String::new()));
            }
        }

        let Some(octets) = within(segment, &table.range) else { continue };
        found.push(whole(Owner::Table, octets, label.to_owned(), String::new()));

        for row in &table.rows {
            let range = ImageRange::new(table.range.location.offset(i64::from(row.offset)), row.length);
            if let Some(octets) = within(segment, &range) {
                let name = format!("{label}: {}", row_text(&part.tables, row, names));
                found.push(whole(Owner::Table, octets, name, String::new()));
            }
        }
    }

    for parameter in &segment.annotations {
        let start = parameter.offset as usize;
        let last = usize::from(parameter.bit_offset) + usize::from(parameter.size_bits);
        let end = (start + last.div_ceil(8)).min(segment.data.len());

        found.push(Found {
            owner: Owner::Parameter,
            octets: start..end,
            bits: bits_label(parameter),
            length: match parameter.size_bits {
                bits if bits.is_multiple_of(8) => octet_count(u32::from(bits / 8)),
                bits => (texts().data_length)(usize::from(bits)),
            },
            name: names.parameter(&parameter.param_id),
            value: parameter_value(segment, parameter),
            other: parameter_differs(segment, parameter, differing).then(|| {
                let is_known = other.mask[start..end].iter().all(|mask| *mask != 0);
                if is_known { parameter_value(&other, parameter) } else { texts().not_known.to_owned() }
            }),
            id: parameter.param_id.clone(),
        });
    }

    // The larger one of two that start together has the other in it.
    found.sort_by_key(|found| (found.octets.start, usize::MAX - found.octets.len()));

    let rows = found.iter().enumerate().map(|(index, found)| {
        let address = segment.address + found.octets.start as u32;
        let icon = match found.owner {
            Owner::Parameter => icons::PARAMETERS,
            Owner::Table => icons::TABLE,
            Owner::Pointer => icons::POINTER,
            Owner::Program | Owner::Unknown => icons::PROGRAM,
        };

        Row {
            key: index,
            cells: vec![
                Cell::icon(Some(icon)),
                Cell::numbered(address, format!("{address:04X}h")),
                Cell::text(&found.bits),
                Cell::numbered(found.octets.len() as u64, &found.length),
                Cell::text(&found.name),
                Cell::text(&found.value),
                Cell::text(found.other.as_deref().unwrap_or_default()),
                Cell::text(&found.id),
            ],
        }
    });
    let rows = rows.collect();

    let regions = found.into_iter().map(|found| {
        let differs = found.other.is_some();

        (found.owner, Region { octets: found.octets, differs })
    });

    (regions.collect(), rows)
}

/// Which bits of its first octet a parameter has, with bit 7 as the highest.
/// Nothing for one that has whole octets.
fn bits_label(parameter: &MemoryAnnotation) -> String {
    let (first, count) = (u32::from(parameter.bit_offset), u32::from(parameter.size_bits));
    if first == 0 && count.is_multiple_of(8) {
        return String::new();
    }

    let high = 7 - first;
    match high.checked_sub(count - 1) {
        Some(low) if low == high => high.to_string(),
        Some(low) => format!("{high}–{low}"),
        // It goes on in the octets after.
        None => format!("{high}…"),
    }
}

/// Whether one of the bits of `parameter` is different on the other side. Other
/// parameters may share its octets.
fn parameter_differs(segment: &MemorySegment, parameter: &MemoryAnnotation, differing: &[bool]) -> bool {
    let first = parameter.offset as usize * 8 + usize::from(parameter.bit_offset);

    (first..first + usize::from(parameter.size_bits)).any(|bit| {
        let (offset, bit) = (bit / 8, 0x80 >> (bit % 8));
        if differing.get(offset) != Some(&true) {
            return false;
        }

        let is_known = segment.recorded_mask[offset] & bit != 0;
        !is_known || (segment.data[offset] ^ segment.recorded[offset]) & bit != 0
    })
}

/// The bits of a parameter as a number, or its octets where it is longer
/// than any number.
fn parameter_value(segment: &MemorySegment, parameter: &MemoryAnnotation) -> String {
    let (first, count) = (usize::from(parameter.bit_offset), usize::from(parameter.size_bits));
    let start = parameter.offset as usize;
    if count > 32 {
        return octet_text(segment, start..start + (first + count).div_ceil(8), &[], 16);
    }

    let bit = |position: usize| {
        let octet = segment.data.get(start + position / 8).copied().unwrap_or(0);

        u32::from(octet >> (7 - position % 8) & 1)
    };
    let value = (first..first + count).fold(0, |value, position| (value << 1) | bit(position));

    format!("{value:0width$X}h  {value}", width = count.div_ceil(4))
}

/// At most `most` of the octets, as they stand in memory.
fn octet_text(segment: &MemorySegment, octets: Range<usize>, hidden: &[Range<u32>], most: usize) -> String {
    let octets = octets.start..octets.end.min(segment.data.len());
    let is_cut = octets.len() > most;
    let shown = octets.take(most).map(|offset| {
        if segment.mask[offset] == 0 {
            "··".to_owned()
        } else if hidden.iter().any(|hidden| hidden.contains(&(offset as u32))) {
            "••".to_owned()
        } else {
            format!("{:02X}", segment.data[offset])
        }
    });
    let mut text = shown.collect::<Vec<_>>().join(" ");

    if is_cut {
        text += " …";
    }
    text
}

// ================================================================================
// The rows of a table
// ================================================================================

/// One row in a line of text.
fn row_text(tables: &[PlacedTable], row: &PlacedRow, names: &Names<'_>) -> String {
    let address = |connection| connected(tables, connection).map(|address| address.to_string()).unwrap_or_default();

    match row.content {
        RowContent::OwnAddress(_) => texts().own_address.to_owned(),
        RowContent::GroupAddress(address) => format!("{address} {}", names.net(address)),
        RowContent::Association { connection, object, unused, .. } if !unused => {
            format!("{} {} {object} {}", address(connection), icons::FORWARD, names.object(object))
        }
        RowContent::Association { object, .. } => format!("{} {object}", texts().unused),
        RowContent::Object { number, .. } | RowContent::ObjectSecurity { number, .. } => {
            format!("{number} {}", names.object(number))
        }
        RowContent::GroupKey { connection } => address(connection),
        RowContent::Peer { address, .. } => address.to_string(),
        _ => String::new(),
    }
    .trim_end()
    .to_owned()
}

/// What a row is about, whichever place it has in its table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Subject {
    Own,
    Address([u8; 2]),
    Device([u8; 2]),
    Link { address: Option<[u8; 2]>, object: u16 },
    Object(u16),
}

impl Subject {
    /// `None` for a row that says nothing about the device, or is not compared.
    fn of(row: &PlacedRow, tables: &[PlacedTable]) -> Option<Self> {
        Some(match row.content {
            RowContent::OwnAddress(_) => Self::Own,
            RowContent::GroupAddress(address) => Self::Address(address.0),
            RowContent::Association { connection, object, unused: false, .. } => {
                Self::Link { address: connected(tables, connection).map(|address| address.0), object }
            }
            RowContent::Object { number, .. } | RowContent::ObjectSecurity { number, .. } => Self::Object(number),
            RowContent::GroupKey { connection } => Self::Address(connected(tables, connection)?.0),
            RowContent::Peer { address, .. } => Self::Device(address.0),
            _ => return None,
        })
    }
}

/// A table of the project next to the same one of the device.
struct TwoTables<'a> {
    project: &'a [PlacedTable],
    device: &'a [PlacedTable],
    other_keys: &'a [GroupAddress],
    rows: BTreeMap<Subject, &'a PlacedRow>,
}

impl<'a> TwoTables<'a> {
    /// `None` where the device was not asked for the table of this `kind`.
    fn new(kind: TableKind, project: &'a [PlacedTable], contents: &'a DeviceContents) -> Option<Self> {
        let device = &contents.tables[..];
        let table = device.iter().find(|table| table.kind == kind)?;
        let rows = table.rows.iter().filter_map(|row| Some((Subject::of(row, device)?, row))).collect();

        Some(Self { project, device, other_keys: &contents.other_keys, rows })
    }

    /// What the device has instead of `row`. `None` where that is the same.
    ///
    /// This agrees with what a comparison reports: it leaves out priorities, and
    /// objects that do not communicate.
    fn difference(&self, row: &PlacedRow) -> Option<String> {
        let subject = Subject::of(row, self.project)?;
        let Some(other) = self.rows.get(&subject) else {
            // A device may have fewer objects than the program declares. One
            // without a row is not secured.
            let is_expected = match row.content {
                RowContent::Object { .. } => false,
                RowContent::ObjectSecurity { flags, .. } => flags != 0,
                _ => true,
            };

            return is_expected.then(|| texts().not_on_device.to_owned());
        };

        match (row.content, other.content) {
            (RowContent::OwnAddress(ours), RowContent::OwnAddress(theirs)) => {
                (ours != theirs).then(|| theirs.to_string())
            }
            (RowContent::GroupKey { .. }, RowContent::GroupKey { .. }) => {
                let has_other = self.other_keys.iter().any(|address| subject == Subject::Address(address.0));

                has_other.then(|| texts().different_key.to_owned())
            }
            (RowContent::ObjectSecurity { flags: ours, .. }, RowContent::ObjectSecurity { flags: theirs, .. }) => {
                (ours != theirs).then(|| object_security(theirs).to_owned())
            }
            (RowContent::Association { sending: ours, .. }, RowContent::Association { sending: theirs, .. }) => {
                (ours != theirs).then(|| role_label(false, theirs).to_owned())
            }
            (
                RowContent::Object { number, flags: ours, size: our_size },
                RowContent::Object { flags: theirs, size: their_size, .. },
            ) => {
                const COMMUNICATION: u8 = 0x04;
                const PRIORITY: u8 = 0x03;

                if (ours | theirs) & COMMUNICATION == 0 {
                    return None;
                }

                let differing = (ours ^ theirs) & !PRIORITY;
                // Without a link it does not matter whether the object may
                // communicate.
                let has_other_flags = match differing {
                    COMMUNICATION => is_linked(self.project, number) || is_linked(self.device, number),
                    differing => differing != 0,
                };
                let other_size = their_size.filter(|size| our_size.is_some_and(|ours| ours != *size));

                let flags = has_other_flags.then(|| flag_text(theirs));
                let size = other_size.map(|size| (texts().data_length)(usize::from(size)));
                let parts: Vec<_> = flags.into_iter().chain(size).collect();

                (!parts.is_empty()).then(|| parts.join(", "))
            }
            _ => None,
        }
    }

    /// The rows only the device has.
    fn more(&self, table: &PlacedTable) -> Vec<&'a PlacedRow> {
        let known: BTreeSet<_> = table.rows.iter().filter_map(|row| Subject::of(row, self.project)).collect();

        self.rows.iter().filter(|(subject, _)| !known.contains(subject)).map(|(_, row)| *row).collect()
    }
}

fn is_linked(tables: &[PlacedTable], number: u16) -> bool {
    tables
        .iter()
        .flat_map(|table| &table.rows)
        .any(|row| matches!(row.content, RowContent::Association { object, unused: false, .. } if object == number))
}

fn role_label(is_unused: bool, is_sending: bool) -> &'static str {
    match (is_unused, is_sending) {
        (true, _) => texts().unused,
        (_, true) => texts().sending,
        _ => texts().listening,
    }
}

/// The letters of the flags that are set, in the order of the columns.
pub fn flag_text(flags: u8) -> String {
    let flags = ComObjectFlags::from_byte(flags);
    let set = [
        flags.communication_enable(),
        flags.read_enable(),
        flags.write_enable(),
        flags.transmission_enable(),
        flags.update_enable(),
        flags.read_on_init(),
    ];

    set.iter().zip(texts().flag_letters).map(|(is_set, letter)| if *is_set { letter } else { "-" }).collect()
}

/// The octets that `image` has of `range`.
fn image_text(image: &Image, range: &ImageRange) -> String {
    let octets = image.covering(range.location, range.size).map(|segment| {
        let start = (range.location.start() - segment.location().start()) as usize;

        segment.data()[start..start + range.size as usize]
            .iter()
            .map(|octet| format!("{octet:02X}"))
            .collect::<Vec<_>>()
    });

    octets.unwrap_or_default().join(" ")
}

/// The rows of `table`. With the `contents` of the device there is a column for
/// what is different there, and the rows that only the device has follow. Their
/// keys go on after those of the project.
fn table_rows(
    part: &PlannedPart,
    table: &PlacedTable,
    names: &Names<'_>,
    shows_keys: bool,
    contents: Option<&DeviceContents>,
    has_only_differences: bool,
) -> Table<usize> {
    let two = contents.and_then(|contents| TwoTables::new(table.kind, &part.tables, contents));
    let more = two.as_ref().map(|two| two.more(table)).unwrap_or_default();
    let device_start = contents
        .and_then(|contents| contents.tables.iter().find(|held| held.kind == table.kind))
        .map(|held| held.range.location);

    let segment = locate(part, &table.range).map(|(index, _)| &part.segments[index]);
    let hidden =
        segment.filter(|_| !shows_keys).map(|segment| key_octets(&segment.placement, segment.size)).unwrap_or_default();
    let place = Column::new("place", texts().place, 120.0);
    let octets = Column::new("octets", texts().octets, 130.0);
    let connection = Column::new("connection", texts().connection, 90.0);
    let address = Column::new("address", texts().address, 90.0);
    let name = Column::new("name", texts().name, 220.0);
    let number = Column::new("number", texts().number, 70.0);

    let flags = texts().flag_letters;
    let (id, own_columns) = match table.kind {
        TableKind::GroupAddresses => ("plan_addresses", vec![connection, address, name]),
        TableKind::Associations => ("plan_associations", vec![
            connection,
            address,
            name,
            number,
            Column::new("object", texts().object, 220.0),
            Column::new("role", texts().role, 90.0),
        ]),
        TableKind::GroupObjects => ("plan_objects", vec![
            number,
            name,
            Column::headed_by("communication", texts().communication, flags[0]),
            Column::headed_by("read", texts().read, flags[1]),
            Column::headed_by("write", texts().write, flags[2]),
            Column::headed_by("transmit", texts().transmit, flags[3]),
            Column::headed_by("update", texts().update, flags[4]),
            Column::headed_by("read_on_init", texts().read_on_init, flags[5]),
            Column::new("priority", texts().priority, 80.0),
            Column::new("length", texts().length, 80.0),
        ]),
        TableKind::Filter => ("plan_filter", vec![address, name]),
        TableKind::GroupKeys => ("plan_keys", vec![connection, address, name]),
        TableKind::SecurityPeers => {
            ("plan_peers", vec![address, name, Column::new("sequence", texts().sequence_number, 130.0)])
        }
        _ => ("plan_object_security", vec![number, name, Column::new("security", texts().data_secure, 90.0)]),
    };

    let mut connections = 0u16;
    let is_of_project = |index| index < table.rows.len();
    let rows = table
        .rows
        .iter()
        .chain(more)
        .enumerate()
        .map(|(index, row)| {
            let start = device_start.filter(|_| !is_of_project(index)).unwrap_or(table.range.location);
            let location = start.offset(i64::from(row.offset));
            let range = ImageRange::new(location, row.length);
            let raw = if is_of_project(index) {
                let octets = segment.and_then(|segment| Some((segment, within(segment, &range)?)));
                octets.map(|(segment, octets)| octet_text(segment, octets, &hidden, 24)).unwrap_or_default()
            } else {
                contents.map(|contents| image_text(&contents.image, &range)).unwrap_or_default()
            };
            let tables = match contents.filter(|_| !is_of_project(index)) {
                Some(contents) => &contents.tables,
                None => &part.tables,
            };
            let mut cells = vec![Cell::numbered(location.start(), place_label(&location)), Cell::text(raw)];

            let group = |address: Option<GroupAddress>| match address {
                Some(address) => {
                    [Cell::numbered(u16::from_be_bytes(address.0), address.to_string()), Cell::text(names.net(address))]
                }
                None => [Cell::text(""), Cell::text("")],
            };
            let count = |number: u16| Cell::numbered(number, number.to_string());
            let check = |on: bool| Cell::icon(on.then_some(icons::ON));

            match row.content {
                RowContent::OwnAddress(address) => {
                    cells.extend([count(0), Cell::text(address.to_string()), Cell::text(texts().own_address)]);
                }
                RowContent::GroupAddress(address) => {
                    connections += 1;
                    if table.kind == TableKind::GroupAddresses {
                        // The number on the device would be taken for one here.
                        cells.push(if is_of_project(index) { count(connections) } else { Cell::text("") });
                    }
                    cells.extend(group(Some(address)));
                }
                RowContent::Association { connection, object, sending, unused } => {
                    cells.push(count(connection));
                    cells.extend(group(connected(tables, connection)));
                    cells.extend([count(object), Cell::text(names.object(object))]);
                    cells.push(Cell::text(role_label(unused, sending)));
                }
                RowContent::Object { number, flags, size } => {
                    let flags = ComObjectFlags::from_byte(flags);
                    cells.extend([count(number), Cell::text(names.object(number))]);
                    cells.extend([
                        check(flags.communication_enable()),
                        check(flags.read_enable()),
                        check(flags.write_enable()),
                        check(flags.transmission_enable()),
                        check(flags.update_enable()),
                        check(flags.read_on_init()),
                    ]);
                    cells.push(Cell::text(priority_label(&format!("{:?}", flags.priority()))));
                    cells.push(match size {
                        Some(bits) => Cell::numbered(bits, (texts().data_length)(usize::from(bits))),
                        None => Cell::text(""),
                    });
                }
                RowContent::GroupKey { connection } => {
                    cells.push(count(connection));
                    cells.extend(group(connected(tables, connection)));
                }
                RowContent::Peer { address, sequence } => {
                    let devices = &names.session.editor().project().devices;
                    let sender = devices.values().find(|device| device.address == Some(address));
                    let name = sender.map(|device| name_or(&device.labels, device.id.as_str())).unwrap_or_default();

                    cells.push(Cell::numbered(u16::from_be_bytes(address.0), address.to_string()));
                    cells.extend([Cell::text(name), Cell::numbered(sequence, sequence.to_string())]);
                }
                RowContent::ObjectSecurity { number, flags } => {
                    cells.extend([count(number), Cell::text(names.object(number)), check(flags != 0)]);
                }
                // One that was added there and not here yet.
                _ => cells.resize(own_columns.len() + 2, Cell::text("")),
            }

            let difference = match &two {
                Some(two) if is_of_project(index) => two.difference(row),
                Some(_) => Some(texts().only_on_device.to_owned()),
                None => None,
            };
            let differs = difference.is_some();
            if two.is_some() {
                cells.insert(1, Cell::text(difference.unwrap_or_default()));
            }

            (differs, Row { key: index, cells })
        })
        .filter(|(differs, _)| *differs || two.is_none() || !has_only_differences)
        .map(|(_, row)| row)
        .collect();

    let device = two.as_ref().map(|_| Column::new("device", texts().device, 150.0));
    // It is what the user looks for, and at the end it would often be out of
    // sight.
    let columns = once(place).chain(device).chain(once(octets)).chain(own_columns).collect();

    Table::new(id, columns, rows)
}

fn step_rows(part: &PlannedPart) -> Table<usize> {
    let columns = vec![
        Column::new("step", texts().step, 60.0),
        Column::headed_by("security", texts().only_secured, icons::SECURITY),
        Column::new("operation", texts().operation, 150.0),
        Column::new("effect", texts().effect, 340.0),
        Column::new("octets", texts().octets, 80.0),
        Column::new("services", texts().services, 80.0),
        Column::new("applies_to", texts().applies_to, 100.0),
        Column::new("attributes", texts().attributes, 400.0),
    ];
    let rows = part.procedure.rows.iter().enumerate().map(|(index, step)| Row {
        key: index,
        cells: vec![
            Cell::numbered(index as u64, (index + 1).to_string()),
            Cell::icon(step.secure_only.then_some(icons::SECURED)),
            Cell::text(step.operation),
            Cell::text(step.step.to_string()),
            match step.transfer {
                Some(range) => Cell::numbered(range.size, range.size.to_string()),
                None => Cell::text(""),
            },
            match part.rehearsal.as_ref().and_then(|rehearsal| rehearsal.steps.get(index)) {
                Some(step) => Cell::numbered(step.services.len() as u64, step.services.len().to_string()),
                None => Cell::text(""),
            },
            Cell::text(&step.sections),
            Cell::text(&step.summary),
        ],
    });

    Table::new("plan_steps", columns, rows.collect())
}

/// The devices whose plans the views in sight need.
pub fn devices<'a>(views: impl Iterator<Item = &'a PlanView>) -> BTreeSet<ProjectDeviceId> {
    views.map(|view| view.device.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameter(offset: u32, bit_offset: u8, size_bits: u16) -> MemoryAnnotation {
        MemoryAnnotation { offset, bit_offset, size_bits, name: String::new(), param_id: String::new() }
    }

    fn segment(data: Vec<u8>) -> MemorySegment {
        MemorySegment {
            id: "segment".into(),
            placement: ResourceLocation::standard_memory(0x4000),
            address: 0x4000,
            size: data.len() as u32,
            memory_type: None,
            mask: vec![0xFF; data.len()],
            data,
            annotations: Vec::new(),
            annotation_index: Vec::new(),
            recorded: Vec::new(),
            recorded_mask: Vec::new(),
        }
    }

    #[test]
    fn a_parameter_is_read_from_its_bits() {
        let segment = segment(vec![0b1010_0110, 0x12, 0x34, 0xFF]);

        assert_eq!(bits_label(&parameter(0, 0, 3)), "7–5");
        assert_eq!(parameter_value(&segment, &parameter(0, 0, 3)), "5h  5");
        assert_eq!(bits_label(&parameter(0, 6, 1)), "1");
        assert_eq!(parameter_value(&segment, &parameter(0, 6, 1)), "1h  1");
        assert_eq!(bits_label(&parameter(1, 0, 16)), "");
        assert_eq!(parameter_value(&segment, &parameter(1, 0, 16)), "1234h  4660");
        // Over the end of an octet.
        assert_eq!(bits_label(&parameter(0, 6, 4)), "1…");
        assert_eq!(parameter_value(&segment, &parameter(0, 6, 4)), "8h  8");
    }

    #[test]
    fn a_range_is_cut_to_the_segment() {
        let segment = segment(vec![0; 16]);
        let octets = |start, size| within(&segment, &ImageRange::new(ResourceLocation::standard_memory(start), size));

        assert_eq!(octets(0x4004, 4), Some(4..8));
        assert_eq!(octets(0x3FFE, 4), Some(0..2));
        assert_eq!(octets(0x400E, 8), Some(14..16));
        assert_eq!(octets(0x4010, 8), None);
        assert_eq!(octets(0x3000, 8), None);
        assert_eq!(within(&segment, &ImageRange::new(ResourceLocation::relative_memory(1, 0x4000), 4)), None);
    }

    #[test]
    fn hidden_octets_are_not_spelled_out() {
        let mut segment = segment(vec![1, 2, 3, 4]);
        segment.mask[3] = 0;

        assert_eq!(octet_text(&segment, 0..4, std::slice::from_ref(&(1..3)), 16), "01 •• •• ··");
        assert_eq!(octet_text(&segment, 0..4, &[], 2), "01 02 …");
    }
}
