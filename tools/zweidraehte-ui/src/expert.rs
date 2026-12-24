//! What a download of a device would do, octet by octet and step by step.
//!
//! These tabs of a device are for looking into the tools themselves, and are
//! there only in the expert mode. They show plans and change nothing. The
//! plan is made on another thread from the project as it is edited, so a
//! view may show the one before for a moment.

use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::Arc;

use eframe::egui::{Align, Button, CentralPanel, Frame, Grid, Label, Layout, Panel, RichText, ScrollArea, Ui};
use zweidraehte_download::build::{PlacedRow, PlacedTable, RowContent, TableKind, key_octets};
use zweidraehte_download::interp::{Rehearsal, Service};
use zweidraehte_download::{AddressSpace, ImageRange, ResourceLocation};
use zweidraehte_editor::Session;
use zweidraehte_editor::product::{ComObjectRow, DownloadPlan, MemoryAnnotation, MemorySegment, PlannedPart, Recorded};
use zweidraehte_project::{LoadedPart, ProjectDeviceId};
use zweidraehte_proto::address::GroupAddress;
use zweidraehte_proto::com_object::ComObjectFlags;

use crate::columns::Column;
use crate::contents::{name_or, priority_label};
use crate::hex::{Hex, Owner};
use crate::icons;
use crate::language::texts;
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

/// Some bits of a segment that belong to one thing.
struct Region {
    octets: Range<usize>,
}

pub struct PlanView {
    aspect: Aspect,
    device: ProjectDeviceId,
    plan: Option<Arc<DownloadPlan>>,
    part: LoadedPart,
    shows_keys: bool,

    // Memory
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
        let Some(plan) = session.editor().download_plan(&self.device) else { return };
        if self.plan.as_ref().is_some_and(|shown| Arc::ptr_eq(shown, plan)) {
            return;
        }

        self.plan = Some(plan.clone());
        self.arrange(session);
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
                self.places = places(part);
                self.arrange_segment(part, &names)
            }
            Aspect::Tables => {
                if part.tables.iter().all(|table| table.kind != self.table) {
                    self.table = part.tables.first().map_or(TableKind::GroupAddresses, |table| table.kind);
                }

                let table = part.tables.iter().find(|table| table.kind == self.table);
                table.map_or_else(
                    || Table::new("plan_no_table", Vec::new(), Vec::new()),
                    |table| table_rows(part, table, &names, self.shows_keys),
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

        let Some(segment) = part.segments.get(self.segment) else {
            return Table::new("plan_memory", region_columns(), Vec::new());
        };
        self.owners = vec![Owner::Unknown; segment.data.len()];
        if !self.shows_keys {
            self.hidden = key_octets(&segment.placement, segment.size);
        }

        let (regions, rows) = regions(part, segment, names, &self.hidden);
        for (owner, region) in &regions {
            for octet in &mut self.owners[region.octets.clone()] {
                *octet = (*octet).max(*owner);
            }
        }
        self.regions = regions.into_iter().map(|(_, region)| region).collect();

        // Octets marked in a segment that got shorter are gone.
        let length = segment.data.len();
        self.marked = self.marked.take().filter(|marked| marked.end <= length);
        self.cursor = self.cursor.filter(|cursor| *cursor < length);

        Table::new("plan_memory", region_columns(), rows).sorted_by(1)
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

        let Some(segment) = part.segments.get(self.segment) else {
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
            bar(ui, palette.stripe, |ui| self.show_octet(ui, part, segment));

            let hex = Hex {
                segment,
                owners: &self.owners,
                hidden: &self.hidden,
                marked: self.marked.clone(),
                cursor: self.cursor,
                is_compared: part.is_recorded,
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
    fn show_octet(&self, ui: &mut Ui, part: &PlannedPart, segment: &MemorySegment) {
        let palette = Palette::from_ui(ui);

        let Some(offset) = self.cursor else {
            ui.weak(if part.is_recorded { texts().differences_are_underlined } else { texts().choose_octet });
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

        if part.is_recorded {
            let recorded = if segment.recorded_mask[offset] == 0 {
                texts().not_known.to_owned()
            } else {
                format!("{:02X}h", segment.recorded[offset])
            };
            let differs = segment.compared(offset) != Some(Recorded::Same);
            let colour = if differs { palette.warning } else { palette.text_weak };
            ui.colored_label(colour, format!("{} {recorded}", texts().last_download));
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
                    let row = &table.rows[index];
                    target = Some(ImageRange::new(table.range.location.offset(i64::from(row.offset)), row.length));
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

fn table_label(kind: TableKind) -> &'static str {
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

/// The address a connection number of `part` stands for.
fn connected(part: &PlannedPart, connection: u16) -> Option<GroupAddress> {
    let table = part.tables.iter().find(|table| table.kind == TableKind::GroupAddresses)?;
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

/// The segments, and in each the parts of the program and the tables.
fn places(part: &PlannedPart) -> Vec<Node<Place>> {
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

            Node::new(Place::Segment(index), icons::MEMORY, place_label(&segment.placement))
                .with_count(segment.size as usize)
                .with_children(inside.into_iter().map(|(_, node)| node).collect())
        })
        .collect()
}

fn region_columns() -> Vec<Column> {
    vec![
        Column::of_icons(),
        Column::new("place", texts().place, 110.0),
        Column::new("bits", texts().bits, 60.0),
        Column::new("length", texts().length, 80.0),
        Column::new("name", texts().name, 320.0),
        Column::new("octets", texts().octets, 160.0),
        Column::new("id", texts().identifier, 220.0).on_demand(),
    ]
}

/// Everything known about `segment`, in the order of its octets.
fn regions(
    part: &PlannedPart,
    segment: &MemorySegment,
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
        id: String,
    }

    let whole = |owner, octets: Range<usize>, name: String, id: String| Found {
        owner,
        bits: String::new(),
        length: octet_count(octets.len() as u32),
        name,
        value: octet_text(segment, octets.clone(), hidden, 16),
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
                let name = format!("{label}: {}", row_text(part, row, names));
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
                Cell::text(&found.id),
            ],
        }
    });
    let rows = rows.collect();

    (found.into_iter().map(|found| (found.owner, Region { octets: found.octets })).collect(), rows)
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
fn row_text(part: &PlannedPart, row: &PlacedRow, names: &Names<'_>) -> String {
    let address = |connection| connected(part, connection).map(|address| address.to_string()).unwrap_or_default();

    match row.content {
        RowContent::OwnAddress(_) => texts().own_address.to_owned(),
        RowContent::GroupAddress(address) => format!("{address} {}", names.net(address)),
        RowContent::Association { connection, object, unused, .. } if !unused => {
            format!("{} → {object} {}", address(connection), names.object(object))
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

fn table_rows(part: &PlannedPart, table: &PlacedTable, names: &Names<'_>, shows_keys: bool) -> Table<usize> {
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
    let rows = table
        .rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let location = table.range.location.offset(i64::from(row.offset));
            let raw = segment
                .and_then(|segment| {
                    let octets = within(segment, &ImageRange::new(location, row.length))?;

                    Some(octet_text(segment, octets, &hidden, 24))
                })
                .unwrap_or_default();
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
                        cells.push(count(connections));
                    }
                    cells.extend(group(Some(address)));
                }
                RowContent::Association { connection, object, sending, unused } => {
                    cells.push(count(connection));
                    cells.extend(group(connected(part, connection)));
                    cells.extend([count(object), Cell::text(names.object(object))]);
                    cells.push(Cell::text(match (unused, sending) {
                        (true, _) => texts().unused,
                        (_, true) => texts().sending,
                        _ => texts().listening,
                    }));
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
                    cells.extend(group(connected(part, connection)));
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

            Row { key: index, cells }
        })
        .collect();

    let columns = [place, octets].into_iter().chain(own_columns).collect();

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
