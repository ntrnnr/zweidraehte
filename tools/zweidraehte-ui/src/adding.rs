//! The dialog that adds things to a project, any number of them at once.
//!
//! Each row stands for one or more things of one kind. How they are numbered
//! is chosen for all rows together, and a list shows what comes of it before
//! anything is added.

use std::collections::BTreeSet;

use eframe::egui::{ComboBox, DragValue, Id, RichText, TextEdit, Ui, Vec2, Widget, vec2};
use zweidraehte_editor::catalog::{CatalogPlacement, NewDevice, is_coupler, media};
use zweidraehte_editor::identifier::identifier_for;
use zweidraehte_editor::topology::{TopologyAction, TopologyDefaults};
use zweidraehte_editor::{Session, error_message};
use zweidraehte_ets_files::archive::{PackageCatalogLeaf, PackageCatalogSelector};
use zweidraehte_ets_files::schema::CouplerCapability;
use zweidraehte_project::{
    AuthoredProject, DraftNet, FunctionDraft, FunctionId, GroupRange, GroupRangeDraft, Labels, LineDraft, Medium,
    NetId, NetSecurityPolicy, ProjectDeviceId, SegmentDraft, SegmentRef, SpaceDraft, SpaceId, SpaceKind, Task,
    TradeDraft, TradeId,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::catalog::{self, media_label};
use crate::contents::{label_of, medium_label, range_of, segments, space_kind_label};
use crate::data_types::{Chosen, DataTypePicker};
use crate::dialog::{self, Choice, Heading, show_list};
use crate::functions;
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::picker::{Look, Picker};
use crate::properties::rooms;
use crate::structure::{Addition, DevicePlace};
use crate::theme::{Palette, strong};
use crate::widgets::icon_button;

const WIDTH: f32 = 600.0;
/// With a column for products, whose names are long.
const WIDE: f32 = 800.0;
const ROW_HEIGHT: f32 = 32.0;
const FIELD_HEIGHT: f32 = 26.0;
const GAP: f32 = 8.0;
const COUNT_WIDTH: f32 = 64.0;
const KIND_WIDTH: f32 = 200.0;
const PRODUCT_WIDTH: f32 = 340.0;
const PRODUCT_LIST_WIDTH: f32 = 560.0;
const BUTTONS_WIDTH: f32 = 76.0;
const PREVIEW_HEIGHT: f32 = 120.0;

/// How many one row can stand for.
const MOST: usize = 256;

// ================================================================================
// Names and numbers
// ================================================================================

/// The numbers that things of one kind can have in the place they go into.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Numbers {
    /// Where to begin when nothing is there. A lower one can be asked for.
    first: u8,
    last: u8,
    /// Those that are in use, so that no new one is put there unasked.
    used: BTreeSet<u8>,
    /// Those of them that cannot be added once more. A group that only has
    /// addresses in it can still be given its name.
    taken: BTreeSet<u8>,
    /// What goes ahead of the number, such as `1/0/`.
    prefix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Numbering {
    /// Into the gaps, from the lowest on.
    Fill,
    /// Behind the highest.
    Append,
    /// From a number that is typed.
    StartAt,
}

impl Numbers {
    /// `None` for what has no number. That of a device is the last part of its
    /// address.
    fn of(project: &AuthoredProject, addition: &Addition) -> Option<Self> {
        let nets = || project.nets.values().map(|net| net.address);
        let ranges = || project.group_ranges.keys().copied();

        Some(match addition {
            Addition::Space(_) | Addition::Function(_) | Addition::Trade(_) | Addition::Task => return None,
            Addition::Devices(DevicePlace { at, .. }) => at.map(|at| Self::of_devices(project, at)).unwrap_or_default(),
            Addition::Segments(line) => {
                let areas = project.topology_tree();
                let lines = areas.iter().flat_map(|area| &area.lines);
                let on_line = lines.filter(|other| (other.area, other.number) == (line.area, line.line));
                let taken: BTreeSet<_> =
                    on_line.flat_map(|line| &line.segments).map(|segment| segment.at.segment).collect();
                let prefix = format!("{}.{}/", line.area, line.line);
                Self { first: 1, last: u8::MAX, used: taken.clone(), taken, prefix }
            }
            Addition::Area => {
                let taken: BTreeSet<_> = project.topology_tree().iter().map(|area| area.number).collect();
                Self { first: 1, last: 15, used: taken.clone(), taken, prefix: String::new() }
            }
            Addition::Line(area) => {
                let areas = project.topology_tree();
                let lines = areas.iter().filter(|other| other.number == *area).flat_map(|area| &area.lines);
                let taken: BTreeSet<_> = lines.map(|line| line.number).collect();
                Self { first: 1, last: 15, used: taken.clone(), taken, prefix: format!("{area}.") }
            }
            Addition::MainGroup => {
                let taken = ranges().filter(|range| range.middle().is_none()).map(GroupRange::main).collect();
                let used = ranges().map(GroupRange::main).chain(nets().map(|net| net.main_group())).collect();
                Self { first: 0, last: 31, used, taken, prefix: String::new() }
            }
            Addition::MiddleGroup(main) => {
                let taken: BTreeSet<_> =
                    ranges().filter(|range| range.main() == *main).filter_map(GroupRange::middle).collect();
                let of_nets = nets().filter(|net| net.main_group() == *main).map(|net| net.middle_group());
                let used = taken.iter().copied().chain(of_nets).collect();
                Self { first: 0, last: 7, used, taken, prefix: format!("{main}/") }
            }
            Addition::Net(range) => {
                let of_range = nets().filter(|net| range_of(*net) == *range);
                let mut taken: BTreeSet<_> = of_range.map(|net| net.sub_group8()).collect();
                let middle = range.middle().unwrap_or_default();
                // The address of a broadcast, and of no group.
                if (range.main(), middle) == (0, 0) {
                    taken.insert(0);
                }
                Self {
                    first: 1,
                    last: u8::MAX,
                    used: taken.clone(),
                    taken,
                    prefix: format!("{}/{middle}/", range.main()),
                }
            }
        })
    }

    /// The addresses on the line of `at`, which its segments share. Those that
    /// KNX/IP devices have for their tunnels are in use as well.
    fn of_devices(project: &AuthoredProject, at: SegmentRef) -> Self {
        let addresses = project.devices.values().flat_map(|device| {
            let additional = device.ip.iter().flat_map(|ip| &ip.additional_individual_addresses);
            additional.chain([&device.address])
        });
        let on_line = addresses.filter(|address| (address.area(), address.line()) == (at.area, at.line));
        let taken: BTreeSet<_> = on_line.map(|address| address.device()).collect();

        Self { first: 1, last: u8::MAX, used: taken.clone(), taken, prefix: format!("{}.{}.", at.area, at.line) }
    }

    /// What to propose for [`Numbering::StartAt`]; nothing where all are used.
    fn first_free(&self) -> String {
        let free = self.assign(1, Numbering::Fill, "").ok();

        free.and_then(|free| free.first().map(u8::to_string)).unwrap_or_default()
    }

    /// Numbers for `count` things, or why there are none. `start` is what was
    /// typed for [`Numbering::StartAt`].
    fn assign(&self, count: usize, numbering: Numbering, start: &str) -> Result<Vec<u8>, String> {
        let from = match numbering {
            Numbering::Fill => u16::from(self.first),
            Numbering::Append => self.used.last().map_or(u16::from(self.first), |last| u16::from(*last) + 1),
            Numbering::StartAt => {
                let start = start.trim();
                let number: u16 = start.parse().map_err(|_| (texts().no_number)(start))?;
                if number > u16::from(self.last) {
                    return Err((texts().between)("0", &self.last.to_string()));
                }

                number
            }
        };

        let is_free = |number: &u8| numbering != Numbering::Fill || !self.used.contains(number);
        let numbers: Vec<u8> =
            (from..=u16::from(self.last)).filter_map(|n| u8::try_from(n).ok()).filter(is_free).take(count).collect();

        if let Some(taken) = numbers.iter().find(|number| self.taken.contains(number)) {
            return Err((texts().exists_already)(&format!("{}{taken}", self.prefix)));
        }
        if numbers.len() < count {
            return Err(texts().too_few_numbers.to_owned());
        }

        Ok(numbers)
    }
}

/// `count` names made from one. They count on from a number at the end of
/// `name`, as wide as it is, or else from one.
fn numbered(name: &str, count: usize) -> Vec<String> {
    if count == 1 {
        return vec![name.to_owned()];
    }

    let words = name.trim_end_matches(|character: char| character.is_ascii_digit());
    let digits = &name[words.len()..];

    match digits.parse::<u32>() {
        Ok(first) => {
            let width = digits.len();
            (0..count).map(|index| format!("{words}{:0width$}", u64::from(first) + index as u64)).collect()
        }
        Err(_) => (1..=count).map(|number| format!("{name} {number}")).collect(),
    }
}

// ================================================================================
// The form
// ================================================================================

/// Which of the values applies depends on what is added.
#[derive(Debug)]
struct Row {
    /// Stays with the row when others come and go, for the sake of the focus.
    key: usize,
    name: String,
    count: usize,
    space_kind: SpaceKind,
    function_kind: String,
    medium: Medium,
    data_type: Option<String>,
    data_types: DataTypePicker,
    /// That of a device, or of the coupler of a segment.
    product: Option<PackageCatalogSelector>,
    products: Picker,
    /// The name that the row got from its product. It goes with another
    /// product, unless something else was typed.
    given_name: String,
}

/// The name is asked for before the thing exists, since the project file
/// refers to it by an identifier that is made from the name and stays.
#[derive(Debug)]
pub struct AddForm {
    addition: Addition,
    title: String,
    rows: Vec<Row>,
    next_key: usize,
    numbers: Option<Numbers>,
    numbering: Numbering,
    start: String,
    /// Why the project did not take them.
    problem: Option<String>,
    /// The name of this row is what there is to type next.
    wants_focus: Option<usize>,
}

/// One thing to be added.
struct Planned<'a> {
    row: &'a Row,
    name: String,
    /// Zero where there are no numbers.
    number: u8,
    /// The address of the coupler of a segment, and the medium behind it.
    coupler: Option<(IndividualAddress, Medium)>,
}

impl AddForm {
    pub fn new(session: &Session, addition: Addition) -> Self {
        let project = session.editor().project();

        // What is usually in the space it goes into.
        let outside = match &addition {
            Addition::Space(Some(id)) => project.spaces.get(id).map(|space| space.kind),
            _ => None,
        };
        let space_kind = match outside {
            None => SpaceKind::Building,
            Some(SpaceKind::Building | SpaceKind::BuildingPart) => SpaceKind::Floor,
            Some(_) => SpaceKind::Room,
        };

        let title = match addition.parent() {
            Item::Project => addition.label().to_owned(),
            parent => format!("{}: {}", addition.label(), label_of(session, &parent).1),
        };
        let numbers = Numbers::of(project, &addition);
        let start = numbers.as_ref().map(Numbers::first_free).unwrap_or_default();
        let row = |key, product| {
            Row {
                key,
                name: String::new(),
                count: 1,
                space_kind,
                function_kind: functions::CUSTOM.to_owned(),
                medium: Medium::Tp1,
                data_type: None,
                data_types: DataTypePicker::default(),
                product: None,
                products: Picker::default(),
                given_name: String::new(),
            }
            .made_of(session, product)
        };

        let products = if let Addition::Devices(devices) = &addition { devices.products.clone() } else { Vec::new() };
        let mut rows: Vec<_> = products.into_iter().enumerate().map(|(key, product)| row(key, Some(product))).collect();
        if rows.is_empty() {
            rows.push(row(0, None));
        }

        Self {
            addition,
            title,
            next_key: rows.len(),
            rows,
            numbers,
            numbering: Numbering::Fill,
            start,
            problem: None,
            wants_focus: Some(0),
        }
    }

    /// The line that devices go onto.
    pub fn line(&self) -> Option<SegmentRef> {
        if let Addition::Devices(DevicePlace { at, .. }) = &self.addition { *at } else { None }
    }

    fn takes_products(&self) -> bool {
        matches!(self.addition, Addition::Devices(_) | Addition::Segments(_))
    }

    /// What the rows come to.
    fn plan(&self, session: &Session) -> Result<Vec<Planned<'_>>, String> {
        let named = self.rows.iter().flat_map(|row| {
            let names = numbered(row.name.trim(), row.count);
            names.into_iter().map(move |name| Planned { row, name, number: 0, coupler: None })
        });
        let mut planned: Vec<_> = named.collect();

        if let Some(numbers) = &self.numbers {
            // The coupler of a line belongs at its head, which is no gap to be
            // filled by anything else.
            let is_coupler = |planned: &Planned<'_>| planned.row.leaf(session).is_some_and(is_coupler);
            let head = planned.iter().position(is_coupler).filter(|_| {
                let is_line = self.line().is_some_and(|at| at.is_main());
                is_line && self.numbering == Numbering::Fill && !numbers.used.contains(&0)
            });

            let count = planned.len() - usize::from(head.is_some());
            let assigned = numbers.assign(count, self.numbering, &self.start)?;
            let others = planned.iter_mut().enumerate().filter(|(index, _)| Some(*index) != head);
            for ((_, planned), number) in others.zip(assigned) {
                planned.number = number;
            }
        }

        match &self.addition {
            Addition::Devices(_) => self.check_devices(session)?,
            Addition::Segments(line) => plan_couplers(session, *line, &mut planned)?,
            _ => {}
        }

        Ok(planned)
    }

    /// Whether the products can be on the line that is chosen.
    fn check_devices(&self, session: &Session) -> Result<(), String> {
        let at = self.line().ok_or(texts().no_line_yet)?;
        let line = session.editor().project().segment(at).ok_or(texts().is_gone)?;

        for leaf in self.rows.iter().filter_map(|row| row.leaf(session)) {
            if !media(leaf).contains(&line.medium) {
                return Err((texts().made_for)(&leaf.name, &media_label(leaf), medium_label(line.medium)));
            }
        }

        Ok(())
    }

    /// Whether every product is known to load, or why one does not.
    fn products_load(&self, session: &Session) -> Result<bool, String> {
        let mut are_read = true;
        for product in self.rows.iter().filter_map(|row| row.product.as_ref()) {
            match session.catalog_product(product) {
                Some(Ok(_)) => {}
                Some(Err(reason)) => return Err(reason.to_owned()),
                None => are_read = false,
            }
        }

        Ok(are_read)
    }

    /// Returns whether to add them, once that is decided.
    pub fn show(&mut self, ui: &mut Ui, session: &mut Session) -> Option<bool> {
        for product in self.rows.iter().filter_map(|row| row.product.as_ref()) {
            // One that failed stays so while the dialog is open.
            if session.catalog_product(product).is_none() {
                session.load_catalog_product(product);
            }
        }
        let session = &*session;

        let takes_products = self.takes_products();
        let is_complete = |row: &Row| !row.name.trim().is_empty() && (row.product.is_some() || !takes_products);
        let can_add =
            self.rows.iter().all(is_complete) && self.plan(session).is_ok() && self.products_load(session) == Ok(true);
        let choices = [Choice { text: texts().add, answer: true, is_enabled: can_add }];

        let title = self.title.clone();
        let heading =
            Heading { id: "adding", icon: icons::ADD, title: &title, width: if takes_products { WIDE } else { WIDTH } };
        let answer = dialog::show(ui, &heading, &choices, false, |ui| {
            self.show_rows(ui, session);
            if matches!(self.addition, Addition::Devices(_)) {
                ui.add_space(8.0);
                self.show_place(ui, session.editor().project());
            }
            if self.numbers.is_some() {
                ui.add_space(8.0);
                self.show_numbering(ui);
            }
            ui.add_space(8.0);
            self.show_plan(ui, session);
        });

        answer.or((can_add && dialog::is_entered(ui)).then_some(true))
    }

    fn show_rows(&mut self, ui: &mut Ui, session: &Session) {
        let kind = match self.addition {
            Addition::Space(_) => Some(texts().kind),
            Addition::Line(_) => Some(texts().medium),
            Addition::Net(_) => Some(texts().data_type),
            Addition::Devices(_) => Some(texts().product),
            Addition::Segments(_) => Some(texts().coupler),
            Addition::Function(_) => Some(texts().function_kind),
            Addition::Area | Addition::MainGroup | Addition::MiddleGroup(_) => None,
            Addition::Trade(_) | Addition::Task => None,
        };
        let kind_width = if self.takes_products() { PRODUCT_WIDTH } else { KIND_WIDTH };
        let kind_room = if kind.is_some() { kind_width + GAP } else { 0.0 };
        let name_width = ui.available_width() - COUNT_WIDTH - kind_room - BUTTONS_WIDTH - 2.0 * GAP;

        let (name_label, count_label, kind_label) = line(ui, |ui| {
            let name = cell(ui, name_width, |ui| ui.label(strong(texts().name)).id);
            let count = cell(ui, COUNT_WIDTH, |ui| ui.label(strong(texts().count)).id);
            let kind = kind.map(|kind| cell(ui, kind_width, |ui| ui.label(strong(kind)).id));

            (name, count, kind)
        });

        let (mut added, mut removed) = (None, None);
        let is_only = self.rows.len() == 1;

        for (index, row) in self.rows.iter_mut().enumerate() {
            let wants_focus = self.wants_focus == Some(row.key);

            ui.push_id(row.key, |ui| {
                line(ui, |ui| {
                    cell(ui, name_width, |ui| {
                        let name = TextEdit::singleline(&mut row.name).desired_width(f32::INFINITY).ui(ui);
                        if wants_focus {
                            name.request_focus();
                        }
                        name.labelled_by(name_label);
                    });
                    cell(ui, COUNT_WIDTH, |ui| {
                        let count = DragValue::new(&mut row.count).range(1..=MOST).speed(0.1);
                        ui.add_sized(vec2(COUNT_WIDTH, FIELD_HEIGHT), count).labelled_by(count_label);
                    });
                    if let Some(label) = kind_label {
                        cell(ui, kind_width, |ui| row.show_kind(ui, &self.addition, label, session));
                    }

                    cell(ui, BUTTONS_WIDTH, |ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        if icon_button(ui, true, icons::ADD, texts().add_row).clicked() {
                            added = Some(index);
                        }
                        if icon_button(ui, !is_only, icons::REMOVE, texts().remove_row).clicked() {
                            removed = Some(index);
                        }
                    });
                });
            });
        }
        self.wants_focus = None;

        if let Some(index) = added {
            let like = &self.rows[index];
            let row = Row {
                key: self.next_key,
                name: String::new(),
                count: 1,
                space_kind: like.space_kind,
                function_kind: like.function_kind.clone(),
                medium: like.medium,
                data_type: like.data_type.clone(),
                data_types: DataTypePicker::default(),
                product: None,
                products: Picker::default(),
                given_name: String::new(),
            };
            self.wants_focus = Some(row.key);
            self.next_key += 1;
            self.rows.insert(index + 1, row);
        }
        if let Some(index) = removed {
            self.rows.remove(index);
        }
    }

    /// The line and the room that all devices go to.
    fn show_place(&mut self, ui: &mut Ui, project: &AuthoredProject) {
        let Addition::Devices(place) = &mut self.addition else { return };
        let before = place.at;

        let lines = segments(project).into_iter().map(|(name, at)| (name, Some(at))).collect();
        line(ui, |ui| {
            let width = (ui.available_width() - GAP) / 2.0;
            choose(ui, texts().line, width, lines, &mut place.at);
            choose(ui, texts().room, width, rooms(project), &mut place.room);
        });

        if place.at != before {
            let numbers = Numbers::of(project, &self.addition);
            self.start = numbers.as_ref().map(Numbers::first_free).unwrap_or_default();
            self.numbers = numbers;
        }
    }

    fn show_numbering(&mut self, ui: &mut Ui) {
        let Some(numbers) = &self.numbers else { return };

        ui.label(strong(texts().numbering));
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            ui.radio_value(&mut self.numbering, Numbering::Fill, texts().fill_gaps);
            ui.radio_value(&mut self.numbering, Numbering::Append, texts().append);

            ui.spacing_mut().item_spacing.x = 4.0;
            let label = ui.radio_value(&mut self.numbering, Numbering::StartAt, texts().start_at).id;
            ui.label(RichText::new(&numbers.prefix).weak());
            let start = TextEdit::singleline(&mut self.start).desired_width(44.0).ui(ui).labelled_by(label);

            // Whoever types a number wants it used.
            if start.changed() {
                self.numbering = Numbering::StartAt;
            }
        });
    }

    fn show_plan(&self, ui: &mut Ui, session: &Session) {
        let palette = Palette::from_ui(ui);
        let prefix = self.numbers.as_ref().map(|numbers| numbers.prefix.as_str());

        match self.plan(session) {
            Ok(planned) => {
                let coupler = |planned: &Planned<'_>| {
                    let (address, medium) = planned.coupler?;
                    let name = planned.row.leaf(session)?.name.as_str();
                    let coupler = (texts().with_coupler)(&address.to_string(), name);

                    Some(format!(" ({}), {coupler}", medium_label(medium)))
                };
                let list: Vec<_> = planned
                    .iter()
                    .map(|planned| match prefix {
                        Some(prefix) => {
                            let coupler = coupler(planned).unwrap_or_default();
                            format!("{prefix}{} {}{coupler}", planned.number, planned.name)
                        }
                        None => planned.name.clone(),
                    })
                    .collect();

                ui.label(strong((texts().to_be_added)(list.len())));
                show_list(ui, "planned", PREVIEW_HEIGHT, &list);
            }
            Err(problem) => _ = ui.colored_label(palette.error, problem),
        }

        match self.products_load(session) {
            Ok(true) => {}
            Ok(false) => _ = ui.weak(texts().reading_product),
            Err(reason) => _ = ui.colored_label(palette.error, reason),
        }
        let may_not_couple = |row: &Row| {
            let capabilities = row.leaf(session).map(|leaf| CouplerCapability::parse_list(&leaf.coupler_capabilities));
            capabilities.is_some_and(|capabilities| !capabilities.contains(&CouplerCapability::SegmentCoupler))
        };
        if matches!(self.addition, Addition::Segments(_)) && self.rows.iter().any(may_not_couple) {
            ui.colored_label(palette.warning, texts().may_not_couple);
        }

        if let Some(problem) = &self.problem {
            ui.colored_label(palette.error, problem);
        }
    }

    // ================================================================================
    // Adding
    // ================================================================================

    /// Add what is planned, as one step to undo, and return the first of it.
    /// What the project has against it is shown in the dialog.
    pub fn apply(&mut self, session: &mut Session) -> Option<Item> {
        match self.add(session) {
            Ok(item) => item,
            Err(problem) => {
                self.problem = Some(problem);
                None
            }
        }
    }

    fn add(&self, session: &mut Session) -> Result<Option<Item>, String> {
        let planned = self.plan(session)?;
        let done = match planned.as_slice() {
            [only] => (texts().added_named)(&only.name),
            several => (texts().added_count)(several.len()),
        };
        let labels = |name: &str| Labels { name: Some(name.to_owned()), ..Labels::default() };

        // Each of these is an edit that sees the ones before it.
        if self.takes_products() {
            let first = session.in_one_step(done, |session| {
                let added = planned.iter().map(|planned| self.add_with_product(session, planned));
                added.collect::<Result<Vec<_>, _>>()
            })?;

            return Ok(first.into_iter().next());
        }

        let editor = session.editor_mut();
        let (first, result) = match &self.addition {
            Addition::Devices(_) | Addition::Segments(_) => return Ok(None),
            Addition::Space(parent) => {
                let mut taken: BTreeSet<String> = editor.project().spaces.keys().map(ToString::to_string).collect();
                let drafts: Vec<_> = planned
                    .iter()
                    .map(|planned| {
                        let kind = planned.row.space_kind;
                        let id = identifier_for(&planned.name, kind.as_str(), |id| taken.contains(id));
                        taken.insert(id.clone());
                        let id = SpaceId::new(id).expect("an identifier was made");

                        SpaceDraft { id, kind, labels: labels(&planned.name), details: Default::default() }
                    })
                    .collect();

                let edits = drafts
                    .iter()
                    .map(|draft| move |project: &AuthoredProject| project.render_space_add(parent.as_ref(), draft));
                let result = editor.edit_project_in_turn(done, edits);

                (drafts.first().map(|draft| Item::Space(draft.id.clone())), result)
            }

            Addition::Area => {
                let actions = planned.iter().map(|planned| {
                    |_: &AuthoredProject| TopologyAction::AddArea { number: planned.number, name: planned.name.clone() }
                });
                let result = editor.apply_topology_in_turn(done, actions);

                (planned.first().map(|planned| Item::Area(planned.number)), result)
            }

            Addition::Line(area) => {
                // Each gets a domain that the lines before it do not have.
                let actions = planned.iter().map(|planned| {
                    |project: &AuthoredProject| {
                        let medium = planned.row.medium;
                        let defaults = TopologyDefaults::for_project(project);
                        let domain = defaults.domains.iter().find(|(of, _)| *of == medium);
                        let draft = LineDraft {
                            number: planned.number,
                            name: planned.name.clone(),
                            medium,
                            domain: domain.map(|(_, domain)| *domain),
                            ip: defaults.ip.filter(|_| medium == Medium::Ip),
                        };

                        TopologyAction::AddLine { area: *area, draft }
                    }
                });
                let result = editor.apply_topology_in_turn(done, actions);

                (planned.first().map(|planned| Item::Segment(SegmentRef::main(*area, planned.number))), result)
            }

            Addition::MainGroup | Addition::MiddleGroup(_) => {
                let ranges: Vec<_> = planned
                    .iter()
                    .map(|planned| {
                        let range = match self.addition {
                            Addition::MiddleGroup(main) => GroupRange::new(main, Some(planned.number)),
                            _ => GroupRange::new(planned.number, None),
                        };

                        (range.expect("only numbers of groups are given out"), planned.name.as_str())
                    })
                    .collect();

                let edits = ranges.iter().map(|(range, name)| {
                    move |project: &AuthoredProject| {
                        let name = Some((*name).to_owned());

                        project
                            .render_group_range_update(&GroupRangeDraft { name, ..project.group_range_draft(*range) })
                    }
                });
                let result = editor.edit_project_in_turn(done, edits);

                (ranges.first().map(|(range, _)| Item::Range(*range)), result)
            }

            Addition::Net(range) => {
                let mut taken: BTreeSet<String> = editor.project().nets.keys().map(ToString::to_string).collect();
                let middle = range.middle().unwrap_or_default();
                let drafts: Vec<_> = planned
                    .iter()
                    .map(|planned| {
                        let id = identifier_for(&planned.name, "net", |id| taken.contains(id));
                        taken.insert(id.clone());

                        DraftNet {
                            id: NetId::new(id).expect("an identifier was made"),
                            labels: labels(&planned.name),
                            address: GroupAddress::from_three_level(range.main(), middle, planned.number),
                            dpt: planned.row.data_type.clone(),
                            central: false,
                            unfiltered: false,
                            security: NetSecurityPolicy::Automatic,
                        }
                    })
                    .collect();
                let result = editor.edit_project(done, |project| project.render_nets_add(&drafts));

                (drafts.first().map(|draft| Item::Net(draft.id.clone())), result)
            }

            Addition::Function(space) => {
                let mut taken: BTreeSet<String> = editor.project().functions.keys().map(ToString::to_string).collect();
                let drafts: Vec<_> = planned
                    .iter()
                    .map(|planned| {
                        let id = identifier_for(&planned.name, "function", |id| taken.contains(id));
                        taken.insert(id.clone());

                        FunctionDraft {
                            id: FunctionId::new(id).expect("an identifier was made"),
                            kind: planned.row.function_kind.clone(),
                            labels: labels(&planned.name),
                            number: None,
                            points: Vec::new(),
                        }
                    })
                    .collect();

                let edits = drafts
                    .iter()
                    .map(|draft| move |project: &AuthoredProject| project.render_function_add(space, draft));
                let result = editor.edit_project_in_turn(done, edits);

                (drafts.first().map(|draft| Item::Function(draft.id.clone())), result)
            }

            Addition::Trade(parent) => {
                let mut taken: BTreeSet<String> = editor.project().trades.keys().map(ToString::to_string).collect();
                let drafts: Vec<_> = planned
                    .iter()
                    .map(|planned| {
                        let id = identifier_for(&planned.name, "trade", |id| taken.contains(id));
                        taken.insert(id.clone());
                        let id = TradeId::new(id).expect("an identifier was made");

                        TradeDraft { id, labels: labels(&planned.name), number: None }
                    })
                    .collect();

                let edits = drafts
                    .iter()
                    .map(|draft| move |project: &AuthoredProject| project.render_trade_add(parent.as_ref(), draft));
                let result = editor.edit_project_in_turn(done, edits);

                (drafts.first().map(|draft| Item::Trade(draft.id.clone())), result)
            }

            Addition::Task => {
                let tasks =
                    planned.iter().map(|planned| Task { text: planned.name.clone(), about: None, is_done: false });
                let mut information = editor.project().information.clone();
                information.tasks.extend(tasks);
                let result = editor.edit_project(done, |project| project.render_information_update(&information));

                // The list of them is with the project.
                (Some(Item::Project), result)
            }
        };

        result.map_err(|error| error_message(&error))?;
        Ok(first)
    }

    /// Add one device, or one segment with its coupler.
    fn add_with_product(&self, session: &mut Session, planned: &Planned<'_>) -> Result<Item, String> {
        let product = planned.row.product.as_ref().and_then(|product| session.catalog_product(product));
        let product = product.ok_or(texts().choose_product)??.clone();
        let project = session.editor().project();
        let named = |name: &str| Labels { name: Some(name.to_owned()), ..Labels::default() };

        let (name, address, location, placement, item) = match (&self.addition, planned.coupler) {
            (Addition::Segments(line), Some((address, medium))) => {
                // The segment has the name that was typed, and its coupler that
                // of the product.
                let defaults = TopologyDefaults::for_project(project);
                let domain = defaults.domains.iter().find(|(of, _)| *of == medium).map(|(_, domain)| *domain);
                let draft = SegmentDraft { number: planned.number, name: planned.name.clone(), medium, domain };
                let placement = CatalogPlacement::NewSegment { area: line.area, line: line.line, draft };
                let item = Item::Segment(SegmentRef { segment: planned.number, ..*line });

                (product.leaf().name.as_str(), address, None, Some(placement), Some(item))
            }
            (Addition::Devices(DevicePlace { at: Some(at), room, .. }), _) => {
                let address = IndividualAddress::new(at.area, at.line, planned.number);
                let placement = (!at.is_main()).then_some(CatalogPlacement::Segment(*at));

                (planned.name.as_str(), address, room.clone(), placement, None)
            }
            _ => return Err(texts().no_line_yet.to_owned()),
        };

        let id = identifier_for(name, "device", |id| project.devices.keys().any(|taken| taken.as_str() == id));
        let id = ProjectDeviceId::new(id).expect("an identifier was made");
        let device = NewDevice { id: id.clone(), labels: named(name), location, address, placement, product };
        session.editor_mut().add_device(device).map_err(|error| error_message(&error))?;

        Ok(item.unwrap_or(Item::Device(id)))
    }
}

/// Find an address for the coupler of each segment that is planned, and the
/// medium behind it.
///
/// The hardware of a coupler that connects a segment is made for the medium of
/// that segment. Where it has several, the one that the line does not have is
/// what the coupler is for.
fn plan_couplers(session: &Session, line: SegmentRef, planned: &mut [Planned<'_>]) -> Result<(), String> {
    let project = session.editor().project();
    let above = project.segment(line).ok_or(texts().is_gone)?.medium;
    let addresses = Numbers::of_devices(project, line).assign(planned.len(), Numbering::Fill, "")?;

    for (planned, address) in planned.iter_mut().zip(addresses) {
        let Some(leaf) = planned.row.leaf(session) else { continue };
        // Never KNX/IP.
        let possible = || media(leaf).into_iter().filter(|medium| *medium != Medium::Ip);
        let medium = possible().find(|medium| *medium != above).or_else(|| possible().next());
        let medium = medium.ok_or_else(|| (texts().not_for_segments)(&leaf.name))?;

        planned.coupler = Some((IndividualAddress::new(line.area, line.line, address), medium));
    }

    Ok(())
}

impl Row {
    fn leaf<'a>(&self, session: &'a Session) -> Option<&'a PackageCatalogLeaf> {
        catalog::leaf(session, self.product.as_ref()?)
    }

    /// Take another product, and its name where none was typed.
    fn made_of(mut self, session: &Session, product: Option<PackageCatalogSelector>) -> Self {
        self.product = product;
        let given_name = self.leaf(session).map(|leaf| leaf.name.clone()).unwrap_or_default();
        if self.name == self.given_name {
            self.name = given_name.clone();
        }
        self.given_name = given_name;

        self
    }

    /// A field that opens the list of products, or of couplers for a segment.
    fn show_products(&mut self, ui: &mut Ui, label: Id, session: &Session, only_couplers: bool) {
        let is_offered = |leaf: &PackageCatalogLeaf| !only_couplers || is_coupler(leaf);
        let is_empty = catalog::lines(session, "", is_offered).is_empty();
        let nothing = if only_couplers { texts().no_couplers } else { texts().no_products };

        let look = Look {
            text: self.leaf(session).map_or(texts().choose_product, |leaf| leaf.name.as_str()),
            hint: texts().search_product,
            note: is_empty.then_some(nothing),
            list_width: PRODUCT_LIST_WIDTH,
        };
        let lines = |search: &str| catalog::lines(session, search, is_offered);

        if let Some(product) = self.products.show(ui, label, &look, self.product.as_ref(), lines) {
            self.product = Some(product);
            let name = self.leaf(session).map(|leaf| leaf.name.clone()).unwrap_or_default();
            // A segment is not called what its coupler is.
            if !only_couplers && self.name == self.given_name {
                self.name.clone_from(&name);
            }
            self.given_name = name;
        }
    }

    fn show_kind(&mut self, ui: &mut Ui, addition: &Addition, label: Id, session: &Session) {
        let combo =
            |ui: &Ui, text: String| ComboBox::from_id_salt("kind").width(ui.available_width()).selected_text(text);

        match addition {
            Addition::Space(_) => {
                let shown = combo(ui, space_kind_label(self.space_kind).to_owned()).show_ui(ui, |ui| {
                    for kind in SpaceKind::ALL {
                        ui.selectable_value(&mut self.space_kind, *kind, space_kind_label(*kind));
                    }
                });
                shown.response.labelled_by(label);
            }
            Addition::Line(_) => {
                let shown = combo(ui, medium_label(self.medium).to_owned()).show_ui(ui, |ui| {
                    for medium in [Medium::Tp1, Medium::Ip, Medium::Rf, Medium::Pl110] {
                        ui.selectable_value(&mut self.medium, medium, medium_label(medium));
                    }
                });
                shown.response.labelled_by(label);
            }
            Addition::Net(_) => {
                let types = session.datapoint_types();
                if let Some(picked) =
                    self.data_types.show(ui, label, types, &[], Chosen::One(self.data_type.as_deref()))
                {
                    self.data_type = picked;
                }
            }
            Addition::Devices(_) => self.show_products(ui, label, session, false),
            Addition::Segments(_) => self.show_products(ui, label, session, true),
            Addition::Function(_) => {
                let types = session.function_types();
                let shown = combo(ui, functions::kind_label(types, &self.function_kind)).show_ui(ui, |ui| {
                    for (label, kind) in functions::kinds(types, &self.function_kind) {
                        ui.selectable_value(&mut self.function_kind, kind, label);
                    }
                });
                shown.response.labelled_by(label);
            }
            Addition::Area | Addition::MainGroup | Addition::MiddleGroup(_) => {}
            Addition::Trade(_) | Addition::Task => {}
        }
    }
}

/// A field with its name above it, to choose one of `options`.
fn choose<T: Clone + PartialEq>(
    ui: &mut Ui,
    name: &'static str,
    width: f32,
    options: Vec<(String, T)>,
    chosen: &mut T,
) {
    ui.vertical(|ui| {
        ui.set_width(width);
        let label = ui.label(strong(name)).id;
        let text = options.iter().find(|(_, option)| option == chosen);
        let text = text.map_or_else(|| texts().not_chosen.to_owned(), |(text, _)| text.clone());

        let combo = ComboBox::from_id_salt(name).width(width).truncate().selected_text(text);
        let shown = combo.show_ui(ui, |ui| {
            for (text, option) in options {
                ui.selectable_value(chosen, option, text);
            }
        });
        shown.response.labelled_by(label);
    });
}

/// One line of the form. The cells have the same widths in all of them.
fn line<R>(ui: &mut Ui, contents: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = GAP;
        contents(ui)
    })
    .inner
}

fn cell<R>(ui: &mut Ui, width: f32, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let size: Vec2 = vec2(width, ROW_HEIGHT);
    let layout = *ui.layout();

    ui.allocate_ui_with_layout(size, layout, |ui| {
        ui.set_min_size(size);
        contents(ui)
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_count_on_from_the_number_they_end_with() {
        assert_eq!(numbered("Light", 1), ["Light"]);
        assert_eq!(numbered("Light", 3), ["Light 1", "Light 2", "Light 3"]);
        assert_eq!(numbered("Light 09", 3), ["Light 09", "Light 10", "Light 11"]);
        assert_eq!(numbered("K4", 2), ["K4", "K5"]);
        assert_eq!(numbered("7", 2), ["7", "8"]);
        // Too long to be counted with, so it is part of the name.
        assert_eq!(numbered("99999999999", 2), ["99999999999 1", "99999999999 2"]);
    }

    #[test]
    fn numbers_fill_gaps_go_behind_the_last_or_start_somewhere() {
        let numbers = Numbers { first: 1, last: 15, used: [1, 3, 9].into(), taken: [1, 3].into(), prefix: "1.".into() };
        let assign = |count, numbering, start| numbers.assign(count, numbering, start);

        assert_eq!(assign(3, Numbering::Fill, ""), Ok(vec![2, 4, 5]));
        assert_eq!(assign(3, Numbering::Append, ""), Ok(vec![10, 11, 12]));
        assert_eq!(assign(2, Numbering::StartAt, " 4 "), Ok(vec![4, 5]));
        assert_eq!(assign(1, Numbering::StartAt, "0"), Ok(vec![0]), "it can be lower than where filling begins");
        assert_eq!(assign(2, Numbering::StartAt, "9"), Ok(vec![9, 10]), "one in use can still take a name");

        assert_eq!(assign(2, Numbering::StartAt, "2"), Err("1.3 exists already".into()));
        assert_eq!(assign(1, Numbering::StartAt, "16"), Err("From 0 to 15".into()));
        assert_eq!(assign(1, Numbering::StartAt, ""), Err((texts().no_number)("")));
        for (count, numbering, start) in
            [(13, Numbering::Fill, ""), (7, Numbering::Append, ""), (3, Numbering::StartAt, "14")]
        {
            assert_eq!(assign(count, numbering, start), Err(texts().too_few_numbers.to_owned()));
        }

        // The highest number is in use.
        let full = Numbers { last: u8::MAX, used: [u8::MAX].into(), ..Numbers::default() };
        assert_eq!(full.assign(1, Numbering::Append, ""), Err(texts().too_few_numbers.to_owned()));
        assert_eq!(full.assign(255, Numbering::Fill, "").map(|numbers| numbers.len()), Ok(255));
    }
}
