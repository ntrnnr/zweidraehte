//! Adding things to a project and deleting them.
//!
//! What can be done with an item is the same in the trees, in the tables and
//! in the toolbar, so [`show_menu`] and [`addition`] decide it for all three.
//!
//! TODO: A device is added from the catalogue, and a segment comes with its
//! coupler, which is a device as well. Both wait for a view of the catalogue.

use std::collections::BTreeSet;

use eframe::egui::{Button, ComboBox, Grid, Id, Key, Modal, TextEdit, Ui, Widget};
use zweidraehte_editor::identifier::identifier_for;
use zweidraehte_editor::topology::{TopologyAction, TopologyDefaults, free_area, free_line};
use zweidraehte_editor::{Session, error_message};
use zweidraehte_ets_files::datapoint_types::DatapointTypes;
use zweidraehte_project::{
    AuthoredProject, DraftNet, GroupRange, Labels, LineDraft, Medium, Net, NetId, NetSecurityPolicy, ProjectDevice,
    SegmentRef, SpaceDraft, SpaceId, SpaceKind,
};
use zweidraehte_proto::address::GroupAddress;

use crate::contents::{linked_nets, medium_label, name_or, range_of, space_kind_label};
use crate::data_types::DataTypePicker;
use crate::icons;
use crate::language::texts;
use crate::navigation::{Item, View};
use crate::properties::parse_address;
use crate::theme::{Palette, strong};

// ================================================================================
// What can be done
// ================================================================================

/// What to add, and to what.
///
/// Exhaustive by design: the dialog has fields for each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addition {
    /// In another space, or at the top of the building.
    Space(Option<SpaceId>),
    Area,
    Line(u8),
    MainGroup,
    MiddleGroup(u8),
    Net(GroupRange),
}

impl Addition {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Space(_) => texts().add_space,
            Self::Area => texts().add_area,
            Self::Line(_) => texts().add_line,
            Self::MainGroup => texts().add_main_group,
            Self::MiddleGroup(_) => texts().add_middle_group,
            Self::Net(_) => texts().add_group_address,
        }
    }

    /// What it goes into, as the trees show it.
    pub fn parent(&self) -> Item {
        match self {
            Self::Space(Some(space)) => Item::Space(space.clone()),
            Self::Space(None) | Self::Area | Self::MainGroup => Item::Project,
            Self::Line(area) => Item::Area(*area),
            Self::MiddleGroup(main) => {
                Item::Range(GroupRange::new(*main, None).expect("the number is that of a main group"))
            }
            Self::Net(range) => Item::Range(*range),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Add(Addition),
    Delete(Item),
    /// Take group addresses away from an object.
    Unlink(Item, BTreeSet<NetId>),
}

/// What there is to add at the end of `path`, which leads from a root to an
/// item. Where nothing goes into the item itself it is what goes beside it,
/// or beside what it is in.
pub fn addition(view: View, path: &[Item]) -> Option<Addition> {
    path.iter().rev().find_map(|item| {
        Some(match (view, item) {
            (View::Buildings, Item::Project) => Addition::Space(None),
            (View::Buildings, Item::Space(id)) => Addition::Space(Some(id.clone())),
            (View::Topology, Item::Project) => Addition::Area,
            (View::Topology, Item::Area(number)) => Addition::Line(*number),
            (View::GroupAddresses, Item::Project) => Addition::MainGroup,
            (View::GroupAddresses, Item::Range(range)) if range.middle().is_none() => {
                Addition::MiddleGroup(range.main())
            }
            (View::GroupAddresses, Item::Range(range)) => Addition::Net(*range),
            _ => return None,
        })
    })
}

pub fn can_be_deleted(item: &Item) -> bool {
    match item {
        Item::Space(_) | Item::Area(_) | Item::Segment(_) | Item::Range(_) | Item::Net(_) | Item::Device(_) => true,
        Item::Project | Item::SearchFolders | Item::NoSpace | Item::Unlinked | Item::Object(..) => false,
    }
}

/// Why `item` has to stay for now.
///
/// Deleting a device takes its keys with it, so an area or a line does not
/// do that along the way.
pub fn obstacle(project: &AuthoredProject, item: &Item) -> Option<&'static str> {
    let has =
        |is_in: &dyn Fn(&ProjectDevice) -> bool| project.devices.values().any(is_in).then_some(texts().has_devices);

    match item {
        Item::Area(area) => has(&|device| device.area == *area),
        Item::Segment(at) if at.is_main() => has(&|device| (device.area, device.line) == (at.area, at.line)),
        // Its coupler goes with it.
        Item::Segment(at) => {
            let coupler = project.segment(*at).and_then(|segment| segment.router);
            has(&|device| device.segment_ref() == *at && Some(&device.id) != coupler.as_ref())
        }
        Item::Device(id) => {
            let at = project.devices.get(id).map(ProjectDevice::segment_ref).filter(|at| !at.is_main())?;
            let coupler = project.segment(at)?.router;
            (coupler.as_ref() == Some(id)).then_some(texts().is_segment_coupler)
        }
        _ => None,
    }
}

/// The entries for the item at the end of `path`, in a menu that is open.
pub fn show_menu(ui: &mut Ui, project: &AuthoredProject, view: View, path: &[Item]) -> Option<Action> {
    let mut chosen = None;

    if let Some(addition) = addition(view, path) {
        if ui.button(format!("{}  {}", icons::ADD, addition.label())).clicked() {
            chosen = Some(Action::Add(addition));
        }
        ui.separator();
    }

    let deletable = path.last().filter(|item| can_be_deleted(item));
    let obstacle = deletable.and_then(|item| obstacle(project, item));
    let button = Button::new(format!("{}  {}", icons::DELETE, texts().delete));
    let response = ui.add_enabled(deletable.is_some() && obstacle.is_none(), button);

    if response.clicked() {
        chosen = deletable.cloned().map(Action::Delete);
    }
    if let Some(obstacle) = obstacle {
        response.on_disabled_hover_text(obstacle);
    }

    if chosen.is_some() {
        ui.close();
    }

    chosen
}

/// The entries for a group object, which is not deleted but unlinked. `net`
/// is the group address whose list of objects the row is in, if it is in one.
pub fn show_object_menu(ui: &mut Ui, project: &AuthoredProject, object: &Item, net: Option<&NetId>) -> Option<Action> {
    let linked = linked_with(project, object);
    let mut chosen = None;

    match net {
        Some(net) => {
            if ui.button(format!("{}  {}", icons::UNLINK, texts().unlink)).clicked() {
                chosen = Some(BTreeSet::from([net.clone()]));
            }
        }
        None if linked.is_empty() => {
            ui.add_enabled(false, Button::new(format!("{}  {}", icons::UNLINK, texts().unlink)));
        }
        None => {
            for net in &linked {
                let name = format!("{} {}", net.address, name_or(&net.labels, net.id.as_str()));
                if ui.button(format!("{}  {}", icons::UNLINK, (texts().unlink_from)(&name))).clicked() {
                    chosen = Some(BTreeSet::from([net.id.clone()]));
                }
            }

            if linked.len() > 1 {
                ui.separator();
                if ui.button(format!("{}  {}", icons::UNLINK, texts().unlink_from_all)).clicked() {
                    chosen = Some(linked.iter().map(|net| net.id.clone()).collect());
                }
            }
        }
    }

    if chosen.is_some() {
        ui.close();
    }

    chosen.map(|nets| Action::Unlink(object.clone(), nets))
}

/// What "delete" means for a group object: to unlink it, where it is clear
/// from what.
pub fn unlinking(project: &AuthoredProject, object: &Item, net: Option<&NetId>) -> Option<Action> {
    let net = match (net, linked_with(project, object).as_slice()) {
        (Some(net), _) => net.clone(),
        (None, [only]) => only.id.clone(),
        (None, _) => return None,
    };

    Some(Action::Unlink(object.clone(), BTreeSet::from([net])))
}

fn linked_with<'a>(project: &'a AuthoredProject, object: &Item) -> Vec<&'a Net> {
    let Item::Object(device, number) = object else { return Vec::new() };

    project.devices.get(device).map(|device| linked_nets(project, device, *number)).unwrap_or_default()
}

// ================================================================================
// Adding
// ================================================================================

/// What came of a dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Add,
    /// Add it, and ask for the next one.
    AddAndContinue,
    Cancel,
}

/// The dialog that asks what the new thing is to be.
///
/// The name is asked for before the thing exists, since the project file
/// refers to it by an identifier that is made from the name and stays.
#[derive(Debug)]
pub struct AddForm {
    addition: Addition,
    name: String,
    /// The number, or the whole group address.
    number: String,
    space_kind: SpaceKind,
    medium: Medium,
    data_type: Option<String>,
    data_types: DataTypePicker,
    problem: Option<String>,
    /// The name is what there is to type, so it has the focus at first.
    wants_focus: bool,
}

impl AddForm {
    pub fn new(project: &AuthoredProject, addition: Addition) -> Self {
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

        Self {
            number: free_number(project, &addition),
            addition,
            name: String::new(),
            space_kind,
            medium: Medium::Tp1,
            data_type: None,
            data_types: DataTypePicker::default(),
            problem: None,
            wants_focus: true,
        }
    }

    pub fn addition(&self) -> &Addition {
        &self.addition
    }

    /// Ask for another one like the last.
    pub fn next(&mut self, project: &AuthoredProject) {
        self.number = free_number(project, &self.addition);
        self.name.clear();
        self.problem = None;
        self.wants_focus = true;
    }

    pub fn show(&mut self, ui: &mut Ui, types: Option<&DatapointTypes>) -> Option<Answer> {
        let palette = Palette::from_ui(ui);
        let mut answer = None;

        let modal = Modal::new(Id::unique("adding")).show(ui.ctx(), |ui| {
            ui.set_width(380.0);
            ui.label(strong(self.addition.label()));
            ui.add_space(8.0);

            Grid::new("fields").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| self.show_fields(ui, types));

            if let Some(problem) = &self.problem {
                ui.add_space(8.0);
                ui.colored_label(palette.error, problem);
            }
            ui.add_space(12.0);

            let can_add = !self.name.trim().is_empty();
            ui.horizontal(|ui| {
                for (text, chosen) in [(texts().add, Answer::Add), (texts().add_and_continue, Answer::AddAndContinue)] {
                    if ui.add_enabled(can_add, Button::new(text)).clicked() {
                        answer = Some(chosen);
                    }
                }

                if ui.button(texts().cancel).clicked() {
                    answer = Some(Answer::Cancel);
                }
            });

            // Enter in a field, and not on a button, which it presses.
            let is_entered = ui.input(|input| input.key_pressed(Key::Enter));
            if can_add && answer.is_none() && is_entered && !ui.memory(|memory| memory.focused().is_some()) {
                answer = Some(Answer::Add);
            }
        });

        answer.or(modal.should_close().then_some(Answer::Cancel))
    }

    fn show_fields(&mut self, ui: &mut Ui, types: Option<&DatapointTypes>) {
        let field = |ui: &mut Ui, label: &str, text: &mut String, hint: &str| {
            let label = ui.label(label);
            let response = TextEdit::singleline(text).hint_text(hint).desired_width(270.0).ui(ui).labelled_by(label.id);
            ui.end_row();

            response
        };

        let number = match self.addition {
            Addition::Space(_) => None,
            Addition::Net(_) => Some(texts().address),
            _ => Some(texts().number),
        };
        if let Some(label) = number {
            field(ui, label, &mut self.number, "");
        }

        let name = field(ui, texts().name, &mut self.name, "");
        if std::mem::take(&mut self.wants_focus) {
            name.request_focus();
        }

        match self.addition {
            Addition::Space(_) => {
                let label = ui.label(texts().kind);
                let combo = ComboBox::from_id_salt("kind").selected_text(space_kind_label(self.space_kind));
                let combo = combo.show_ui(ui, |ui| {
                    for kind in SpaceKind::ALL {
                        ui.selectable_value(&mut self.space_kind, *kind, space_kind_label(*kind));
                    }
                });
                combo.response.labelled_by(label.id);
                ui.end_row();
            }
            Addition::Line(_) => {
                let label = ui.label(texts().medium);
                let combo = ComboBox::from_id_salt("medium").selected_text(medium_label(self.medium));
                let combo = combo.show_ui(ui, |ui| {
                    for medium in [Medium::Tp1, Medium::Ip, Medium::Rf, Medium::Pl110] {
                        ui.selectable_value(&mut self.medium, medium, medium_label(medium));
                    }
                });
                combo.response.labelled_by(label.id);
                ui.end_row();
            }
            Addition::Net(_) => {
                let label = ui.label(texts().data_type);
                let picked = self.data_types.show(ui, label.id, types, &[], self.data_type.as_deref());
                if let Some(data_type) = picked {
                    self.data_type = data_type;
                }
                ui.end_row();
            }
            Addition::Area | Addition::MainGroup | Addition::MiddleGroup(_) => {}
        }
    }

    /// Add what the fields say, as one step to undo. What is wrong with them
    /// is shown in the dialog.
    pub fn apply(&mut self, session: &mut Session) -> Option<Item> {
        match self.add(session) {
            Ok(item) => Some(item),
            Err(problem) => {
                self.problem = Some(problem);
                self.wants_focus = true;
                None
            }
        }
    }

    fn add(&self, session: &mut Session) -> Result<Item, String> {
        let editor = session.editor_mut();
        let name = self.name.trim().to_owned();
        let done = (texts().added_named)(&name);
        let number = || self.number.trim().parse::<u8>().map_err(|_| (texts().no_number)(self.number.trim()));

        let (item, result) = match &self.addition {
            Addition::Space(parent) => {
                let id = identifier_for(&name, self.space_kind.as_str(), |id| {
                    editor.project().spaces.keys().any(|space| space.as_str() == id)
                });
                let id = SpaceId::new(id).expect("an identifier was made");
                let labels = Labels { name: Some(name), ..Labels::default() };
                let draft = SpaceDraft { id: id.clone(), kind: self.space_kind, labels };

                let result = editor.edit_project(done, |project| project.render_space_add(parent.as_ref(), &draft));
                (Item::Space(id), result)
            }

            Addition::Area => {
                let number = number()?;
                (Item::Area(number), editor.apply_topology(&TopologyAction::AddArea { number, name }))
            }

            Addition::Line(area) => {
                let number = number()?;
                let defaults = TopologyDefaults::for_project(editor.project());
                let domain = defaults.domains.iter().find(|(medium, _)| *medium == self.medium);
                let draft = LineDraft {
                    number,
                    name,
                    medium: self.medium,
                    domain: domain.map(|(_, domain)| *domain),
                    ip: defaults.ip.filter(|_| self.medium == Medium::Ip),
                };

                let result = editor.apply_topology(&TopologyAction::AddLine { area: *area, draft });
                (Item::Segment(SegmentRef::main(*area, number)), result)
            }

            Addition::MainGroup | Addition::MiddleGroup(_) => {
                let number = number()?;
                let range = match self.addition {
                    Addition::MiddleGroup(main) => GroupRange::new(main, Some(number)),
                    _ => GroupRange::new(number, None),
                };
                let range = range.ok_or_else(|| texts().no_group.to_owned())?;

                // Naming it once more would only rename the one there is.
                if editor.project().group_ranges.contains_key(&range) {
                    return Err((texts().exists_already)(&range.to_string()));
                }

                let result = editor.edit_project(done, |project| project.render_group_range_update(range, Some(&name)));
                (Item::Range(range), result)
            }

            Addition::Net(_) => {
                let address = parse_address(self.number.trim())?;
                let id = identifier_for(&name, "net", |id| editor.project().nets.keys().any(|net| net.as_str() == id));
                let id = NetId::new(id).expect("an identifier was made");
                let draft = DraftNet {
                    id: id.clone(),
                    labels: Labels { name: Some(name), ..Labels::default() },
                    address,
                    dpt: self.data_type.clone(),
                    security: NetSecurityPolicy::Automatic,
                };

                (Item::Net(id), editor.edit_project(done, |project| project.render_net_add(&draft)))
            }
        };

        result.map_err(|error| error_message(&error))?;
        Ok(item)
    }
}

/// The number or address to propose, or nothing where all are taken.
fn free_number(project: &AuthoredProject, addition: &Addition) -> String {
    let is_range_used = |range: GroupRange| {
        project.group_ranges.contains_key(&range)
            || project.nets.values().any(|net| match range.middle() {
                Some(_) => range_of(net.address) == range,
                None => net.address.main_group() == range.main(),
            })
    };
    let free_range = |mut ranges: Box<dyn Iterator<Item = (u8, GroupRange)>>| {
        ranges.find(|(_, range)| !is_range_used(*range)).map(|(number, _)| number.to_string()).unwrap_or_default()
    };

    match addition {
        Addition::Space(_) => String::new(),
        Addition::Area => free_area(project).to_string(),
        Addition::Line(area) => free_line(project, *area).to_string(),
        Addition::MainGroup => {
            free_range(Box::new((0..=31).filter_map(|main| Some((main, GroupRange::new(main, None)?)))))
        }
        Addition::MiddleGroup(main) => {
            let main = *main;
            free_range(Box::new((0..=7).filter_map(move |middle| Some((middle, GroupRange::new(main, Some(middle))?)))))
        }
        Addition::Net(range) => {
            let middle = range.middle().unwrap_or_default();

            // Address 0/0/0 is the broadcast, so counting starts at one.
            (1..=u8::MAX)
                .map(|sub| GroupAddress::from_three_level(range.main(), middle, sub))
                .find(|address| project.nets.values().all(|net| net.address != *address))
                .map(|address| address.to_string())
                .unwrap_or_default()
        }
    }
}

// ================================================================================
// Deleting
// ================================================================================

/// What to ask before `item` is deleted. Most things come back with one step
/// of undo and need no question. The keys of a device do not, once the
/// project is saved.
pub fn deletion_question(project: &AuthoredProject, item: &Item, label: &str) -> Option<String> {
    match item {
        Item::Device(_) => Some((texts().delete_device)(label)),
        Item::Segment(at) if !at.is_main() => {
            let coupler = project.segment(*at)?.router?;
            Some((texts().delete_segment)(label, coupler.as_str()))
        }
        _ => None,
    }
}

/// How many links go with `item`.
fn links_of(project: &AuthoredProject, item: &Item) -> usize {
    let is_gone = |id: &NetId| match item {
        Item::Net(net) => net == id,
        Item::Range(range) => project.nets.get(id).is_some_and(|net| {
            let of_net = range_of(net.address);
            of_net == *range || (range.middle().is_none() && of_net.main() == range.main())
        }),
        _ => false,
    };

    let objects = project.devices.values().flat_map(|device| device.objects.values());
    objects.flat_map(|object| &object.memberships).filter(|membership| is_gone(&membership.net)).count()
}

/// Delete `item`, which the user knows as `label`. Returns what was done.
pub fn delete(session: &mut Session, item: &Item, label: &str) -> Result<String, String> {
    let editor = session.editor_mut();
    let done = (texts().deleted_named)(label, links_of(editor.project(), item));

    match item {
        Item::Space(id) => editor.edit_project(&done, |project| project.render_space_remove(id)),
        Item::Range(range) => editor.edit_project(&done, |project| project.render_group_range_remove(*range)),
        Item::Net(id) => editor.edit_project(&done, |project| project.render_net_remove(&BTreeSet::from([id.clone()]))),
        Item::Area(number) => editor.apply_topology(&TopologyAction::RemoveArea(*number)),
        Item::Segment(at) if at.is_main() => {
            editor.apply_topology(&TopologyAction::RemoveLine { area: at.area, line: at.line })
        }
        Item::Segment(at) => match editor.project().segment(*at).and_then(|segment| segment.router) {
            Some(coupler) => editor.apply_topology(&TopologyAction::RemoveSegment { at: *at, coupler }),
            None => return Err(texts().is_gone.to_owned()),
        },
        Item::Device(id) => editor.apply_topology(&TopologyAction::RemoveDevice(id.clone())),
        Item::Project | Item::SearchFolders | Item::NoSpace | Item::Unlinked | Item::Object(..) => {
            return Err(texts().is_gone.to_owned());
        }
    }
    .map_err(|error| error_message(&error))?;

    Ok(done)
}
