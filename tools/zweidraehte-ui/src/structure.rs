//! Adding things to a project and deleting them.
//!
//! What can be done with an item is the same in the trees, in the tables and
//! in the toolbar, so [`show_menu`] and [`addition`] decide it for all three.
//!
//! TODO: A device is added from the catalogue, and a segment comes with its
//! coupler, which is a device as well. Both wait for a view of the catalogue.

use std::collections::BTreeSet;

use eframe::egui::{Button, Ui};
use zweidraehte_editor::topology::TopologyAction;
use zweidraehte_editor::{Session, error_message};
use zweidraehte_project::{AuthoredProject, GroupRange, Net, NetId, ProjectDevice, SpaceId};

use crate::contents::{linked_nets, name_or, range_of};
use crate::dialog::{Question, Reason};
use crate::icons;
use crate::language::texts;
use crate::navigation::{Item, View};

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
// Deleting
// ================================================================================

/// What to ask before `item` is deleted. Most things come back with one step
/// of undo and need no question. The keys of a device do not, once the
/// project is saved.
pub fn deletion_question(project: &AuthoredProject, item: &Item, label: &str) -> Option<Question> {
    let text = match item {
        Item::Device(_) => (texts().delete_device)(label),
        Item::Segment(at) if !at.is_main() => (texts().delete_segment)(project.segment(*at)?.router?.as_str()),
        _ => return None,
    };

    let reasons = vec![Reason { text, list: Vec::new() }];
    Some(Question { title: (texts().delete_named)(label), reasons, yes: texts().delete })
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
