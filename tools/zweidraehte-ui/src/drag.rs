//! Dragging things onto others: a group address onto a group object or the
//! other way round, a device into a room, and a room into another one. A group
//! address also goes onto a function or an interface, and a device into a trade.
//! A product becomes a device on the line or in the room it is dropped onto.
//!
//! [`drop_onto`] decides what a drop does, for the trees and the tables
//! alike. Dragging a device to another line, or a group address to another
//! group, is left out on purpose: both would change its address on the bus.

use eframe::egui::{Context, CursorIcon, DragAndDrop, PointerButton, Response, Stroke, StrokeKind};
use zweidraehte_editor::Session;
use zweidraehte_project::{AuthoredProject, BusInterface, NetId, ProjectDeviceId, SpaceId};

use crate::contents::{label_of, linked_nets};
use crate::icons::Icon;
use crate::language::texts;
use crate::navigation::{Item, View};
use crate::properties::Change;
use crate::security::assess;
use crate::structure::{Addition, DevicePlace, devices_of};
use crate::theme::Palette;
use crate::trades;
use crate::widgets::show_beside_pointer;

/// What is under way with the pointer.
#[derive(Debug, Clone)]
pub struct Dragged {
    /// All rows that were selected, in the order they were shown, where the
    /// one under the pointer was among them.
    items: Vec<Item>,
    icon: Icon,
    label: String,
}

/// What a drop asks for.
pub enum Dropped {
    Edit(Vec<(Item, Change)>),
    /// The dialog asks for the rest.
    Add(Addition),
}

/// What dropping one thing onto another would do.
enum Outcome {
    Edit(Item, Change),
    /// It is linked with it already.
    IsLinked,
    Refused(String),
}

/// Where devices of the products `dragged` go when they are dropped onto
/// `target`. `None` where that is no place for a device.
fn add_onto(session: &Session, dragged: &[Item], target: &Item) -> Option<Addition> {
    let devices = devices_of(session, dragged)?;

    Some(Addition::Devices(match target {
        Item::Segment(at) => DevicePlace { at: Some(*at), ..devices },
        Item::Space(room) => DevicePlace { room: Some(room.clone()), ..devices },
        _ => return None,
    }))
}

/// What it means to drop `dragged` onto `target` in `view`: the edits to make,
/// or why they cannot be made. `None` where it means nothing.
///
/// Of several things, those are left out that are where they should go. If one
/// cannot go there none does.
fn drop_onto(
    session: &Session,
    view: View,
    dragged: &[Item],
    target: &Item,
) -> Option<Result<Vec<(Item, Change)>, String>> {
    let mut edits = Vec::new();
    let mut is_linked = false;

    for item in dragged {
        match drop_one(session, view, item, target) {
            Some(Outcome::Edit(item, change)) => edits.push((item, change)),
            Some(Outcome::IsLinked) => is_linked = true,
            Some(Outcome::Refused(reason)) if dragged.len() == 1 => return Some(Err(reason)),
            Some(Outcome::Refused(reason)) => {
                return Some(Err(format!("{}: {reason}", label_of(session, item).1)));
            }
            None => {}
        }
    }

    match edits.as_slice() {
        [] => is_linked.then(|| Err(texts().is_linked.to_owned())),
        // What an edit does to Data Secure takes a look at the whole project.
        // For one it is done while the pointer is still on its way, and for
        // several once they are dropped.
        [(item, change)] => match assess(session, item, change).refusal {
            Some(refusal) => Some(Err(refusal)),
            None => Some(Ok(edits)),
        },
        _ => Some(Ok(edits)),
    }
}

fn drop_one(session: &Session, view: View, dragged: &Item, target: &Item) -> Option<Outcome> {
    let project = session.editor().project();

    match (dragged, target) {
        (Item::Net(net), Item::Object(device, number)) | (Item::Object(device, number), Item::Net(net)) => {
            Some(link(session, net, device, *number))
        }

        (Item::Device(id), Item::Space(_) | Item::NoSpace) => {
            let room = if let Item::Space(space) = target { Some(space) } else { None };
            let is_elsewhere = project.devices.get(id)?.location.as_ref() != room;

            is_elsewhere.then(|| Outcome::Edit(dragged.clone(), Change::Room(room.cloned())))
        }

        (Item::Device(id), Item::Segment(_) | Item::NoLine) => {
            let place = if let Item::Segment(at) = target { Some(*at) } else { None };
            let is_elsewhere = project.devices.get(id)?.place != place;

            is_elsewhere.then(|| Outcome::Edit(dragged.clone(), Change::Place(place)))
        }

        (Item::Net(id), Item::Function(function)) => {
            let function = project.functions.get(function)?;
            let is_linked = function.points.iter().any(|point| point.net == *id);

            Some(if is_linked {
                Outcome::IsLinked
            } else {
                Outcome::Edit(target.clone(), Change::Link(project.nets.get(id)?.address))
            })
        }
        (Item::Net(id), Item::Interface(device, number)) => {
            let nothing = BusInterface::default();
            let interface = project.devices.get(device)?.details.interfaces.get(number).unwrap_or(&nothing);

            Some(if interface.nets.contains(id) {
                Outcome::IsLinked
            } else {
                Outcome::Edit(target.clone(), Change::Link(project.nets.get(id)?.address))
            })
        }

        (Item::Function(id), Item::Space(space)) => {
            let is_elsewhere = project.functions.get(id)?.space != *space;

            is_elsewhere.then(|| Outcome::Edit(dragged.clone(), Change::Room(Some(space.clone()))))
        }

        (Item::Device(id), Item::Trade(trade)) => {
            let is_in = project.devices.get(id)?.details.trades.contains(trade);

            (!is_in).then(|| Outcome::Edit(dragged.clone(), Change::Trade(trade.clone(), true)))
        }
        (Item::Trade(id), Item::Trade(_) | Item::Project) if view == View::Trades => {
            let parent = if let Item::Trade(parent) = target { Some(parent) } else { None };

            trades::moved(project, id, parent).map(|change| Outcome::Edit(dragged.clone(), change))
        }

        // In the other views the root is not the building.
        (Item::Space(id), Item::Space(_) | Item::Project) if view == View::Buildings => {
            let parent = if let Item::Space(space) = target { Some(space) } else { None };
            let is_elsewhere = project.spaces.get(id)?.parent.as_ref() != parent;
            let is_outside = parent.is_none_or(|parent| !is_in(project, parent, id));

            (is_elsewhere && is_outside).then(|| Outcome::Edit(dragged.clone(), Change::Parent(parent.cloned())))
        }

        _ => None,
    }
}

/// Whether `space` is `outer`, or anywhere in it.
fn is_in(project: &AuthoredProject, space: &SpaceId, outer: &SpaceId) -> bool {
    std::iter::successors(project.spaces.get(space), |space| project.spaces.get(space.parent.as_ref()?))
        .any(|space| space.id == *outer)
}

/// Link an object with one more group address. It sends to the first one it
/// gets, and only listens to those after it.
fn link(session: &Session, net: &NetId, id: &ProjectDeviceId, number: u16) -> Outcome {
    let refused = |reason: &str| Outcome::Refused(reason.to_owned());

    let project = session.editor().project();
    let (Some(net), Some(device)) = (project.nets.get(net), project.devices.get(id)) else {
        return refused(texts().is_gone);
    };
    let Some(product) = session.editor().device(id) else { return refused(texts().device_not_open) };

    if !product.view().com_object_rows.iter().any(|object| object.number == number) {
        return refused(texts().object_switched_off);
    }
    if linked_nets(project, device, number).iter().any(|linked| linked.id == net.id) {
        return Outcome::IsLinked;
    }
    if net.dpt.as_deref().is_some_and(|dpt| !product.accepts_dpt(number, dpt)) {
        return refused(texts().data_type_does_not_fit);
    }

    Outcome::Edit(Item::Object(id.clone(), number), Change::Link(net.address))
}

fn can_be_dragged(item: &Item) -> bool {
    matches!(item, Item::Net(_) | Item::Object(..) | Item::Device(_) | Item::Space(_) | Item::Product(_))
        || matches!(item, Item::Function(_) | Item::Trade(_))
}

/// Let the row of `item` be dragged, and others be dropped onto it. Returns
/// what a drop asks for. `along` is all that is dragged with the
/// row, itself included, and `label` says what these are.
pub fn handle_row(
    response: &Response,
    session: &Session,
    view: View,
    item: &Item,
    along: impl FnOnce() -> Vec<Item>,
    label: impl FnOnce(&[Item]) -> (Icon, String),
) -> Option<Dropped> {
    let context = &response.ctx;

    if response.drag_started_by(PointerButton::Primary) && can_be_dragged(item) {
        let items = along();
        let (icon, label) = label(&items);
        DragAndDrop::set_payload(context, Dragged { items, icon, label });
    }

    let dragged = response.dnd_hover_payload::<Dragged>()?;
    if dragged.items.contains(item) {
        return None;
    }

    let outcome = match add_onto(session, &dragged.items, item) {
        Some(addition) => Some(Ok(Dropped::Add(addition))),
        None => drop_onto(session, view, &dragged.items, item).map(|edits| edits.map(Dropped::Edit)),
    };
    match outcome {
        Some(Ok(dropped)) => {
            let palette = Palette::from_context(context);
            let painter = context.layer_painter(response.layer_id).with_clip_rect(response.interact_rect);
            let frame = Stroke::new(2.0, palette.accent);
            painter.rect_stroke(response.interact_rect, 2.0, frame, StrokeKind::Inside);

            response.dnd_release_payload::<Dragged>().map(|_| dropped)
        }
        Some(Err(reason)) => {
            context.set_cursor_icon(CursorIcon::NoDrop);
            response.show_tooltip_text(reason);
            None
        }
        None => {
            context.set_cursor_icon(CursorIcon::NoDrop);
            None
        }
    }
}

/// Draw what is being dragged beside the pointer.
pub fn show_dragged(context: &Context) {
    if let Some(dragged) = DragAndDrop::payload::<Dragged>(context) {
        show_beside_pointer(context, Some(dragged.icon), &dragged.label);
    }
}
