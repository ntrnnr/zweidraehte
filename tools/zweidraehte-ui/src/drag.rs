//! Dragging things onto others: a group address onto a group object or the
//! other way round, a device into a room, and a room into another one.
//!
//! [`drop_onto`] decides what a drop does, for the trees and the tables
//! alike. Dragging a device to another line, or a group address to another
//! group, is left out on purpose: both would change its address on the bus.
//!
//! TODO: Drag several rows at once, when a table can have them selected.

use eframe::egui::{
    Align2, Context, CursorIcon, DragAndDrop, FontId, Id, LayerId, Order, PointerButton, Rect, Response, Stroke,
    StrokeKind, TextStyle, pos2, vec2,
};
use zweidraehte_editor::Session;
use zweidraehte_project::{AuthoredProject, NetId, ProjectDeviceId, SpaceId};

use crate::contents::linked_nets;
use crate::icons::Icon;
use crate::language::texts;
use crate::navigation::{Item, View};
use crate::properties::Change;
use crate::security::assess;
use crate::theme::Palette;

/// What is under way with the pointer.
#[derive(Debug, Clone)]
pub struct Dragged {
    item: Item,
    icon: Icon,
    label: String,
}

/// What a drop would do: a change of an item, or why it cannot be made.
type Outcome = Result<(Item, Change), String>;

/// What it means to drop `dragged` onto `target` in `view`; `None` where it
/// means nothing.
fn drop_onto(session: &Session, view: View, dragged: &Item, target: &Item) -> Option<Outcome> {
    let project = session.editor().project();

    match (dragged, target) {
        (Item::Net(net), Item::Object(device, number)) | (Item::Object(device, number), Item::Net(net)) => {
            Some(link(session, net, device, *number))
        }

        (Item::Device(id), Item::Space(_) | Item::NoSpace) => {
            let room = if let Item::Space(space) = target { Some(space) } else { None };
            let is_elsewhere = project.devices.get(id)?.location.as_ref() != room;

            is_elsewhere.then(|| Ok((dragged.clone(), Change::Room(room.cloned()))))
        }

        // In the other views the root is not the building.
        (Item::Space(id), Item::Space(_) | Item::Project) if view == View::Buildings => {
            let parent = if let Item::Space(space) = target { Some(space) } else { None };
            let is_elsewhere = project.spaces.get(id)?.parent.as_ref() != parent;
            let is_outside = parent.is_none_or(|parent| !is_in(project, parent, id));

            (is_elsewhere && is_outside).then(|| Ok((dragged.clone(), Change::Parent(parent.cloned()))))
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
    let project = session.editor().project();
    let (Some(net), Some(device)) = (project.nets.get(net), project.devices.get(id)) else {
        return Err(texts().is_gone.to_owned());
    };
    let product = session.editor().device(id).ok_or_else(|| texts().device_not_open.to_owned())?;
    let object = product.view().com_object_rows.iter().find(|object| object.number == number);

    if object.is_none() {
        return Err(texts().object_switched_off.to_owned());
    }
    if linked_nets(project, device, number).iter().any(|linked| linked.id == net.id) {
        return Err(texts().is_linked.to_owned());
    }
    if net.dpt.as_deref().is_some_and(|dpt| !product.accepts_dpt(number, dpt)) {
        return Err(texts().data_type_does_not_fit.to_owned());
    }

    let (object, change) = (Item::Object(id.clone(), number), Change::Link(net.address));

    match assess(session, &object, &change).refusal {
        Some(refusal) => Err(refusal),
        None => Ok((object, change)),
    }
}

fn can_be_dragged(item: &Item) -> bool {
    matches!(item, Item::Net(_) | Item::Object(..) | Item::Device(_) | Item::Space(_))
}

/// Let the row of `item` be dragged, and others be dropped onto it. Returns
/// the change that a drop asks for. `label` says what the row is.
pub fn handle_row(
    response: &Response,
    session: &Session,
    view: View,
    item: &Item,
    label: impl FnOnce() -> (Icon, String),
) -> Option<(Item, Change)> {
    let context = &response.ctx;

    if response.drag_started_by(PointerButton::Primary) && can_be_dragged(item) {
        let (icon, label) = label();
        DragAndDrop::set_payload(context, Dragged { item: item.clone(), icon, label });
    }

    let dragged = response.dnd_hover_payload::<Dragged>()?;
    if dragged.item == *item {
        return None;
    }

    match drop_onto(session, view, &dragged.item, item) {
        Some(Ok(change)) => {
            let palette = Palette::from_context(context);
            let painter = context.layer_painter(response.layer_id).with_clip_rect(response.interact_rect);
            let frame = Stroke::new(2.0, palette.accent);
            painter.rect_stroke(response.interact_rect, 2.0, frame, StrokeKind::Inside);

            response.dnd_release_payload::<Dragged>().map(|_| change)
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
    let Some(dragged) = DragAndDrop::payload::<Dragged>(context) else { return };
    let Some(pointer) = context.pointer_interact_pos() else { return };

    let palette = Palette::from_context(context);
    let layer = LayerId::new(Order::Tooltip, Id::unique("dragged"));
    let painter = context.layer_painter(layer);
    let font = TextStyle::Body.resolve(&context.global_style());
    let text = painter.layout_no_wrap(dragged.label.clone(), font.clone(), palette.text);

    // Above the pointer, since a tooltip goes below it.
    let size = vec2(text.size().x + 38.0, 26.0);
    let area = Rect::from_min_size(pos2(pointer.x + 14.0, pointer.y - size.y - 4.0), size);
    painter.rect(area, 3.0, palette.panel, palette.border_stroke(), StrokeKind::Inside);

    let icon = dragged.icon;
    let icon_at = pos2(area.left() + 8.0, area.center().y);
    let icon_font = FontId::new(font.size + 3.0, icon.family());
    painter.text(icon_at, Align2::LEFT_CENTER, icon.glyph, icon_font, palette.tint(icon.tint));
    painter.galley(pos2(area.left() + 30.0, area.center().y - text.size().y / 2.0), text, palette.text);
}
