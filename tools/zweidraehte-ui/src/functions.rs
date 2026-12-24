//! What the building does for the people in it, such as the light of a room,
//! with the group addresses that work it.
//!
//! The types of functions and the roles in them have their names in the
//! Master Data. There may be none at hand, and a project may name a type that
//! it does not have, so an identifier that is not known is shown as it is.

use zweidraehte_editor::{ProjectEditor, Session};
use zweidraehte_ets_files::vocabulary::FunctionType;
use zweidraehte_project::{
    AuthoredProject, Function, FunctionDraft, FunctionId, FunctionPoint, Net, NetId, RenderError,
};
use zweidraehte_proto::address::GroupAddress;

use crate::columns::Column;
use crate::contents::{Content, Tab, addresses_of, group_address_cell, name_or};
use crate::data_types;
use crate::icons;
use crate::language::{language, texts};
use crate::navigation::Item;
use crate::properties::{Change, Properties, Section, TextField, rooms};
use crate::table::{Cell, Row, Table};
use crate::tree::Node;

/// The type of a function that is none of the others.
pub const CUSTOM: &str = "FT-0";

// ================================================================================
// Names
// ================================================================================

pub fn kind_label(types: &[FunctionType], kind: &str) -> String {
    let known = types.iter().find(|known| known.id == kind);

    known.map_or(kind, |known| known.text.in_language(language().product_tag())).to_owned()
}

/// The types to choose from. One that another has replaced is only there where
/// it is `chosen`.
pub fn kinds(types: &[FunctionType], chosen: &str) -> Vec<(String, String)> {
    let mut kinds: Vec<_> = types
        .iter()
        .filter(|known| !known.is_deprecated || known.id == chosen)
        .map(|known| (kind_label(types, &known.id), known.id.clone()))
        .collect();
    if !kinds.iter().any(|(_, id)| id == chosen) {
        kinds.push((chosen.to_owned(), chosen.to_owned()));
    }

    kinds
}

/// What a group address does in a function of the type `kind`.
///
/// ETS gives one that has no role a random identifier in place of it, which
/// says nothing to the reader.
fn role_label(types: &[FunctionType], kind: &str, role: Option<&str>) -> String {
    let Some(role) = role.filter(|role| !is_random(role)) else { return texts().no_role.to_owned() };
    let points = types.iter().find(|known| known.id == kind).into_iter().flat_map(|known| &known.points);
    let known = points.into_iter().find(|point| point.role == role);

    known.map_or(role, |point| point.text.in_language(language().product_tag())).to_owned()
}

/// Whether it is written as `7016363b-1cc2-400f-b6b8-1bb20a4b436d` is.
fn is_random(role: &str) -> bool {
    let lengths: Vec<_> = role.split('-').map(str::len).collect();

    lengths == [8, 4, 4, 4, 12] && role.bytes().all(|byte| byte == b'-' || byte.is_ascii_hexdigit())
}

pub fn label(function: &Function) -> &str {
    name_or(&function.labels, function.id.as_str())
}

/// What a group address of a function is called there, or else in the project.
pub fn point_label(project: &AuthoredProject, function: &FunctionId, index: usize) -> Option<String> {
    let point = project.functions.get(function)?.points.get(index)?;
    let net = project.nets.get(&point.net)?;
    let name = point.name.as_deref().unwrap_or_else(|| name_or(&net.labels, net.id.as_str()));

    Some(format!("{} {name}", net.address))
}

fn nets<'a>(project: &'a AuthoredProject, function: &'a Function) -> Vec<&'a Net> {
    function.points.iter().filter_map(|point| project.nets.get(&point.net)).collect()
}

// ================================================================================
// What there is to show
// ================================================================================

pub fn nodes(project: &AuthoredProject, functions: &[FunctionId]) -> Vec<Node<Item>> {
    let functions = functions.iter().filter_map(|id| project.functions.get(id));

    functions.map(|function| Node::new(Item::Function(function.id.clone()), icons::FUNCTION, label(function))).collect()
}

/// The functions that `is_shown` takes.
pub fn tab(session: &Session, is_shown: impl Fn(&Function) -> bool) -> Tab {
    let project = session.editor().project();
    let columns = vec![
        Column::of_icons(),
        Column::new("name", texts().name, 240.0),
        Column::new("kind", texts().function_kind, 180.0),
        Column::new("room", texts().room, 150.0),
        Column::new("group_addresses", texts().group_addresses, 240.0),
        Column::new("description", texts().description, 160.0),
        Column::new("comment", texts().comment, 160.0).on_demand(),
        Column::new("number", texts().number, 80.0).on_demand(),
        Column::new("identifier", texts().identifier, 160.0).on_demand(),
    ];

    let rows = project.functions.values().filter(|function| is_shown(function)).map(|function| {
        let room = project.spaces.get(&function.space).map(|space| name_or(&space.labels, space.id.as_str()));

        Row {
            key: Item::Function(function.id.clone()).into(),
            cells: vec![
                Cell::icon(Some(icons::FUNCTION)),
                Cell::text(label(function)),
                Cell::text(kind_label(session.function_types(), &function.kind)),
                Cell::text(room.unwrap_or_default()),
                Cell::text(addresses_of(&nets(project, function))),
                Cell::text(function.labels.description.as_deref().unwrap_or_default()),
                Cell::text(function.labels.comment.as_deref().unwrap_or_default()),
                Cell::text(function.number.as_deref().unwrap_or_default()),
                Cell::text(function.id.as_str()),
            ],
        }
    });

    Tab {
        title: texts().functions,
        icon: icons::FUNCTION,
        content: Content::Table(Box::new(Table::new("functions", columns, rows.collect()).sorted_by(1))),
    }
}

/// The group addresses of one function, in the order of the project.
pub fn point_tab(session: &Session, id: &FunctionId) -> Option<Tab> {
    let project = session.editor().project();
    let function = project.functions.get(id)?;
    let columns = vec![
        Column::of_icons(),
        Column::new("address", texts().address, 80.0),
        Column::new("name", texts().name, 280.0),
        Column::new("role", texts().role, 180.0),
        Column::new("data_type", texts().data_type, 150.0),
        Column::new("description", texts().description, 160.0),
    ];

    let points = function.points.iter().enumerate();
    let rows = points.filter_map(|(index, point)| Some((index, point, project.nets.get(&point.net)?)));
    let rows = rows.map(|(index, point, net)| Row {
        key: Item::FunctionPoint(id.clone(), index).into(),
        cells: vec![
            Cell::icon(Some(icons::NET)),
            group_address_cell(net.address),
            Cell::text(point.name.as_deref().unwrap_or_else(|| name_or(&net.labels, net.id.as_str()))),
            Cell::text(role_label(session.function_types(), &function.kind, point.role.as_deref())),
            data_types::cell(session.datapoint_types(), net.dpt.as_deref().unwrap_or_default()),
            Cell::text(net.labels.description.as_deref().unwrap_or_default()),
        ],
    });

    Some(Tab {
        title: texts().group_addresses,
        icon: icons::GROUP_ADDRESSES,
        content: Content::Table(Box::new(Table::new("function points", columns, rows.collect()))),
    })
}

pub fn properties(session: &Session, id: &FunctionId) -> Option<Properties> {
    let project = session.editor().project();
    let function = project.functions.get(id)?;
    let types = session.function_types();

    let kinds = kinds(types, &function.kind).into_iter().map(|(label, id)| (label, Change::FunctionKind(id)));
    // A function is always in a space.
    let rooms: Vec<_> = rooms(project).into_iter().filter(|(_, room)| room.is_some()).collect();
    let room = rooms.iter().find(|(_, room)| room.as_ref() == Some(&function.space)).map(|(name, _)| name.clone());
    let rooms = rooms.into_iter().map(|(name, room)| (name, Change::Room(room))).collect();

    let properties = Properties::default()
        .name(&function.labels, id.as_str())
        .choice(Section::Settings, texts().function_kind, kinds.collect(), kind_label(types, &function.kind))
        .choice(Section::Settings, texts().room, rooms, room.unwrap_or_default())
        .text(
            texts().group_addresses,
            TextField::GroupAddresses,
            addresses_of(&nets(project, function)),
            texts().addresses_hint,
        )
        .own_number(function.number.as_deref())
        .completion(function.labels.completion)
        .description_and_comment(&function.labels)
        .shown(Section::Information, texts().identifier, id.as_str());

    Some(properties)
}

pub fn point_properties(session: &Session, id: &FunctionId, index: usize) -> Option<Properties> {
    let project = session.editor().project();
    let function = project.functions.get(id)?;
    let point = function.points.get(index)?;
    let net = project.nets.get(&point.net)?;
    let types = session.function_types();

    let known = types.iter().find(|known| known.id == function.kind).into_iter().flat_map(|known| &known.points);
    let known = known.map(|known| Some(known.role.clone()));
    let roles = std::iter::once(None).chain(known);
    let roles = roles.map(|role| (role_label(types, &function.kind, role.as_deref()), Change::FunctionRole(role)));

    let properties = Properties::default()
        .shown(Section::Settings, texts().address, net.address.to_string())
        .text(
            texts().name,
            TextField::Name,
            point.name.as_deref().unwrap_or_default(),
            name_or(&net.labels, net.id.as_str()),
        )
        .choice(
            Section::Settings,
            texts().role,
            roles.collect(),
            role_label(types, &function.kind, point.role.as_deref()),
        )
        .shown(Section::Information, texts().functions, label(function));

    Some(properties)
}

// ================================================================================
// Editing
// ================================================================================

pub fn edit(
    editor: &mut ProjectEditor,
    id: &FunctionId,
    edit: impl FnOnce(&mut FunctionDraft),
) -> zweidraehte_editor::Result<()> {
    let project = editor.project();
    let function = project.functions.get(id).ok_or_else(|| RenderError::UnknownFunction(id.clone()))?;
    let mut draft = FunctionDraft::from(function);
    edit(&mut draft);

    editor.edit_project((texts().changed_named)(id.as_str()), |project| project.render_function_update(&draft))
}

pub fn edit_point(
    editor: &mut ProjectEditor,
    id: &FunctionId,
    index: usize,
    change: impl FnOnce(&mut FunctionPoint),
) -> zweidraehte_editor::Result<()> {
    edit(editor, id, |draft| {
        if let Some(point) = draft.points.get_mut(index) {
            change(point);
        }
    })
}

/// The nets with `addresses`, or which of them is none of the project.
///
/// An object makes a new net of such an address, since that is where one is
/// first used. Here nothing would send to it.
pub fn nets_at(project: &AuthoredProject, addresses: &[GroupAddress]) -> Result<Vec<NetId>, String> {
    let net_at = |address: &GroupAddress| {
        let net = project.nets.values().find(|net| net.address == *address);
        net.map(|net| net.id.clone()).ok_or_else(|| (texts().unknown_group_address)(&address.to_string()))
    };

    addresses.iter().map(net_at).collect()
}

/// Give a function the group addresses that were typed. Those it has already
/// keep their roles and names.
pub fn set_nets(editor: &mut ProjectEditor, id: &FunctionId, nets: Vec<NetId>) -> zweidraehte_editor::Result<()> {
    edit(editor, id, |draft| {
        let mut known = std::mem::take(&mut draft.points);

        for net in nets {
            let point = known.iter().position(|point| point.net == net).map(|index| known.remove(index));
            draft.points.push(point.unwrap_or(FunctionPoint { net, role: None, name: None }));
        }
    })
}

pub fn remove_point(project: &AuthoredProject, id: &FunctionId, index: usize) -> Result<String, RenderError> {
    let function = project.functions.get(id).ok_or_else(|| RenderError::UnknownFunction(id.clone()))?;
    let mut draft = FunctionDraft::from(function);
    if index < draft.points.len() {
        draft.points.remove(index);
    }

    project.render_function_update(&draft)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_random_identifier_is_no_role() {
        assert!(is_random("7016363b-1cc2-400f-b6b8-1bb20a4b436d"));

        for role in ["SwitchOnOff", "", "7016363b", "7016363b-1cc2-400f-b6b8-1bb20a4b436x", "a-b-c-d-e"] {
            assert!(!is_random(role), "{role}");
        }
    }
}
