//! What the panes show of a project: its trees, and the tables of what is
//! selected in them.
//!
//! Everything here only reads the project. It is made once for each version
//! of the project and each selection, and not for each frame.

use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_editor::product::ComObjectRow;
use zweidraehte_editor::{Session, dpt_bits};
use zweidraehte_project::{
    AuthoredProject, BuildingSpace, FunctionId, GroupRange, Labels, Medium, MembershipRole, Net, NetId,
    NetSecurityPolicy, ObjectTexts, ProjectDevice, ProjectDeviceId, SegmentRef, SpaceId, SpaceKind, TopologyArea,
    TopologyLine, format_serial,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::catalog;
use crate::certificates;
use crate::columns::Column;
use crate::data_types;
use crate::details::{self, completion_cell, usage_label};
use crate::expert::{Aspect, PlanView};
use crate::functions;
use crate::home::project_name;
use crate::icons::{self, Icon};
use crate::interfaces;
use crate::language::texts;
use crate::monitor::Monitor;
use crate::navigation::{Item, View};
use crate::parameters::ParameterView;
use crate::settings::expert_mode;
use crate::status;
use crate::table::{Cell, Row, Table};
use crate::trades;
use crate::tree::{Node, path_to};

// ================================================================================
// Names
// ================================================================================

/// The name to show: the one given, or else the identifier.
pub fn name_or<'a>(labels: &'a Labels, id: &'a str) -> &'a str {
    labels.name.as_deref().unwrap_or(id)
}

/// A line or a segment as it is listed, with its medium: `1.1 Hall (TP)`.
fn segment_label(at: SegmentRef, name: &str, medium: Medium) -> String {
    let address = if at.is_main() { format!("{}.{}", at.area, at.line) } else { at.to_string() };

    format!("{address} {name} ({})", medium_label(medium))
}

/// All lines, each with the segments on it.
pub fn segments(project: &AuthoredProject) -> Vec<(String, SegmentRef)> {
    let lines = project.topology_tree().into_iter().flat_map(|area| area.lines);

    lines
        .flat_map(|line| {
            let main = SegmentRef::main(line.area, line.number);
            let below = line.segments.into_iter().map(|segment| (segment.at, segment.name, segment.medium));

            std::iter::once((main, line.name, line.medium)).chain(below).collect::<Vec<_>>()
        })
        .map(|(at, name, medium)| (segment_label(at, &name, medium), at))
        .collect()
}

pub fn medium_label(medium: Medium) -> &'static str {
    match medium {
        Medium::Tp1 => "TP",
        Medium::Pl110 => "PL",
        Medium::Rf => "RF",
        Medium::Ip => "IP",
    }
}

pub fn security_label(security: NetSecurityPolicy) -> &'static str {
    match security {
        NetSecurityPolicy::Automatic => texts().automatic,
        NetSecurityPolicy::Plain => texts().off,
        NetSecurityPolicy::Authentication => texts().authentication,
        NetSecurityPolicy::AuthenticationConfidentiality => texts().authentication_confidentiality,
    }
}

pub fn space_kind_label(kind: SpaceKind) -> &'static str {
    match kind {
        SpaceKind::Building => texts().building,
        SpaceKind::BuildingPart => texts().building_part,
        SpaceKind::Floor => texts().floor,
        SpaceKind::Room => texts().room,
        SpaceKind::DistributionBoard => texts().distribution_board,
        SpaceKind::Stairway => texts().stairway,
        SpaceKind::Corridor => texts().corridor,
        SpaceKind::Area => texts().space_area,
        SpaceKind::Ground => texts().ground,
        SpaceKind::Segment => texts().segment,
    }
}

/// The devices given, of those the project still has.
fn devices(
    project: &AuthoredProject,
    ids: impl IntoIterator<Item = ProjectDeviceId>,
) -> impl Iterator<Item = &ProjectDevice> {
    ids.into_iter().filter_map(|id| project.devices.get(&id))
}

pub fn individual_address_cell(address: IndividualAddress) -> Cell {
    Cell::numbered(u16::from_be_bytes([address.as_bytes()[0], address.as_bytes()[1]]), address.to_string())
}

/// The address of a device, or as much of it as its line says.
pub fn device_address(device: &ProjectDevice) -> String {
    match (device.address, device.place) {
        (Some(address), _) => address.to_string(),
        (None, Some(at)) => format!("{}.{}.-", at.area, at.line),
        (None, None) => "-.-.-".to_owned(),
    }
}

/// Where a device comes in a list by address. One without comes behind the
/// others of its line, and one that is on no line behind them all.
fn address_order(device: &ProjectDevice) -> u32 {
    let of_line = |at: SegmentRef| IndividualAddress::new(at.area, at.line, 0);
    let number = |address: IndividualAddress| u32::from(u16::from_be_bytes(address.0)) * 2;

    match (device.address, device.place) {
        (Some(address), _) => number(address),
        (None, Some(at)) => number(of_line(at)) + 2 * u32::from(u8::MAX) + 1,
        (None, None) => u32::MAX,
    }
}

pub fn device_address_cell(device: &ProjectDevice) -> Cell {
    Cell::numbered(address_order(device), device_address(device))
}

/// What a device is called: its address and its name.
pub fn device_label(device: &ProjectDevice) -> String {
    format!("{} {}", device_address(device), name_or(&device.labels, device.id.as_str()))
}

pub fn by_address(devices: &mut [&ProjectDevice]) {
    devices.sort_by_key(|device| address_order(device));
}

fn group_address_number(address: GroupAddress) -> u16 {
    u16::from_be_bytes([address.as_bytes()[0], address.as_bytes()[1]])
}

pub fn group_address_cell(address: GroupAddress) -> Cell {
    Cell::numbered(group_address_number(address), address.to_string())
}

pub fn range_of(address: GroupAddress) -> GroupRange {
    GroupRange::new(address.main_group(), Some(address.middle_group())).expect("an address has valid groups")
}

/// Whether `address` is in `range`, or in a middle group of it.
pub fn range_holds(range: GroupRange, address: GroupAddress) -> bool {
    let of_address = range_of(address);

    of_address == range || (range.middle().is_none() && of_address.main() == range.main())
}

/// The nets by address, each with its identifier.
fn nets_by_address(project: &AuthoredProject) -> Vec<&Net> {
    let mut nets: Vec<&Net> = project.nets.values().collect();
    nets.sort_by_key(|net| group_address_number(net.address));

    nets
}

// ================================================================================
// Trees
// ================================================================================

/// The tree of `view`: the search folders where it has any, and beside them
/// the root with everything else under it.
pub fn tree(session: &Session, view: View) -> Vec<Node<Item>> {
    let project = session.editor().project();
    let below = match view {
        View::Buildings => building_nodes(project),
        View::Topology => project.topology_tree().into_iter().map(|area| area_node(project, area)).collect(),
        View::GroupAddresses => range_nodes(project),
        View::Trades => trades::nodes(project),
        View::Catalog => catalog::nodes(session),
        View::Monitor | View::Page(_) => Vec::new(),
    };

    // What the buildings are in is the project, which has a name. The other
    // roots are what the view is called.
    let own_name = project.information.labels.name.clone();
    let root = match (view, own_name.or_else(|| project.project_path().map(project_name))) {
        (View::Buildings, Some(name)) => Node::new(Item::Project, icons::PROJECT, name),
        _ => Node::new(Item::Project, view.icon(), view.label()),
    }
    .with_children(below);
    let folders = search_folders(session, view);

    if folders.is_empty() {
        return vec![root];
    }

    vec![Node::new(Item::SearchFolders, icons::SEARCH_FOLDER, texts().search_folders).with_children(folders), root]
}

fn search_folders(session: &Session, view: View) -> Vec<Node<Item>> {
    let project = session.editor().project();
    let folder = |item, label, count| Node::new(item, icons::SEARCH_FOLDER, label).with_count(count);

    match view {
        View::Buildings => {
            let unplaced = project.devices_without_location();
            let count = unplaced.len();
            let devices = device_nodes(project, unplaced).collect();

            vec![folder(Item::NoSpace, texts().in_no_room, count).with_children(devices), outdated_folder(session)]
        }
        View::Topology => {
            let unplaced = project.devices_without_line();
            let count = unplaced.len();
            let devices = device_nodes(project, unplaced).collect();

            vec![folder(Item::NoLine, texts().in_no_line, count).with_children(devices), outdated_folder(session)]
        }
        View::Trades | View::Catalog | View::Monitor | View::Page(_) => Vec::new(),
        // The nets are in the tree already, each below its middle group, and
        // a second node for the same one would be selected along with it.
        View::GroupAddresses => {
            vec![folder(Item::Unlinked, texts().linked_with_nothing, unlinked_nets(project).count())]
        }
    }
}

/// The devices that do not hold what the project says, couplers among them.
fn outdated_folder(session: &Session) -> Node<Item> {
    let project = session.editor().project();
    let folder = Node::new(Item::Outdated, icons::SEARCH_FOLDER, texts().needs_programming);

    // As long as nothing is known there is no number: none would be one, too.
    if project.devices.values().all(|device| status::is_outdated(session, device).is_none()) {
        return folder;
    }

    let is_outdated = |device: &&ProjectDevice| status::is_outdated(session, device) == Some(true);
    let mut outdated: Vec<_> = project.devices.values().filter(is_outdated).collect();
    by_address(&mut outdated);

    let node = |device: &ProjectDevice| Node { key: Item::OutdatedDevice(device.id.clone()), ..device_node(device) };

    folder.with_count(outdated.len()).with_children(outdated.into_iter().map(node).collect())
}

fn unlinked_nets(project: &AuthoredProject) -> impl Iterator<Item = &NetId> {
    let links = project.devices.values().flat_map(ProjectDevice::all_memberships);
    let linked: BTreeSet<&NetId> = links.map(|membership| &membership.net).collect();

    project.nets.keys().filter(move |net| !linked.contains(net))
}

fn device_icon(device: &ProjectDevice) -> Icon {
    if device.coupler_role().is_some() { icons::COUPLER } else { icons::DEVICE }
}

pub fn device_node(device: &ProjectDevice) -> Node<Item> {
    Node::new(Item::Device(device.id.clone()), device_icon(device), device_label(device))
}

fn device_nodes(project: &AuthoredProject, ids: Vec<ProjectDeviceId>) -> impl Iterator<Item = Node<Item>> {
    devices(project, ids).map(device_node)
}

/// What the trees call `item`, and what stands for a group object, a product
/// or a certificate, which are in none of them.
pub fn label_of(session: &Session, item: &Item) -> (Icon, String) {
    if let Item::Product(selector) = item {
        let name = catalog::leaf(session, selector).map(|leaf| leaf.name.clone());
        return (icons::PRODUCT, name.unwrap_or_default());
    }
    if let Item::Certificate(key) = item {
        return (icons::CERTIFICATE, certificates::name(session.editor().project(), key));
    }
    if let Item::Object(id, number) = item {
        let editor = session.editor();
        let object = editor
            .device(id)
            .and_then(|product| product.view().com_object_rows.iter().find(|object| object.number == *number));
        let own = editor.project().devices.get(id).and_then(|device| device.objects.get(number));
        let name = own.and_then(|own| own.texts.name.as_deref()).or(object.map(|object| object.name.as_str()));

        return (icons::OBJECT, format!("{number} {}", name.unwrap_or_default()));
    }
    if let Some((icon, name)) = label_in_table(session, item) {
        return (icon, name.unwrap_or_default());
    }

    let node_in = |view| path_to(&tree(session, view), item)?.last().map(|node| (node.icon, node.label.clone()));

    View::ALL.into_iter().find_map(node_in).unwrap_or((icons::OBJECT, String::new()))
}

/// The same for what is listed with something else and has no node either.
fn label_in_table(session: &Session, item: &Item) -> Option<(Icon, Option<String>)> {
    let project = session.editor().project();

    Some(match item {
        Item::FunctionPoint(function, index) => (icons::NET, functions::point_label(project, function, *index)),
        Item::Task(index) => (icons::TASK, project.information.tasks.get(*index).map(|task| task.text.clone())),
        Item::Interface(device, number) => (icons::INTERFACE, interfaces::label(session, device, *number)),
        Item::AdditionalAddress(_, address) => (icons::INTERFACE, Some(address.to_string())),
        _ => return None,
    })
}

/// What several things are called together, and one by its name.
pub fn label_of_all(session: &Session, items: &[Item]) -> String {
    match items {
        [item] => label_of(session, item).1,
        _ => (texts().entries)(items.len()),
    }
}

fn building_nodes(project: &AuthoredProject) -> Vec<Node<Item>> {
    fn space_node(project: &AuthoredProject, space: BuildingSpace) -> Node<Item> {
        let label = name_or(&space.labels, space.id.as_str()).to_owned();
        let spaces = space.spaces.into_iter().map(|inner| space_node(project, inner));
        let functions = functions::nodes(project, &space.functions);
        let children = spaces.chain(functions).chain(device_nodes(project, space.devices)).collect();

        Node::new(Item::Space(space.id), icons::space(space.kind), label).with_children(children)
    }

    project.building_tree().into_iter().map(|space| space_node(project, space)).collect()
}

fn area_node(project: &AuthoredProject, area: TopologyArea) -> Node<Item> {
    let lines = area.lines.into_iter().map(|line| line_node(project, line)).collect();

    Node::new(Item::Area(area.number), icons::AREA, format!("{} {}", area.number, area.name)).with_children(lines)
}

fn line_node(project: &AuthoredProject, line: TopologyLine) -> Node<Item> {
    let label = format!("{}.{} {}", line.area, line.number, line.name);

    let segments = line.segments.into_iter().map(|segment| {
        let label = format!("{} {}", segment.at, segment.name);
        let devices = std::iter::once(segment.coupler).chain(segment.devices).collect();

        Node::new(Item::Segment(segment.at), icons::SEGMENT, label)
            .with_children(device_nodes(project, devices).collect())
    });
    let children = segments.chain(device_nodes(project, line.devices)).collect();

    Node::new(Item::Segment(SegmentRef::main(line.area, line.number)), icons::LINE, label).with_children(children)
}

/// The main groups with their middle groups and the nets in those. A group
/// is there when a net is in it or the project names it.
fn range_nodes(project: &AuthoredProject) -> Vec<Node<Item>> {
    let main_group = |range: GroupRange| GroupRange::new(range.main(), None).expect("the main group of a valid range");

    let mut nets: BTreeMap<GroupRange, Vec<&Net>> = BTreeMap::new();
    for net in nets_by_address(project) {
        nets.entry(range_of(net.address)).or_default().push(net);
    }

    let mut ranges: BTreeSet<GroupRange> = project.group_ranges.keys().chain(nets.keys()).copied().collect();
    ranges.extend(ranges.iter().copied().map(main_group).collect::<Vec<_>>());

    let label = |range: GroupRange| match project.group_ranges.get(&range).and_then(|declared| declared.name.as_ref()) {
        Some(name) => format!("{range} {name}"),
        None => range.to_string(),
    };

    let net_node = |net: &&Net| {
        let label = format!("{} {}", net.address, name_or(&net.labels, net.id.as_str()));
        Node::new(Item::Net(net.id.clone()), icons::NET, label)
    };

    let middle_node = |range: GroupRange| {
        let nets = nets.get(&range).into_iter().flatten().map(net_node).collect();
        Node::new(Item::Range(range), icons::MIDDLE_GROUP, label(range)).with_children(nets)
    };

    ranges
        .iter()
        .copied()
        .filter(|range| range.middle().is_none())
        .map(|main| {
            let middle = ranges.iter().copied().filter(|range| range.main() == main.main() && range.middle().is_some());

            Node::new(Item::Range(main), icons::MAIN_GROUP, label(main))
                .with_children(middle.map(middle_node).collect())
        })
        .collect()
}

// ================================================================================
// Tables
// ================================================================================

/// What a row of a table stands for: an item, or a group object linked with
/// it. The number keeps two objects of a device apart.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    pub item: Item,
    pub object: Option<u16>,
}

impl Entry {
    /// What the row stands for: the group object, where it is about one.
    pub fn stands_for(&self) -> Item {
        match (&self.item, self.object) {
            (Item::Device(id), Some(number)) => Item::Object(id.clone(), number),
            (item, _) => item.clone(),
        }
    }
}

impl From<Item> for Entry {
    fn from(item: Item) -> Self {
        Self { item, object: None }
    }
}

/// One tab of a pane, with the table in it.
pub struct Tab {
    pub title: &'static str,
    pub icon: Icon,
    pub content: Content,
}

pub enum Content {
    Table(Box<Table<Entry>>),
    Parameters(Box<ParameterView>),
    Plan(Box<PlanView>),
}

impl Tab {
    /// Tells the tabs of a pane apart, in whatever language.
    pub fn id(&self) -> &'static str {
        match &self.content {
            Content::Table(table) => table.id(),
            Content::Parameters(_) => "parameters",
            Content::Plan(plan) => plan.id(),
        }
    }

    /// How many rows there are, where there are rows.
    pub fn count(&self) -> Option<usize> {
        match &self.content {
            Content::Table(table) => Some(table.len()),
            Content::Parameters(_) | Content::Plan(_) => None,
        }
    }

    pub fn selected(&self) -> Option<&Item> {
        match &self.content {
            Content::Table(table) => table.selected().map(|entry| &entry.item),
            Content::Parameters(_) | Content::Plan(_) => None,
        }
    }

    /// All that is selected, where the tab is a table.
    pub fn selection(&self) -> Vec<Entry> {
        match &self.content {
            Content::Table(table) => table.selection(),
            Content::Parameters(_) | Content::Plan(_) => Vec::new(),
        }
    }

    /// Show in a table of group addresses what `monitor` has last seen of each.
    pub fn show_values(&mut self, session: &Session, monitor: &Monitor) {
        let Content::Table(table) = &mut self.content else { return };
        let nets = &session.editor().project().nets;

        table.fill(LAST_VALUE, monitor.values_revision(), |entry| {
            let net = if let Item::Net(id) = &entry.item { nets.get(id) } else { None };

            Cell::text(net.and_then(|net| monitor.last_value(net.address)).unwrap_or_default())
        });
    }

    /// Show what `old` does, which was made before the project changed.
    pub fn look_like(&mut self, old: Self, session: &Session) {
        match (&mut self.content, old.content) {
            (Content::Table(table), Content::Table(old)) => table.look_like(*old),
            (Content::Parameters(parameters), Content::Parameters(old)) => parameters.look_like(*old, session),
            (Content::Plan(plan), Content::Plan(old)) => plan.look_like(*old, session),
            _ => {}
        }
    }
}

/// The tabs of `item`: what is in it, or is linked with it.
pub fn tabs(session: &Session, view: View, item: &Item) -> Vec<Tab> {
    let project = session.editor().project();
    let tasks = || (!project.information.tasks.is_empty()).then(|| details::task_tab(project));

    match item {
        Item::Project => match view {
            View::Buildings => {
                let tabs = [
                    device_tab(session, |_| true),
                    space_tab(project, project.building_tree()),
                    functions::tab(session, |_| true),
                ];
                tabs.into_iter().chain(tasks()).chain(certificates::tab(session)).collect()
            }
            View::Topology => {
                let tabs = [device_tab(session, |_| true), line_tab(project, |_| true)];
                tabs.into_iter().chain(tasks()).chain(certificates::tab(session)).collect()
            }
            View::GroupAddresses => vec![net_tab(session, |_| true)],
            View::Trades => trades::tabs(session, None),
            View::Catalog => vec![catalog::product_tab(session, item)],
            // These are drawn instead of the tree and the tabs.
            View::Monitor | View::Page(_) => Vec::new(),
        },

        Item::Space(id) => {
            let Some(space) = find_space(project.building_tree(), id) else { return Vec::new() };
            let mut inside = BTreeSet::new();
            collect_devices(&space, &mut inside);
            let mut functions = BTreeSet::new();
            collect_functions(&space, &mut functions);

            vec![
                device_tab(session, |device| inside.contains(&device.id)),
                space_tab(project, space.spaces),
                functions::tab(session, |function| functions.contains(&function.id)),
            ]
        }
        Item::SearchFolders => vec![search_folder_tab(session, view)],
        Item::Unlinked => {
            let unlinked: BTreeSet<&NetId> = unlinked_nets(project).collect();
            vec![net_tab(session, |net| unlinked.contains(&net.id))]
        }
        Item::NoSpace => vec![device_tab(session, |device| device.location.is_none())],
        Item::NoLine => vec![device_tab(session, |device| device.place.is_none())],
        Item::Outdated => vec![device_tab(session, |device| status::is_outdated(session, device) == Some(true))],

        Item::Area(area) => {
            vec![
                device_tab(session, |device| is_in(device, |at| at.area == *area)),
                line_tab(project, |line| line.area == *area),
            ]
        }
        Item::Segment(at) if at.is_main() => {
            let is_on_line = |other: SegmentRef| (other.area, other.line) == (at.area, at.line);
            vec![device_tab(session, |device| is_in(device, is_on_line)), segment_tab(project, *at)]
        }
        Item::Segment(at) => vec![device_tab(session, |device| device.place == Some(*at))],

        Item::Range(range) => vec![net_tab(session, |net| {
            let of_net = range_of(net.address);
            of_net == *range || (range.middle().is_none() && of_net.main() == range.main())
        })],
        Item::Net(id) => vec![linked_devices_tab(session, id)],
        Item::Device(id) => {
            let Some(device) = project.devices.get(id) else { return Vec::new() };
            let parameters = Tab {
                title: texts().parameters,
                icon: icons::PARAMETERS,
                content: Content::Parameters(Box::new(ParameterView::new(session, id))),
            };

            let mut tabs = vec![object_tab(session, device), parameters];
            tabs.extend(interfaces::tab(session, device));

            if expert_mode() {
                let plans = [
                    (texts().memory, icons::MEMORY, Aspect::Memory),
                    (texts().tables, icons::TABLE, Aspect::Tables),
                    (texts().load_procedure, icons::PROCEDURE, Aspect::Procedure),
                ];
                tabs.extend(plans.map(|(title, icon, aspect)| Tab {
                    title,
                    icon,
                    content: Content::Plan(Box::new(PlanView::new(session, id, aspect))),
                }));
            }

            tabs
        }
        Item::Function(id) => functions::point_tab(session, id).into_iter().collect(),
        Item::Trade(id) => trades::tabs(session, Some(id)),
        Item::Manufacturer(_) | Item::CatalogSection(_) => vec![catalog::product_tab(session, item)],
        Item::OutdatedDevice(_) => tabs(session, view, &item.found()),

        Item::Object(..) | Item::Product(_) | Item::Certificate(_) => Vec::new(),
        Item::FunctionPoint(..) | Item::Task(_) | Item::Interface(..) | Item::AdditionalAddress(..) => Vec::new(),
    }
}

/// Whether the device is on a segment that `is_there` takes.
pub fn is_in(device: &ProjectDevice, is_there: impl FnOnce(SegmentRef) -> bool) -> bool {
    device.place.is_some_and(is_there)
}

fn find_space(spaces: Vec<BuildingSpace>, id: &SpaceId) -> Option<BuildingSpace> {
    spaces.into_iter().find_map(|space| if space.id == *id { Some(space) } else { find_space(space.spaces, id) })
}

fn collect_devices(space: &BuildingSpace, inside: &mut BTreeSet<ProjectDeviceId>) {
    inside.extend(space.devices.iter().cloned());

    for inner in &space.spaces {
        collect_devices(inner, inside);
    }
}

fn collect_functions(space: &BuildingSpace, inside: &mut BTreeSet<FunctionId>) {
    inside.extend(space.functions.iter().cloned());

    for inner in &space.spaces {
        collect_functions(inner, inside);
    }
}

/// How the project spells the place a device is in.
pub fn place_of(project: &AuthoredProject, device: &ProjectDevice) -> String {
    device
        .location
        .as_ref()
        .and_then(|id| project.spaces.get(id))
        .map(|space| name_or(&space.labels, space.id.as_str()).to_owned())
        .unwrap_or_default()
}

/// The devices that `is_shown` takes, by address. What is known of their
/// products comes later, once the packages are read, and their programming
/// status after that.
pub fn device_tab(session: &Session, is_shown: impl Fn(&ProjectDevice) -> bool) -> Tab {
    let [address, application, parameters, group_communication, medium] = texts().loaded_parts;

    let columns = vec![
        Column::of_icons(),
        Column::headed_by("security", texts().data_secure, icons::SECURITY),
        Column::new("address", texts().address, 80.0),
        Column::new("name", texts().name, 220.0),
        Column::new("room", texts().room, 150.0),
        // Named as they are for short wherever devices are programmed.
        Column::abbreviated("loaded_address", address, "Adr"),
        Column::abbreviated("loaded_application", application, "Prg"),
        Column::abbreviated("loaded_parameters", parameters, "Par"),
        Column::abbreviated("loaded_group_communication", group_communication, "Grp"),
        Column::abbreviated("loaded_medium", medium, "Cfg"),
        Column::new("application", texts().application, 260.0),
        Column::new("product", texts().product, 260.0),
        Column::new("manufacturer", texts().manufacturer, 150.0),
        Column::new("order_number", texts().order_number, 120.0),
        Column::new("serial_number", texts().serial_number, 120.0),
        Column::new("last_download", texts().last_loaded, 130.0),
        Column::new("description", texts().description, 160.0),
        Column::new("comment", texts().comment, 160.0).on_demand(),
        Column::new("medium", texts().medium, 70.0).on_demand(),
        Column::new("mask_version", texts().mask_version, 110.0).on_demand(),
        Column::new("left_out", texts().left_out, 110.0).on_demand(),
        Column::new("completion", texts().completion, 180.0).on_demand(),
        Column::new("broken", texts().broken, 110.0).on_demand(),
        Column::new("installation_hints", texts().installation_hints, 200.0).on_demand(),
        Column::new("identifier", texts().identifier, 160.0).on_demand(),
    ];

    let project = session.editor().project();
    let mut shown: Vec<&ProjectDevice> = project.devices.values().filter(|device| is_shown(device)).collect();
    by_address(&mut shown);

    let rows = shown
        .into_iter()
        .map(|device| (device, session.product_label(device)))
        .map(|(device, product)| {
            let [address, application, parameters, group_communication, medium] = status::cells(session, device);

            Row {
                key: Item::Device(device.id.clone()).into(),
                cells: vec![
                    Cell::icon(Some(device_icon(device))),
                    Cell::icon(device.data_secure.is_enabled().then_some(icons::SECURED)),
                    device_address_cell(device),
                    Cell::text(name_or(&device.labels, device.id.as_str())),
                    Cell::text(place_of(project, device)),
                    address,
                    application,
                    parameters,
                    group_communication,
                    medium,
                    Cell::text(product.map(|product| product.application.as_str()).unwrap_or_default()),
                    Cell::text(product.map(|product| product.name.as_str()).unwrap_or_default()),
                    Cell::text(product.map(|product| product.manufacturer.as_str()).unwrap_or_default()),
                    Cell::text(product.map(|product| product.order_number.as_str()).unwrap_or_default()),
                    Cell::text(device.serial.map(|serial| format_serial(&serial)).unwrap_or_default()),
                    status::last_download_cell(session, &device.id),
                    Cell::text(device.labels.description.as_deref().unwrap_or_default()),
                    Cell::text(device.labels.comment.as_deref().unwrap_or_default()),
                    Cell::text(device.medium.map(medium_label).unwrap_or_default()),
                    Cell::text(product.map(|product| product.mask_version.as_str()).unwrap_or_default()),
                    Cell::text(if device.active { "" } else { texts().yes }),
                    completion_cell(device.labels.completion),
                    Cell::text(if device.details.is_broken { texts().yes } else { "" }),
                    Cell::text(device.details.installation_hints.as_deref().unwrap_or_default()),
                    Cell::text(device.id.as_str()),
                ],
            }
        })
        .collect();

    Tab {
        title: texts().devices,
        icon: icons::DEVICE,
        content: Content::Table(Box::new(Table::new("devices", columns, rows).sorted_by(2))),
    }
}

fn search_folder_tab(session: &Session, view: View) -> Tab {
    let columns =
        vec![Column::of_icons(), Column::new("name", texts().name, 240.0), Column::new("found", texts().found, 80.0)];

    let rows = search_folders(session, view)
        .into_iter()
        .map(|folder| {
            let count = match folder.count {
                Some(count) => Cell::numbered(count as u64, count.to_string()),
                None => Cell::text(""),
            };

            Row { key: folder.key.into(), cells: vec![Cell::icon(Some(folder.icon)), Cell::text(folder.label), count] }
        })
        .collect();

    Tab {
        title: texts().search_folders,
        icon: icons::SEARCH_FOLDER,
        content: Content::Table(Box::new(Table::new("search folders", columns, rows).sorted_by(1))),
    }
}

fn space_tab(project: &AuthoredProject, spaces: Vec<BuildingSpace>) -> Tab {
    let columns = vec![
        Column::of_icons(),
        Column::new("name", texts().name, 240.0),
        Column::new("kind", texts().kind, 140.0),
        Column::new("devices", texts().devices, 80.0),
        Column::new("description", texts().description, 160.0),
        Column::new("comment", texts().comment, 160.0).on_demand(),
        Column::new("number", texts().number, 80.0).on_demand(),
        Column::new("usage", texts().usage, 140.0).on_demand(),
        Column::new("completion", texts().completion, 180.0).on_demand(),
        Column::new("identifier", texts().identifier, 160.0).on_demand(),
    ];

    let rows = spaces
        .into_iter()
        .map(|space| {
            let mut inside = BTreeSet::new();
            collect_devices(&space, &mut inside);
            let details = project.spaces.get(&space.id).map(|space| space.details.clone()).unwrap_or_default();

            Row {
                cells: vec![
                    Cell::icon(Some(icons::space(space.kind))),
                    Cell::text(name_or(&space.labels, space.id.as_str())),
                    Cell::text(space_kind_label(space.kind)),
                    Cell::numbered(inside.len() as u64, inside.len().to_string()),
                    Cell::text(space.labels.description.unwrap_or_default()),
                    Cell::text(space.labels.comment.unwrap_or_default()),
                    Cell::text(details.number.unwrap_or_default()),
                    Cell::text(details.usage.as_deref().map(usage_label).unwrap_or_default()),
                    completion_cell(space.labels.completion),
                    Cell::text(space.id.as_str()),
                ],
                key: Item::Space(space.id).into(),
            }
        })
        .collect();

    Tab {
        title: texts().spaces,
        icon: icons::BUILDINGS,
        content: Content::Table(Box::new(Table::new("spaces", columns, rows).sorted_by(1))),
    }
}

fn line_tab(project: &AuthoredProject, is_shown: impl Fn(&TopologyLine) -> bool) -> Tab {
    let columns = vec![
        Column::of_icons(),
        Column::new("line", texts().line, 80.0),
        Column::new("name", texts().name, 240.0),
        Column::new("medium", texts().medium, 80.0),
        Column::new("devices", texts().devices, 80.0),
        Column::new("domain", texts().domain_address, 160.0),
        Column::new("segments", texts().segments, 90.0).on_demand(),
        Column::new("description", texts().description, 160.0).on_demand(),
        Column::new("comment", texts().comment, 160.0).on_demand(),
        Column::new("completion", texts().completion, 180.0).on_demand(),
    ];

    let rows = project
        .topology_tree()
        .into_iter()
        .flat_map(|area| area.lines)
        .filter(is_shown)
        .map(|line| {
            let count = project
                .devices
                .values()
                .filter(|device| is_in(device, |at| (at.area, at.line) == (line.area, line.number)))
                .count();

            Row {
                key: Item::Segment(SegmentRef::main(line.area, line.number)).into(),
                cells: vec![
                    Cell::icon(Some(icons::LINE)),
                    Cell::numbered(
                        u16::from_be_bytes([line.area, line.number]),
                        format!("{}.{}", line.area, line.number),
                    ),
                    Cell::text(line.name),
                    Cell::text(medium_label(line.medium)),
                    Cell::numbered(count as u64, count.to_string()),
                    Cell::text(line.domain.map(|domain| domain.to_string()).unwrap_or_default()),
                    Cell::numbered(line.segments.len() as u64, line.segments.len().to_string()),
                    Cell::text(line.labels.description.unwrap_or_default()),
                    Cell::text(line.labels.comment.unwrap_or_default()),
                    completion_cell(line.labels.completion),
                ],
            }
        })
        .collect();

    Tab {
        title: texts().lines,
        icon: icons::LINE,
        content: Content::Table(Box::new(Table::new("lines", columns, rows).sorted_by(1))),
    }
}

fn segment_tab(project: &AuthoredProject, line: SegmentRef) -> Tab {
    let columns = vec![
        Column::of_icons(),
        Column::new("segment", texts().segment, 80.0),
        Column::new("name", texts().name, 240.0),
        Column::new("medium", texts().medium, 80.0),
        Column::new("coupler", texts().coupler, 200.0),
        Column::new("devices", texts().devices, 80.0),
        Column::new("domain", texts().domain_address, 160.0),
        Column::new("description", texts().description, 160.0).on_demand(),
        Column::new("comment", texts().comment, 160.0).on_demand(),
        Column::new("completion", texts().completion, 180.0).on_demand(),
    ];

    let rows = project
        .topology_tree()
        .into_iter()
        .flat_map(|area| area.lines)
        .filter(|candidate| (candidate.area, candidate.number) == (line.area, line.line))
        .flat_map(|line| line.segments)
        .map(|segment| {
            // The coupler is a device of the segment as well.
            let count = segment.devices.len() + 1;
            let coupler = project.devices.get(&segment.coupler).map(|device| device_node(device).label);

            Row {
                key: Item::Segment(segment.at).into(),
                cells: vec![
                    Cell::icon(Some(icons::SEGMENT)),
                    Cell::numbered(segment.at.segment, segment.at.to_string()),
                    Cell::text(segment.name),
                    Cell::text(medium_label(segment.medium)),
                    Cell::text(coupler.unwrap_or_default()),
                    Cell::numbered(count as u64, count.to_string()),
                    Cell::text(segment.domain.map(|domain| domain.to_string()).unwrap_or_default()),
                    Cell::text(segment.labels.description.unwrap_or_default()),
                    Cell::text(segment.labels.comment.unwrap_or_default()),
                    completion_cell(segment.labels.completion),
                ],
            }
        })
        .collect();

    Tab {
        title: texts().segments,
        icon: icons::SEGMENT,
        content: Content::Table(Box::new(Table::new("segments", columns, rows).sorted_by(1))),
    }
}

/// The column of the group addresses that [`Tab::show_values`] fills.
const LAST_VALUE: &str = "last_value";

fn net_tab(session: &Session, is_shown: impl Fn(&Net) -> bool) -> Tab {
    let project = session.editor().project();
    let columns = vec![
        Column::of_icons(),
        Column::headed_by("security", texts().data_secure, icons::SECURITY),
        Column::new("address", texts().address, 80.0),
        Column::new("name", texts().name, 280.0),
        Column::new("data_type", texts().data_type, 150.0),
        Column::new("length", texts().length, 70.0),
        Column::new("objects", texts().objects, 70.0),
        Column::new(LAST_VALUE, texts().last_value, 110.0),
        Column::new("description", texts().description, 160.0),
        Column::new("comment", texts().comment, 160.0).on_demand(),
        Column::new("security_policy", texts().security, 160.0).on_demand(),
        Column::new("central", texts().central, 120.0).on_demand(),
        Column::new("unfiltered", texts().unfiltered, 200.0).on_demand(),
        Column::new("completion", texts().completion, 180.0).on_demand(),
        Column::new("identifier", texts().identifier, 160.0).on_demand(),
    ];

    // Counted once for all nets: asking every device for every net would
    // take as many steps as there are nets times objects.
    let mut objects: BTreeMap<&NetId, u32> = BTreeMap::new();
    for membership in project.devices.values().flat_map(ProjectDevice::all_memberships) {
        *objects.entry(&membership.net).or_default() += 1;
    }

    let rows = nets_by_address(project)
        .into_iter()
        .filter(|net| is_shown(net))
        .map(|net| {
            let linked = objects.get(&net.id).copied().unwrap_or_default();

            Row {
                key: Item::Net(net.id.clone()).into(),
                cells: vec![
                    Cell::icon(Some(icons::NET)),
                    Cell::icon(is_secured(project, net).then_some(icons::SECURED)),
                    group_address_cell(net.address),
                    Cell::text(name_or(&net.labels, net.id.as_str())),
                    data_types::cell(session.datapoint_types(), net.dpt.as_deref().unwrap_or_default()),
                    length_cell(net),
                    Cell::numbered(linked, linked.to_string()),
                    // The monitor knows it, which is not part of the project.
                    Cell::text(""),
                    Cell::text(net.labels.description.as_deref().unwrap_or_default()),
                    Cell::text(net.labels.comment.as_deref().unwrap_or_default()),
                    Cell::text(security_label(net.security)),
                    Cell::text(if net.central { texts().yes } else { "" }),
                    unfiltered_cell(project, net),
                    completion_cell(net.labels.completion),
                    Cell::text(net.id.as_str()),
                ],
            }
        })
        .collect();

    Tab {
        title: texts().group_addresses,
        icon: icons::GROUP_ADDRESSES,
        content: Content::Table(Box::new(Table::new("nets", columns, rows).sorted_by(2))),
    }
}

/// How long the values of the net are, as far as its data type tells.
fn length_cell(net: &Net) -> Cell {
    match net.dpt.as_deref().and_then(dpt_bits) {
        Some(bits) => Cell::numbered(bits as u64, (texts().data_length)(bits)),
        None => Cell::text(""),
    }
}

/// Whether couplers always pass the net on, and which group sees to that where
/// the net does not say so itself.
fn unfiltered_cell(project: &AuthoredProject, net: &Net) -> Cell {
    match project.unfiltered_group_of(net.address) {
        _ if net.unfiltered => Cell::text(texts().yes),
        Some(range) => Cell::text((texts().by_group)(&range.to_string())),
        None => Cell::text(""),
    }
}

/// Whether the project itself says that the net is secured. What an automatic
/// net comes to depends on the products linked with it, which are not read
/// here.
fn is_secured(project: &AuthoredProject, net: &Net) -> bool {
    let effective = project.effective_net_security(&net.id).unwrap_or(net.security);

    matches!(effective, NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality)
}

fn role_label(role: MembershipRole) -> &'static str {
    match role {
        MembershipRole::Primary => texts().sending,
        MembershipRole::Additional => texts().listening,
    }
}

/// The nets an object of `device` is linked with, the one it sends to first.
pub fn linked_nets<'a>(project: &'a AuthoredProject, device: &'a ProjectDevice, number: u16) -> Vec<&'a Net> {
    let Some(object) = device.objects.get(&number) else { return Vec::new() };

    let mut memberships: Vec<_> = object.memberships.iter().collect();
    memberships.sort_by_key(|membership| membership.role != MembershipRole::Primary);

    memberships.into_iter().filter_map(|membership| project.nets.get(&membership.net)).collect()
}

pub fn addresses_of(nets: &[&Net]) -> String {
    nets.iter().map(|net| net.address.to_string()).collect::<Vec<_>>().join(", ")
}

/// The data types of the objects linked with `net`, as far as their products
/// are loaded and name any.
pub fn linked_data_types(session: &Session, net: &NetId) -> Vec<String> {
    let linked = |device: &ProjectDevice, number: u16| {
        let object = device.objects.get(&number);
        object.is_some_and(|object| object.memberships.iter().any(|membership| membership.net == *net))
    };

    let types: BTreeSet<String> = session
        .editor()
        .project()
        .devices
        .values()
        .filter_map(|device| Some((device, session.editor().device(&device.id)?)))
        .flat_map(|(device, product)| {
            product.view().com_object_rows.iter().filter(|object| linked(device, object.number))
        })
        .map(|object| data_types::id_of_product(&object.dpt))
        .collect();

    // Some products say nothing, or name no type that there is.
    types.into_iter().filter(|id| id.starts_with(|first: char| first.is_ascii_digit())).collect()
}

/// The group objects of `device`. What they are called and what they do is
/// known once the product is loaded; until then there are only those with a
/// link.
fn object_tab(session: &Session, device: &ProjectDevice) -> Tab {
    let project = session.editor().project();
    let [communication, read, write, transmit, update, read_on_init] = texts().flag_letters;
    let columns = vec![
        Column::of_icons(),
        Column::headed_by("security", texts().data_secure, icons::SECURITY),
        Column::new("number", texts().number, 70.0),
        Column::new("name", texts().name, 220.0),
        Column::new("function", texts().function, 180.0),
        Column::new("linked_with", texts().linked_with, 200.0),
        Column::new("group_addresses", texts().group_addresses, 120.0),
        Column::new("length", texts().length, 70.0),
        Column::headed_by("communication", texts().communication, communication),
        Column::headed_by("read", texts().read, read),
        Column::headed_by("write", texts().write, write),
        Column::headed_by("transmit", texts().transmit, transmit),
        Column::headed_by("update", texts().update, update),
        Column::headed_by("read_on_init", texts().read_on_init, read_on_init).on_demand(),
        Column::new("data_type", texts().data_type, 150.0),
        Column::new("priority", texts().priority, 90.0),
        Column::new("description", texts().description, 160.0).on_demand(),
    ];
    let nothing = ObjectTexts::default();

    let product = session.editor().device(&device.id);
    let known: BTreeMap<u16, &ComObjectRow> = product
        .into_iter()
        .flat_map(|product| &product.view().com_object_rows)
        .map(|object| (object.number, object))
        .collect();

    // A link stays in the project when a parameter switches its object off,
    // and the device cannot be programmed until it is gone. So it has to be
    // in sight.
    let linked =
        device.objects.values().filter(|object| !object.memberships.is_empty()).map(|object| object.com_object);
    let numbers: BTreeSet<u16> = known.keys().copied().chain(linked).collect();

    let rows = numbers
        .into_iter()
        .map(|number| {
            let object = known.get(&number).copied();
            let own = product.and_then(|it| it.view().object_flag_overrides.get(&number).copied()).unwrap_or_default();
            let nets = linked_nets(project, device, number);
            let names: Vec<_> = nets.iter().map(|net| name_or(&net.labels, net.id.as_str())).collect();

            // What the user calls it, and what the product does otherwise.
            let called = device.objects.get(&number).map_or(&nothing, |object| &object.texts);
            let or_product = |text: &Option<String>, of: fn(&ComObjectRow) -> String| {
                Cell::text(text.clone().or_else(|| object.map(of)).unwrap_or_default())
            };

            let is_lost = object.is_none() && product.is_some();
            let is_secured = nets.first().is_some_and(|net| is_secured(project, net));
            let text = |of: fn(&ComObjectRow) -> String| Cell::text(object.map(of).unwrap_or_default());
            let flag = |of: fn(&ComObjectRow) -> bool| Cell::icon(object.is_some_and(of).then_some(icons::ON));

            Row {
                key: Entry { item: Item::Object(device.id.clone(), number), object: Some(number) },
                cells: vec![
                    Cell::icon(Some(if is_lost { icons::LOST_OBJECT } else { icons::OBJECT })),
                    Cell::icon(is_secured.then_some(icons::SECURED)),
                    Cell::numbered(number, number.to_string()),
                    if is_lost {
                        Cell::text(texts().switched_off)
                    } else {
                        or_product(&called.name, |object| object.name.clone())
                    },
                    or_product(&called.function, |object| object.function.clone()),
                    Cell::text(names.join(", ")),
                    match nets.first() {
                        Some(net) => Cell::numbered(group_address_number(net.address), addresses_of(&nets)),
                        None => Cell::text(""),
                    },
                    text(|object| object.size.clone()),
                    flag(|object| object.flag_c).changed(own.communication.is_some()),
                    flag(|object| object.flag_r).changed(own.read.is_some()),
                    flag(|object| object.flag_w).changed(own.write.is_some()),
                    flag(|object| object.flag_t).changed(own.transmit.is_some()),
                    flag(|object| object.flag_u).changed(own.update.is_some()),
                    flag(|object| object.flag_i).changed(own.read_on_init.is_some()),
                    match called.dpt.clone().or_else(|| object.map(|object| data_types::id_of_product(&object.dpt))) {
                        Some(data_type) => data_types::cell(session.datapoint_types(), &data_type),
                        None => Cell::text(""),
                    },
                    text(|object| priority_label(&object.priority).to_owned()).changed(own.priority.is_some()),
                    Cell::text(called.description.as_deref().unwrap_or_default()),
                ],
            }
        })
        .collect();

    Tab {
        title: texts().group_objects,
        icon: icons::OBJECT,
        content: Content::Table(Box::new(Table::new("objects", columns, rows).sorted_by(2).with_switch())),
    }
}

/// `priority` is spelled as in the object table of the editor.
pub fn priority_label(priority: &str) -> &'static str {
    match priority {
        "System" => texts().priority_system,
        "High" => texts().priority_high,
        "Alarm" => texts().priority_urgent,
        _ => texts().priority_low,
    }
}

fn linked_devices_tab(session: &Session, net: &NetId) -> Tab {
    let project = session.editor().project();
    let columns = vec![
        Column::of_icons(),
        Column::new("address", texts().address, 80.0),
        Column::new("device", texts().device, 280.0),
        Column::new("object", texts().object, 70.0),
        Column::new("role", texts().role, 90.0),
        Column::new("room", texts().room, 150.0),
        Column::new("product", texts().product, 260.0),
        Column::new("application", texts().application, 260.0).on_demand(),
        Column::new("description", texts().description, 160.0),
    ];

    let links = project.devices.values().flat_map(|device| {
        // A hidden object has no number that could be shown without its product.
        let shown = device.objects.values().map(|object| (Some(object.com_object), &object.memberships));
        let hidden = device.inactive_objects.values().map(|object| (None, &object.memberships));

        shown.chain(hidden).flat_map(move |(number, memberships)| {
            let of_net = memberships.iter().filter(|membership| membership.net == *net);
            of_net.map(move |membership| (device, number, membership))
        })
    });

    let rows = links
        .map(|(device, number, membership)| (device, number, membership, session.product_label(device)))
        .map(|(device, number, membership, product)| Row {
            key: Entry { item: Item::Device(device.id.clone()), object: number },
            cells: vec![
                Cell::icon(Some(icons::LINK)),
                device_address_cell(device),
                Cell::text(name_or(&device.labels, device.id.as_str())),
                match number {
                    Some(number) => Cell::numbered(number, number.to_string()),
                    None => Cell::text(texts().switched_off),
                },
                Cell::text(role_label(membership.role)),
                Cell::text(place_of(project, device)),
                Cell::text(product.map(|product| product.name.as_str()).unwrap_or_default()),
                Cell::text(product.map(|product| product.application.as_str()).unwrap_or_default()),
                Cell::text(device.labels.description.as_deref().unwrap_or_default()),
            ],
        })
        .collect();

    Tab {
        title: texts().linked_objects,
        icon: icons::LINK,
        content: Content::Table(Box::new(Table::new("linked devices", columns, rows).sorted_by(1))),
    }
}
