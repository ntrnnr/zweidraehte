//! What the panes show of a project: its trees, the tables of what is
//! selected in them, and the properties of one thing.
//!
//! Everything here only reads the project. It is made once for each version
//! of the project and each selection, and not for each frame.

use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_editor::Session;
use zweidraehte_project::{
    AuthoredProject, BuildingSpace, DomainAddress, GroupRange, Labels, Medium, MembershipRole, Net, NetId,
    NetSecurityPolicy, ProductReference, ProjectDevice, ProjectDeviceId, SegmentRef, SpaceId, SpaceKind, TopologyArea,
    TopologyLine, format_serial,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::icons::{self, Icon};
use crate::navigation::{Item, View};
use crate::table::{Cell, Column, Row, Table};
use crate::tree::Node;

// ================================================================================
// Names
// ================================================================================

/// The name to show: the one given, or else the identifier.
fn name_or<'a>(labels: &'a Labels, id: &'a str) -> &'a str {
    labels.name.as_deref().unwrap_or(id)
}

fn medium_label(medium: Medium) -> &'static str {
    match medium {
        Medium::Tp1 => "TP",
        Medium::Pl110 => "PL",
        Medium::Rf => "RF",
        Medium::Ip => "IP",
    }
}

fn security_label(security: NetSecurityPolicy) -> &'static str {
    match security {
        NetSecurityPolicy::Automatic => "Automatic",
        NetSecurityPolicy::Plain => "Off",
        NetSecurityPolicy::Authentication => "Authentication",
        NetSecurityPolicy::AuthenticationConfidentiality => "Authentication and confidentiality",
    }
}

fn space_kind_label(kind: SpaceKind) -> &'static str {
    match kind {
        SpaceKind::Building => "Building",
        SpaceKind::BuildingPart => "Building part",
        SpaceKind::Floor => "Floor",
        SpaceKind::Room => "Room",
        SpaceKind::DistributionBoard => "Distribution board",
        SpaceKind::Stairway => "Stairway",
        SpaceKind::Corridor => "Corridor",
        SpaceKind::Area => "Area",
        SpaceKind::Ground => "Ground",
        SpaceKind::Segment => "Segment",
    }
}

/// The devices given, of those the project still has.
fn devices(
    project: &AuthoredProject,
    ids: impl IntoIterator<Item = ProjectDeviceId>,
) -> impl Iterator<Item = &ProjectDevice> {
    ids.into_iter().filter_map(|id| project.devices.get(&id))
}

fn individual_address_cell(address: IndividualAddress) -> Cell {
    Cell::numbered(u16::from_be_bytes([address.as_bytes()[0], address.as_bytes()[1]]), address.to_string())
}

fn group_address_number(address: GroupAddress) -> u16 {
    u16::from_be_bytes([address.as_bytes()[0], address.as_bytes()[1]])
}

fn group_address_cell(address: GroupAddress) -> Cell {
    Cell::numbered(group_address_number(address), address.to_string())
}

fn range_of(address: GroupAddress) -> GroupRange {
    GroupRange::new(address.main_group(), Some(address.middle_group())).expect("an address has valid groups")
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

/// The tree of `view`. Its first node stands for the whole project.
pub fn tree(project: &AuthoredProject, view: View) -> Vec<Node<Item>> {
    let everything = Node::new(Item::Project, view.icon(), view.label());

    let below = match view {
        View::Buildings => building_nodes(project),
        View::Topology => project.topology_tree().into_iter().map(|area| area_node(project, area)).collect(),
        View::GroupAddresses => range_nodes(project),
    };

    std::iter::once(everything).chain(below).collect()
}

fn device_icon(device: &ProjectDevice) -> Icon {
    if device.coupler_role().is_some() { icons::COUPLER } else { icons::DEVICE }
}

fn device_node(device: &ProjectDevice) -> Node<Item> {
    let label = format!("{} {}", device.address, name_or(&device.labels, device.id.as_str()));

    Node::new(Item::Device(device.id.clone()), device_icon(device), label)
}

fn device_nodes(project: &AuthoredProject, ids: Vec<ProjectDeviceId>) -> impl Iterator<Item = Node<Item>> {
    devices(project, ids).map(device_node)
}

fn building_nodes(project: &AuthoredProject) -> Vec<Node<Item>> {
    fn space_node(project: &AuthoredProject, space: BuildingSpace) -> Node<Item> {
        let label = name_or(&space.labels, space.id.as_str()).to_owned();
        let spaces = space.spaces.into_iter().map(|inner| space_node(project, inner));
        let children = spaces.chain(device_nodes(project, space.devices)).collect();

        Node::new(Item::Space(space.id), icons::space(space.kind), label).with_children(children)
    }

    let mut nodes = Vec::new();
    let unplaced = project.devices_without_location();

    // What still has to be put somewhere comes first, and only while there
    // is something.
    if !unplaced.is_empty() {
        let count = unplaced.len();
        let devices = device_nodes(project, unplaced).collect();
        nodes.push(
            Node::new(Item::NoSpace, icons::SEARCH_FOLDER, "In no room").with_count(count).with_children(devices),
        );
    }

    nodes.extend(project.building_tree().into_iter().map(|space| space_node(project, space)));
    nodes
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

    let label = |range: GroupRange| match project.group_ranges.get(&range) {
        Some(named) => format!("{range} {}", named.name),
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub item: Item,
    pub object: Option<u16>,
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
    pub table: Table<Entry>,
}

/// The tabs of `item`: what is in it, or is linked with it.
pub fn tabs(session: &Session, view: View, item: &Item) -> Vec<Tab> {
    let project = session.editor().project();

    match item {
        Item::Project => match view {
            View::Buildings => vec![device_tab(session, |_| true), space_tab(project.building_tree())],
            View::Topology => vec![device_tab(session, |_| true), line_tab(project, |_| true)],
            View::GroupAddresses => vec![net_tab(project, |_| true)],
        },

        Item::Space(id) => {
            let Some(space) = find_space(project.building_tree(), id) else { return Vec::new() };
            let mut inside = BTreeSet::new();
            collect_devices(&space, &mut inside);

            vec![device_tab(session, |device| inside.contains(&device.id)), space_tab(space.spaces)]
        }
        Item::NoSpace => vec![device_tab(session, |device| device.location.is_none())],

        Item::Area(area) => {
            vec![device_tab(session, |device| device.area == *area), line_tab(project, |line| line.area == *area)]
        }
        Item::Segment(at) if at.is_main() => {
            let on_line = |device: &ProjectDevice| (device.area, device.line) == (at.area, at.line);
            vec![device_tab(session, on_line), segment_tab(project, *at)]
        }
        Item::Segment(at) => vec![device_tab(session, |device| device.segment_ref() == *at)],

        Item::Range(range) => vec![net_tab(project, |net| {
            let of_net = range_of(net.address);
            of_net == *range || (range.middle().is_none() && of_net.main() == range.main())
        })],
        Item::Net(id) => vec![linked_devices_tab(project, id)],
        Item::Device(id) => {
            project.devices.get(id).map(|device| linked_nets_tab(project, device)).into_iter().collect()
        }
    }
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

/// How the project spells the place a device is in.
fn place_of(project: &AuthoredProject, device: &ProjectDevice) -> String {
    device
        .location
        .as_ref()
        .and_then(|id| project.spaces.get(id))
        .map(|space| name_or(&space.labels, space.id.as_str()).to_owned())
        .unwrap_or_default()
}

/// The devices that `is_shown` takes, by address. What is known of their
/// products comes later, once the packages are read.
///
/// TODO: The programming status belongs here as well.
fn device_tab(session: &Session, is_shown: impl Fn(&ProjectDevice) -> bool) -> Tab {
    const COLUMNS: &[Column] = &[
        Column { title: "", width: 24.0 },
        Column { title: "", width: 24.0 },
        Column { title: "Address", width: 80.0 },
        Column { title: "Name", width: 220.0 },
        Column { title: "Room", width: 150.0 },
        Column { title: "Product", width: 260.0 },
        Column { title: "Manufacturer", width: 150.0 },
        Column { title: "Order number", width: 120.0 },
        Column { title: "Serial number", width: 120.0 },
        Column { title: "Description", width: 160.0 },
    ];

    let project = session.editor().project();
    let mut shown: Vec<&ProjectDevice> = project.devices.values().filter(|device| is_shown(device)).collect();
    shown.sort_by_key(|device| *device.address.as_bytes().first_chunk::<2>().expect("an address is two octets"));

    let rows = shown
        .into_iter()
        .map(|device| (device, session.product_label(device)))
        .map(|(device, product)| Row {
            key: Item::Device(device.id.clone()).into(),
            cells: vec![
                Cell::icon(Some(device_icon(device))),
                Cell::icon(device.data_secure.is_enabled().then_some(icons::SECURED)),
                individual_address_cell(device.address),
                Cell::text(name_or(&device.labels, device.id.as_str())),
                Cell::text(place_of(project, device)),
                Cell::text(product.map(|product| product.name.as_str()).unwrap_or_default()),
                Cell::text(product.map(|product| product.manufacturer.as_str()).unwrap_or_default()),
                Cell::text(product.map(|product| product.order_number.as_str()).unwrap_or_default()),
                Cell::text(device.serial.map(|serial| format_serial(&serial)).unwrap_or_default()),
                Cell::text(device.labels.description.as_deref().unwrap_or_default()),
            ],
        })
        .collect();

    Tab { title: "Devices", icon: icons::DEVICE, table: Table::new(COLUMNS, rows).sorted_by(2) }
}

fn space_tab(spaces: Vec<BuildingSpace>) -> Tab {
    const COLUMNS: &[Column] = &[
        Column { title: "", width: 24.0 },
        Column { title: "Name", width: 240.0 },
        Column { title: "Kind", width: 140.0 },
        Column { title: "Devices", width: 80.0 },
        Column { title: "Description", width: 160.0 },
    ];

    let rows = spaces
        .into_iter()
        .map(|space| {
            let mut inside = BTreeSet::new();
            collect_devices(&space, &mut inside);

            Row {
                cells: vec![
                    Cell::icon(Some(icons::space(space.kind))),
                    Cell::text(name_or(&space.labels, space.id.as_str())),
                    Cell::text(space_kind_label(space.kind)),
                    Cell::numbered(inside.len() as u64, inside.len().to_string()),
                    Cell::text(space.labels.description.unwrap_or_default()),
                ],
                key: Item::Space(space.id).into(),
            }
        })
        .collect();

    Tab { title: "Spaces", icon: icons::BUILDINGS, table: Table::new(COLUMNS, rows).sorted_by(1) }
}

fn line_tab(project: &AuthoredProject, is_shown: impl Fn(&TopologyLine) -> bool) -> Tab {
    const COLUMNS: &[Column] = &[
        Column { title: "", width: 24.0 },
        Column { title: "Line", width: 80.0 },
        Column { title: "Name", width: 240.0 },
        Column { title: "Medium", width: 80.0 },
        Column { title: "Devices", width: 80.0 },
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
                .filter(|device| (device.area, device.line) == (line.area, line.number))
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
                ],
            }
        })
        .collect();

    Tab { title: "Lines", icon: icons::LINE, table: Table::new(COLUMNS, rows).sorted_by(1) }
}

fn segment_tab(project: &AuthoredProject, line: SegmentRef) -> Tab {
    const COLUMNS: &[Column] = &[
        Column { title: "", width: 24.0 },
        Column { title: "Segment", width: 80.0 },
        Column { title: "Name", width: 240.0 },
        Column { title: "Medium", width: 80.0 },
        Column { title: "Coupler", width: 200.0 },
    ];

    let rows = project
        .topology_tree()
        .into_iter()
        .flat_map(|area| area.lines)
        .filter(|candidate| (candidate.area, candidate.number) == (line.area, line.line))
        .flat_map(|line| line.segments)
        .map(|segment| {
            let coupler = project.devices.get(&segment.coupler).map(|device| device_node(device).label);

            Row {
                key: Item::Segment(segment.at).into(),
                cells: vec![
                    Cell::icon(Some(icons::SEGMENT)),
                    Cell::numbered(segment.at.segment, segment.at.to_string()),
                    Cell::text(segment.name),
                    Cell::text(medium_label(segment.medium)),
                    Cell::text(coupler.unwrap_or_default()),
                ],
            }
        })
        .collect();

    Tab { title: "Segments", icon: icons::SEGMENT, table: Table::new(COLUMNS, rows).sorted_by(1) }
}

fn net_tab(project: &AuthoredProject, is_shown: impl Fn(&Net) -> bool) -> Tab {
    const COLUMNS: &[Column] = &[
        Column { title: "", width: 24.0 },
        Column { title: "", width: 24.0 },
        Column { title: "Address", width: 80.0 },
        Column { title: "Name", width: 280.0 },
        Column { title: "Data type", width: 90.0 },
        Column { title: "Objects", width: 70.0 },
        Column { title: "Description", width: 160.0 },
    ];

    // Counted once for all nets: asking every device for every net would
    // take as many steps as there are nets times objects.
    let mut objects: BTreeMap<&NetId, u32> = BTreeMap::new();
    let configurations = project.devices.values().flat_map(|device| device.objects.values());
    for membership in configurations.flat_map(|object| &object.memberships) {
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
                    Cell::text(net.dpt.as_deref().unwrap_or_default()),
                    Cell::numbered(linked, linked.to_string()),
                    Cell::text(net.labels.description.as_deref().unwrap_or_default()),
                ],
            }
        })
        .collect();

    Tab { title: "Group addresses", icon: icons::GROUP_ADDRESSES, table: Table::new(COLUMNS, rows).sorted_by(2) }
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
        MembershipRole::Primary => "Sending",
        MembershipRole::Additional => "Listening",
    }
}

/// The objects of `device` that are linked, one row for each link.
///
/// TODO: The names of the objects come from the product, as do the objects
/// without a link.
fn linked_nets_tab(project: &AuthoredProject, device: &ProjectDevice) -> Tab {
    const COLUMNS: &[Column] = &[
        Column { title: "", width: 24.0 },
        Column { title: "Object", width: 70.0 },
        Column { title: "Address", width: 80.0 },
        Column { title: "Group address", width: 280.0 },
        Column { title: "Role", width: 90.0 },
    ];

    let links = device.objects.values().flat_map(|object| {
        object
            .memberships
            .iter()
            .filter_map(move |membership| Some((object, membership, project.nets.get(&membership.net)?)))
    });

    let rows = links
        .map(|(object, membership, net)| Row {
            key: Entry { item: Item::Net(net.id.clone()), object: Some(object.com_object) },
            cells: vec![
                Cell::icon(Some(icons::LINK)),
                Cell::numbered(object.com_object, object.com_object.to_string()),
                group_address_cell(net.address),
                Cell::text(name_or(&net.labels, net.id.as_str())),
                Cell::text(role_label(membership.role)),
            ],
        })
        .collect();

    Tab { title: "Linked objects", icon: icons::LINK, table: Table::new(COLUMNS, rows).sorted_by(1) }
}

fn linked_devices_tab(project: &AuthoredProject, net: &NetId) -> Tab {
    const COLUMNS: &[Column] = &[
        Column { title: "", width: 24.0 },
        Column { title: "Address", width: 80.0 },
        Column { title: "Device", width: 280.0 },
        Column { title: "Object", width: 70.0 },
        Column { title: "Role", width: 90.0 },
    ];

    let links = project.devices.values().flat_map(|device| {
        device.objects.values().flat_map(move |object| {
            object
                .memberships
                .iter()
                .filter(|membership| membership.net == *net)
                .map(move |membership| (device, object, membership))
        })
    });

    let rows = links
        .map(|(device, object, membership)| Row {
            key: Entry { item: Item::Device(device.id.clone()), object: Some(object.com_object) },
            cells: vec![
                Cell::icon(Some(icons::LINK)),
                individual_address_cell(device.address),
                Cell::text(name_or(&device.labels, device.id.as_str())),
                Cell::numbered(object.com_object, object.com_object.to_string()),
                Cell::text(role_label(membership.role)),
            ],
        })
        .collect();

    Tab { title: "Linked objects", icon: icons::LINK, table: Table::new(COLUMNS, rows).sorted_by(1) }
}

// ================================================================================
// Properties
// ================================================================================

/// The tabs of the properties pane.
///
/// Exhaustive by design: the pane draws a tab for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// What the user decides about the item.
    Settings,
    Comment,
    /// What else there is to know of it.
    Information,
}

impl Section {
    pub const ALL: [Self; 3] = [Self::Settings, Self::Comment, Self::Information];
}

/// What the properties pane says of one item.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Properties {
    pub title: String,
    pub fields: Vec<(Section, &'static str, String)>,
}

impl Properties {
    fn titled(title: impl Into<String>) -> Self {
        Self { title: title.into(), fields: Vec::new() }
    }

    fn with(self, label: &'static str, value: impl Into<String>) -> Self {
        self.with_field(Section::Settings, label, value)
    }

    fn with_information(self, label: &'static str, value: impl Into<String>) -> Self {
        self.with_field(Section::Information, label, value)
    }

    /// A field, left out where there is nothing to say.
    fn with_field(mut self, section: Section, label: &'static str, value: impl Into<String>) -> Self {
        let value = value.into();

        if !value.is_empty() {
            self.fields.push((section, label, value));
        }

        self
    }

    fn with_labels(self, labels: &Labels) -> Self {
        self.with("Description", labels.description.as_deref().unwrap_or_default()).with_field(
            Section::Comment,
            "Comment",
            labels.comment.as_deref().unwrap_or_default(),
        )
    }
}

/// `None` for an item the project no longer has.
pub fn properties(session: &Session, item: &Item) -> Option<Properties> {
    let project = session.editor().project();

    let properties = match item {
        Item::Project => Properties::titled("Project")
            .with_information("File", project.project_path().map(|path| path.display().to_string()).unwrap_or_default())
            .with("Language", project.language.as_deref().unwrap_or_default())
            .with_information("Devices", project.devices.len().to_string())
            .with_information("Group addresses", project.nets.len().to_string())
            .with_information("Spaces", project.spaces.len().to_string()),

        Item::NoSpace => Properties::titled("In no room")
            .with_information("Devices", project.devices_without_location().len().to_string()),

        Item::Space(id) => {
            let space = project.spaces.get(id)?;

            Properties::titled(name_or(&space.labels, id.as_str()))
                .with("Kind", space_kind_label(space.kind))
                .with_information("Identifier", id.as_str())
                .with_labels(&space.labels)
        }

        Item::Area(number) => {
            let area = project.topology_tree().into_iter().find(|area| area.number == *number)?;

            Properties::titled(area.name)
                .with("Address", area.number.to_string())
                .with_information("Lines", area.lines.len().to_string())
        }

        Item::Segment(at) => {
            let topology = project.segment(*at)?;
            let address = if at.is_main() { format!("{}.{}", at.area, at.line) } else { at.to_string() };

            Properties::titled(segment_name(project, *at)?)
                .with("Address", address)
                .with("Medium", medium_label(topology.medium))
                .with(
                    domain_label(topology.domain),
                    topology.domain.map(|domain| domain.to_string()).unwrap_or_default(),
                )
                .with_information(
                    "Coupler",
                    topology
                        .router
                        .and_then(|id| project.devices.get(&id))
                        .map(|device| device_node(device).label)
                        .unwrap_or_default(),
                )
        }

        Item::Range(range) => {
            let name = project.group_ranges.get(range).map(|named| named.name.clone());

            Properties::titled(name.unwrap_or_else(|| range.to_string())).with("Address", range.to_string())
        }

        Item::Net(id) => {
            let net = project.nets.get(id)?;

            Properties::titled(name_or(&net.labels, id.as_str()))
                .with("Address", net.address.to_string())
                .with("Data type", net.dpt.as_deref().unwrap_or_default())
                .with("Security", security_label(net.security))
                .with_information("Identifier", id.as_str())
                .with_labels(&net.labels)
        }

        Item::Device(id) => {
            let device = project.devices.get(id)?;
            let ProductReference::Package { catalog_item, .. } = &device.product;
            let product = session.product_label(device);

            Properties::titled(name_or(&device.labels, id.as_str()))
                .with("Address", device.address.to_string())
                .with("Room", place_of(project, device))
                .with("Medium", medium_label(device.medium))
                .with("Serial number", device.serial.map(|serial| format_serial(&serial)).unwrap_or_default())
                .with("Data Secure", if device.data_secure.is_enabled() { "On" } else { "Off" })
                .with("Left out of project operations", if device.active { "" } else { "Yes" })
                .with_information("Product", product.map(|product| product.name.as_str()).unwrap_or_default())
                .with_information(
                    "Manufacturer",
                    product.map(|product| product.manufacturer.as_str()).unwrap_or_default(),
                )
                .with_information(
                    "Order number",
                    product.map(|product| product.order_number.as_str()).unwrap_or_default(),
                )
                .with_information("Catalog item", catalog_item)
                .with_information("Identifier", id.as_str())
                .with_labels(&device.labels)
        }
    };

    Some(properties)
}

fn segment_name(project: &AuthoredProject, at: SegmentRef) -> Option<String> {
    let areas = project.topology_tree().into_iter();
    let line = areas.flat_map(|area| area.lines).find(|line| (line.area, line.number) == (at.area, at.line))?;

    if at.is_main() {
        return Some(line.name);
    }

    line.segments.into_iter().find(|segment| segment.at == at).map(|segment| segment.name)
}

/// What the domain of a segment is called on its medium.
fn domain_label(domain: Option<DomainAddress>) -> &'static str {
    match domain {
        Some(DomainAddress::Ip(_)) => "Multicast address",
        _ => "Domain address",
    }
}
