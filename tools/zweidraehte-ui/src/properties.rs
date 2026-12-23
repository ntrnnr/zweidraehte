//! The properties of one thing in a project, and the edits made there.
//!
//! [`properties`] says what there is to show and which of it can be edited,
//! [`Form`] draws that and collects what is typed, and [`apply`] turns a
//! change into an edit of the project.

use std::collections::BTreeSet;

use eframe::egui::{ComboBox, Frame, Id, Key, Label, Margin, ScrollArea, TextEdit, Ui, Widget};
use zweidraehte_editor::topology::TopologyAction;
use zweidraehte_editor::{Error, ObjectFlag, ProductEditor, ProjectEditor, Result, Session, error_message};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{
    AuthoredProject, BuildingSpace, DomainAddress, DraftNet, Labels, LineDraft, NetId, NetSecurityPolicy,
    ObjectPriority, ProductReference, ProjectDevice, ProjectDeviceId, RenderError, SegmentDraft, SegmentRef,
    SpaceDraft, SpaceId, SpaceKind, TopologyLine, TopologySegment, format_serial, parse_serial,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::contents::{
    addresses_of, device_node, linked_data_types, linked_nets, medium_label, name_or, place_of, priority_label,
    security_label, space_kind_label,
};
use crate::data_types::{self, DataTypePicker};
use crate::language::texts;
use crate::navigation::Item;
use crate::theme::{Palette, strong};

// ================================================================================
// What there is to show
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

/// A property that is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextField {
    Name,
    Description,
    Comment,
    Address,
    SerialNumber,
    Language,
    /// All the addresses an object is linked with, the sending one first.
    GroupAddresses,
}

impl TextField {
    const fn section(self) -> Section {
        if matches!(self, Self::Comment) { Section::Comment } else { Section::Settings }
    }
}

/// One edit of an item.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Text(TextField, String),
    SpaceKind(SpaceKind),
    Room(Option<SpaceId>),
    /// Put a space into another one, or at the top of the building.
    Parent(Option<SpaceId>),
    /// Link an object with one more group address.
    Link(GroupAddress),
    /// Take these group addresses away from an object.
    Unlink(BTreeSet<NetId>),
    DataType(Option<String>),
    Security(NetSecurityPolicy),
    DataSecure(bool),
    Flag(ObjectFlag, bool),
    Priority(ObjectPriority),
    Parameter {
        id: String,
        /// What the product calls it.
        name: String,
        value: ParameterValue,
    },
    /// Give parameters their defaults back, as one step to undo.
    ResetParameters {
        ids: Vec<String>,
        /// The parameter or the page, or nothing for all of the device.
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    /// Nothing to edit, or nothing that can be edited here.
    Shown(String),
    Text {
        field: TextField,
        text: String,
        /// What an empty field stands for.
        hint: String,
    },
    Choice {
        options: Vec<(String, Change)>,
        chosen: String,
    },
    DataType {
        chosen: Option<String>,
        /// The types that the linked objects have.
        suggested: Vec<String>,
    },
    /// Things that are each on or off, with what switching one does.
    Switches(Vec<(&'static str, bool, Change)>),
}

#[derive(Debug)]
struct Property {
    section: Section,
    label: &'static str,
    value: Value,
}

/// What the properties pane says of one item, in the order it says it.
#[derive(Debug, Default)]
struct Properties(Vec<Property>);

impl Properties {
    fn push(mut self, section: Section, label: &'static str, value: Value) -> Self {
        self.0.push(Property { section, label, value });
        self
    }

    /// Something to know, left out where there is nothing to say.
    fn shown(self, section: Section, label: &'static str, text: impl Into<String>) -> Self {
        let text = text.into();

        if text.is_empty() { self } else { self.push(section, label, Value::Shown(text)) }
    }

    fn text(self, label: &'static str, field: TextField, text: impl Into<String>, hint: &str) -> Self {
        self.push(field.section(), label, Value::Text { field, text: text.into(), hint: hint.to_owned() })
    }

    fn choice(self, label: &'static str, options: Vec<(String, Change)>, chosen: impl Into<String>) -> Self {
        self.push(Section::Settings, label, Value::Choice { options, chosen: chosen.into() })
    }

    /// The name goes first. Without one the identifier stands in for it.
    fn name(self, labels: &Labels, id: &str) -> Self {
        self.text(texts().name, TextField::Name, labels.name.as_deref().unwrap_or_default(), id)
    }

    fn description_and_comment(self, labels: &Labels) -> Self {
        self.text(texts().description, TextField::Description, labels.description.as_deref().unwrap_or_default(), "")
            .text(texts().comment, TextField::Comment, labels.comment.as_deref().unwrap_or_default(), "")
    }
}

/// `None` for an item the project no longer has.
fn properties(session: &Session, item: &Item) -> Option<Properties> {
    use Section::{Information, Settings};

    let project = session.editor().project();
    let new = Properties::default();

    Some(match item {
        Item::Project => new
            .text(
                texts().language,
                TextField::Language,
                project.language.as_deref().unwrap_or_default(),
                texts().as_in_product,
            )
            .shown(
                Information,
                texts().file,
                project.project_path().map(|path| path.display().to_string()).unwrap_or_default(),
            )
            .shown(Information, texts().devices, project.devices.len().to_string())
            .shown(Information, texts().group_addresses, project.nets.len().to_string())
            .shown(Information, texts().spaces, project.spaces.len().to_string()),

        Item::SearchFolders => new,
        Item::Unlinked => new.shown(Information, texts().shows, texts().shows_unlinked),
        Item::NoSpace => new.shown(Information, texts().devices, project.devices_without_location().len().to_string()),

        Item::Space(id) => {
            let space = project.spaces.get(id)?;
            let kinds =
                SpaceKind::ALL.iter().map(|kind| (space_kind_label(*kind).to_owned(), Change::SpaceKind(*kind)));

            new.name(&space.labels, id.as_str())
                .choice(texts().kind, kinds.collect(), space_kind_label(space.kind))
                .description_and_comment(&space.labels)
                .shown(Information, texts().identifier, id.as_str())
        }

        Item::Area(number) => {
            let area = project.topology_tree().into_iter().find(|area| area.number == *number)?;

            new.text(texts().name, TextField::Name, area.name, "")
                .shown(Settings, texts().address, area.number.to_string())
                .shown(Information, texts().lines, area.lines.len().to_string())
        }

        Item::Segment(at) => {
            let topology = project.segment(*at)?;
            let address = if at.is_main() { format!("{}.{}", at.area, at.line) } else { at.to_string() };
            let domain = topology.domain.map(|domain| domain.to_string()).unwrap_or_default();
            let coupler =
                topology.router.and_then(|id| project.devices.get(&id)).map(|device| device_node(device).label);

            new.text(texts().name, TextField::Name, segment_name(project, *at)?, "")
                .shown(Settings, texts().address, address)
                .shown(Settings, texts().medium, medium_label(topology.medium))
                .shown(Settings, domain_label(topology.domain), domain)
                .shown(Information, texts().coupler, coupler.unwrap_or_default())
        }

        Item::Range(range) => {
            let name = project.group_ranges.get(range).map(|named| named.name.as_str());

            new.text(texts().name, TextField::Name, name.unwrap_or_default(), &range.to_string()).shown(
                Settings,
                texts().address,
                range.to_string(),
            )
        }

        Item::Net(id) => {
            let net = project.nets.get(id)?;
            let policies = [
                NetSecurityPolicy::Automatic,
                NetSecurityPolicy::Plain,
                NetSecurityPolicy::Authentication,
                NetSecurityPolicy::AuthenticationConfidentiality,
            ];
            // What an automatic one comes to depends on the devices.
            let currently = match net.security {
                NetSecurityPolicy::Automatic => project.effective_net_security(id).map(security_label),
                _ => None,
            };
            let currently = currently.unwrap_or_default();
            let policies = policies.map(|policy| (security_label(policy).to_owned(), Change::Security(policy)));

            new.name(&net.labels, id.as_str())
                .text(texts().address, TextField::Address, net.address.to_string(), "")
                .push(Settings, texts().data_type, Value::DataType {
                    chosen: net.dpt.clone(),
                    suggested: linked_data_types(session, id),
                })
                .choice(texts().security, policies.into(), security_label(net.security))
                .shown(Settings, texts().currently, currently)
                .description_and_comment(&net.labels)
                .shown(Information, texts().identifier, id.as_str())
        }

        Item::Device(id) => {
            let device = project.devices.get(id)?;
            let ProductReference::Package { catalog_item, .. } = &device.product;
            let product = session.product_label(device);
            let serial = device.serial.map(|serial| format_serial(&serial)).unwrap_or_default();

            let chosen =
                if device.location.is_some() { place_of(project, device) } else { texts().in_no_room.to_owned() };
            let properties = new
                .name(&device.labels, id.as_str())
                .text(texts().address, TextField::Address, device.address.to_string(), "")
                .choice(texts().room, rooms(project), chosen)
                .shown(Settings, texts().medium, medium_label(device.medium))
                .text(texts().serial_number, TextField::SerialNumber, serial, texts().not_known)
                .push(Settings, texts().data_secure, data_secure(session, device))
                .shown(Settings, texts().left_out, if device.active { "" } else { texts().yes })
                .description_and_comment(&device.labels);

            let properties = match product {
                Some(product) => properties
                    .shown(Information, texts().product, &product.name)
                    .shown(Information, texts().manufacturer, &product.manufacturer)
                    .shown(Information, texts().order_number, &product.order_number)
                    .shown(Information, texts().application, &product.application)
                    .shown(Information, texts().mask_version, &product.mask_version),
                None => properties,
            };

            properties.shown(Information, texts().catalog_item, catalog_item).shown(
                Information,
                texts().identifier,
                id.as_str(),
            )
        }

        Item::Object(device, number) => return object_properties(session, device, *number),
    })
}

/// Whether the product has Data Secure is known once it is loaded, and until
/// then there is nothing to choose.
fn data_secure(session: &Session, device: &ProjectDevice) -> Value {
    let label = |on: bool| if on { texts().on } else { texts().off }.to_owned();
    let chosen = label(device.data_secure.is_enabled());

    match session.editor().device(&device.id) {
        Some(product) if product.view().product_supports_data_secure() => {
            Value::Choice { options: [false, true].map(|on| (label(on), Change::DataSecure(on))).into(), chosen }
        }
        _ => Value::Shown(chosen),
    }
}

fn object_properties(session: &Session, id: &ProjectDeviceId, number: u16) -> Option<Properties> {
    use Section::{Information, Settings};

    let project = session.editor().project();
    let device = project.devices.get(id)?;
    let addresses = addresses_of(&linked_nets(project, device, number));
    let new = Properties::default().shown(Settings, texts().number, number.to_string());

    let Some(product) = session.editor().device(id) else {
        return Some(new.shown(Settings, texts().group_addresses, addresses));
    };
    let object = product.view().com_object_rows.iter().find(|object| object.number == number);

    // The links of an object that is switched off can still be taken away.
    let name = object.map_or(texts().switched_off, |object| object.name.as_str());
    let new = new
        .shown(Settings, texts().name, name)
        .shown(Settings, texts().function, object.map(|object| object.function.as_str()).unwrap_or_default())
        .text(texts().group_addresses, TextField::GroupAddresses, addresses, texts().addresses_hint);
    let Some(object) = object else { return Some(new) };

    let flags = [
        (texts().communication, ObjectFlag::Communication, object.flag_c),
        (texts().read, ObjectFlag::Read, object.flag_r),
        (texts().write, ObjectFlag::Write, object.flag_w),
        (texts().transmit, ObjectFlag::Transmit, object.flag_t),
        (texts().update, ObjectFlag::Update, object.flag_u),
        (texts().read_on_init, ObjectFlag::ReadOnInit, object.flag_i),
    ];
    let flags = flags.map(|(label, flag, on)| (label, on, Change::Flag(flag, !on)));

    let priorities = [
        (texts().priority_low, ObjectPriority::Low),
        (texts().priority_high, ObjectPriority::High),
        (texts().priority_urgent, ObjectPriority::Alarm),
        (texts().priority_system, ObjectPriority::System),
    ];
    let priorities = priorities.map(|(label, priority)| (label.to_owned(), Change::Priority(priority)));

    Some(
        new.push(Settings, texts().flags, Value::Switches(flags.into()))
            .choice(texts().priority, priorities.into(), priority_label(&object.priority))
            .shown(Information, texts().device, device_node(device).label)
            .shown(
                Information,
                texts().data_type,
                data_types::label(session.datapoint_types(), &data_types::id_of_product(&object.dpt)),
            )
            .shown(Information, texts().length, &object.size),
    )
}

/// Every place a device can be put. An inner one is named with what it is
/// in, since every floor may have a corridor.
fn rooms(project: &AuthoredProject) -> Vec<(String, Change)> {
    fn add(spaces: Vec<BuildingSpace>, outside: &str, rooms: &mut Vec<(String, Change)>) {
        for space in spaces {
            let name = format!("{outside}{}", name_or(&space.labels, space.id.as_str()));
            let inside = format!("{name} / ");

            rooms.push((name, Change::Room(Some(space.id))));
            add(space.spaces, &inside, rooms);
        }
    }

    let mut rooms = vec![(texts().in_no_room.to_owned(), Change::Room(None))];
    add(project.building_tree(), "", &mut rooms);

    rooms
}

fn find_line(project: &AuthoredProject, at: SegmentRef) -> Option<TopologyLine> {
    let lines = project.topology_tree().into_iter().flat_map(|area| area.lines);

    lines.into_iter().find(|line| (line.area, line.number) == (at.area, at.line))
}

fn find_segment(project: &AuthoredProject, at: SegmentRef) -> Option<TopologySegment> {
    find_line(project, at)?.segments.into_iter().find(|segment| segment.at == at)
}

fn segment_name(project: &AuthoredProject, at: SegmentRef) -> Option<String> {
    if at.is_main() {
        find_line(project, at).map(|line| line.name)
    } else {
        find_segment(project, at).map(|segment| segment.name)
    }
}

/// What the domain of a segment is called on its medium.
fn domain_label(domain: Option<DomainAddress>) -> &'static str {
    match domain {
        Some(DomainAddress::Ip(_)) => texts().multicast_address,
        _ => texts().domain_address,
    }
}

// ================================================================================
// Editing
// ================================================================================

/// Make `change` to `item`, as one step to undo. What is wrong with it comes
/// back as a line for the user, and the project stays as it was.
///
/// `to_open` are the group addresses that a new link needs to be plain, and
/// that the user has agreed to have so.
pub fn apply(
    session: &mut Session,
    item: &Item,
    change: Change,
    to_open: &BTreeSet<GroupAddress>,
) -> core::result::Result<(), String> {
    let editor = session.editor_mut();

    match change {
        Change::Text(field, text) => {
            let text = text.trim();

            // The addresses and the serial number are read here, so that the
            // message can name what was typed.
            match (item, field) {
                (Item::Device(id), TextField::Address) => {
                    let address = text.parse().map_err(|_| (texts().no_individual_address)(text))?;
                    let segment = editor.project().devices.get(id).map_or(0, |device| {
                        // On another line the segment it was on is not there.
                        let at = device.segment_ref();
                        if same_line(at, address) { at.segment } else { 0 }
                    });
                    let action = TopologyAction::MoveDevice { device: id.clone(), address, segment };

                    editor.check_media(&action).and_then(|()| editor.apply_topology(&action))
                }
                (Item::Net(id), TextField::Address) => {
                    let address = text.parse().map_err(|_| (texts().no_group_address)(text))?;

                    edit_net(editor, id, |net| net.address = address)
                }
                (Item::Device(id), TextField::SerialNumber) => {
                    let serial = if text.is_empty() {
                        None
                    } else {
                        Some(parse_serial(text).map_err(|error| error_message(&error))?)
                    };

                    editor.edit_project((texts().changed_serial)(id.as_str()), |project| {
                        project.render_device_serial_update(id, serial)
                    })
                }
                (Item::Object(id, number), TextField::GroupAddresses) => {
                    let addresses = parse_addresses(text)?;

                    link_object(editor, id, *number, &addresses, to_open)
                }
                (_, field) => edit_text(editor, item, field, text),
            }
        }

        Change::SpaceKind(kind) => edit_space(editor, item, |space| space.kind = kind),

        Change::Room(room) => match item {
            Item::Device(id) => editor.edit_project((texts().moved_named)(id.as_str()), |project| {
                project.render_device_location_update(std::slice::from_ref(id), room.as_ref())
            }),
            _ => Ok(()),
        },

        Change::Parent(parent) => match item {
            Item::Space(id) => editor.edit_project((texts().moved_named)(id.as_str()), |project| {
                project.render_space_move(id, parent.as_ref())
            }),
            _ => Ok(()),
        },

        Change::Link(address) => match item {
            Item::Object(id, number) => {
                let project = editor.project();
                let linked = project.devices.get(id).map(|device| linked_nets(project, device, *number));
                let mut addresses: Vec<_> = linked.into_iter().flatten().map(|net| net.address).collect();
                addresses.push(address);

                link_object(editor, id, *number, &addresses, to_open)
            }
            _ => Ok(()),
        },

        // By the source, and not through the product, which does not have to be
        // loaded for this.
        Change::Unlink(nets) => match item {
            Item::Object(id, number) => editor
                .edit_project((texts().unlinked_object)(&number.to_string(), id.as_str()), |project| {
                    project.render_object_unlink(id, *number, &nets)
                }),
            _ => Ok(()),
        },

        Change::DataType(data_type) => match item {
            Item::Net(id) => edit_net(editor, id, |net| net.dpt = data_type),
            _ => Ok(()),
        },

        Change::Security(policy) => match item {
            Item::Net(id) => editor.set_net_security(id, policy),
            _ => Ok(()),
        },

        Change::DataSecure(on) => match item {
            Item::Device(id) => editor
                .edit_device(id, (texts().changed_named)(id.as_str()), |product| {
                    if product.view().data_secure_enabled() != on {
                        product.toggle_data_secure();
                    }
                })
                .map(drop),
            _ => Ok(()),
        },

        Change::Flag(flag, on) => match item {
            Item::Object(id, number) => {
                edit_object(editor, id, *number, |product| product.set_object_flag(*number, flag, on))
            }
            _ => Ok(()),
        },

        Change::Priority(priority) => match item {
            Item::Object(id, number) => {
                edit_object(editor, id, *number, |product| product.set_object_priority(*number, priority))
            }
            _ => Ok(()),
        },

        Change::Parameter { id: parameter, name, value } => match item {
            Item::Device(id) => editor
                .edit_device(id, (texts().changed_parameter)(name.trim(), id.as_str()), |product| {
                    product.enter_parameter(&parameter, value)
                })
                .and_then(|entered| Ok(entered.map(drop)?)),
            _ => Ok(()),
        },

        Change::ResetParameters { ids, name } => match item {
            Item::Device(id) => editor
                .edit_device(id, (texts().reset)(name.trim(), id.as_str()), |product| product.reset_parameters(&ids))
                .and_then(|reset| Ok(reset.map(drop)?)),
            _ => Ok(()),
        },
    }
    .map_err(|error| error_message(&error))
}

fn link_object(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    number: u16,
    addresses: &[GroupAddress],
    to_open: &BTreeSet<GroupAddress>,
) -> Result<()> {
    let label = (texts().changed_object)(&number.to_string(), id.as_str());

    editor.link_object(id, label, number, addresses, to_open)
}

fn edit_object(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    number: u16,
    edit: impl FnOnce(&mut ProductEditor) -> bool,
) -> Result<()> {
    editor.edit_device(id, (texts().changed_object)(&number.to_string(), id.as_str()), edit).map(drop)
}

/// The addresses in `text`, with commas or spaces between them.
pub fn parse_addresses(text: &str) -> core::result::Result<Vec<GroupAddress>, String> {
    text.split([',', ';', ' ']).filter(|part| !part.is_empty()).map(parse_address).collect()
}

/// An address of three levels.
///
/// One can also be a single number or have two levels. Neither is taken
/// here, since a comma typed for a slash would make another address without
/// a word.
pub fn parse_address(text: &str) -> core::result::Result<GroupAddress, String> {
    let address = text.parse().ok().filter(|_| text.matches('/').count() == 2);

    address.ok_or_else(|| (texts().no_group_address)(text))
}

fn same_line(at: SegmentRef, address: IndividualAddress) -> bool {
    (at.area, at.line) == (address.area(), address.line())
}

fn edit_net(editor: &mut ProjectEditor, id: &NetId, edit: impl FnOnce(&mut DraftNet)) -> Result<()> {
    let net = editor.project().nets.get(id).ok_or_else(|| RenderError::UnknownNet(id.clone()))?;
    let mut draft = DraftNet {
        id: net.id.clone(),
        labels: net.labels.clone(),
        address: net.address,
        dpt: net.dpt.clone(),
        security: net.security,
    };
    edit(&mut draft);

    editor.edit_project((texts().changed_named)(id.as_str()), |project| project.render_net_update(&draft))
}

fn edit_space(editor: &mut ProjectEditor, item: &Item, edit: impl FnOnce(&mut SpaceDraft)) -> Result<()> {
    let Item::Space(id) = item else { return Ok(()) };
    let space = editor.project().spaces.get(id).ok_or_else(|| RenderError::UnknownSpace(id.clone()))?;
    let mut draft = SpaceDraft { id: id.clone(), kind: space.kind, labels: space.labels.clone() };
    edit(&mut draft);

    editor.edit_project((texts().changed_named)(id.as_str()), |project| project.render_space_update(&draft))
}

/// The texts that are taken as they are. An empty one is taken away.
fn edit_text(editor: &mut ProjectEditor, item: &Item, field: TextField, text: &str) -> Result<()> {
    let given = (!text.is_empty()).then(|| text.to_owned());

    let relabel = |labels: &mut Labels| match field {
        TextField::Name => labels.name = given.clone(),
        TextField::Description => labels.description = given.clone(),
        TextField::Comment => labels.comment = given.clone(),
        _ => {}
    };

    match item {
        Item::Project => editor.set_language(given.as_deref()),
        Item::SearchFolders | Item::NoSpace | Item::Unlinked | Item::Object(..) => Ok(()),
        Item::Space(_) => edit_space(editor, item, |space| relabel(&mut space.labels)),

        Item::Area(number) => editor.apply_topology(&TopologyAction::UpdateArea {
            number: *number,
            new_number: *number,
            name: text.to_owned(),
        }),
        Item::Segment(at) if at.is_main() => {
            let line = find_line(editor.project(), *at).ok_or(Error::UnknownLine(at.area, at.line))?;
            let draft = LineDraft {
                number: line.number,
                name: text.to_owned(),
                medium: line.medium,
                domain: line.domain,
                ip: line.ip,
            };

            editor.apply_topology(&TopologyAction::UpdateLine { area: at.area, line: at.line, draft })
        }
        Item::Segment(at) => {
            let segment = find_segment(editor.project(), *at).ok_or(Error::UnknownSegment(*at))?;
            let draft = SegmentDraft {
                number: at.segment,
                name: text.to_owned(),
                medium: segment.medium,
                domain: segment.domain,
            };

            editor.apply_topology(&TopologyAction::UpdateSegment { at: *at, draft })
        }

        Item::Range(range) => editor.edit_project((texts().renamed_named)(&range.to_string()), |project| {
            project.render_group_range_update(*range, given.as_deref())
        }),
        Item::Net(id) => edit_net(editor, id, |net| relabel(&mut net.labels)),

        Item::Device(id) => {
            let device = editor.project().devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
            let mut labels = device.labels.clone();
            relabel(&mut labels);

            editor.edit_project((texts().changed_named)(id.as_str()), |project| {
                project.render_device_labels_update(id, &labels)
            })
        }
    }
}

// ================================================================================
// Drawing
// ================================================================================

/// What is being typed into the properties, and of which item.
///
/// A text becomes an edit when its field loses the focus and not with each
/// key: every edit goes through the whole project, and is a step to undo.
#[derive(Default)]
pub struct Form {
    typed: Option<(Item, TextField, String)>,
    data_type: DataTypePicker,
}

impl Form {
    /// What is typed and not yet an edit. A click elsewhere may bring up
    /// another item before the field can see that it lost the focus, so
    /// whoever moves on or saves asks for it.
    pub fn take(&mut self) -> Option<(Item, Change)> {
        self.typed.take().map(|(item, field, text)| (item, Change::Text(field, text)))
    }

    pub fn is_typing(&self) -> bool {
        self.typed.is_some()
    }

    /// Draw one section, and return the edits made in it.
    pub fn show(&mut self, ui: &mut Ui, session: &Session, item: &Item, section: Section) -> Vec<(Item, Change)> {
        let mut changes = Vec::new();

        if self.typed.as_ref().is_some_and(|(typed, field, _)| typed != item || field.section() != section) {
            changes.extend(self.take());
        }

        let Some(Properties(properties)) = properties(session, item) else { return changes };
        let mut is_empty = true;

        ScrollArea::vertical().id_salt(section as usize).auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;

            for property in properties.into_iter().filter(|property| property.section == section) {
                is_empty = false;
                let label = ui.label(strong(property.label));

                match property.value {
                    Value::Shown(text) => show_text(ui, &text),
                    Value::Text { field, text, hint } => {
                        let edited = self.show_field(ui, item, field, text, &hint, label.id);
                        changes.extend(edited.map(|text| (item.clone(), Change::Text(field, text))));
                    }
                    Value::Choice { options, chosen } => {
                        let edited = show_choice(ui, property.label, options, &chosen, label.id);
                        changes.extend(edited.map(|change| (item.clone(), change)));
                    }
                    Value::DataType { chosen, suggested } => {
                        let types = session.datapoint_types();
                        let edited = self.data_type.show(ui, label.id, types, &suggested, chosen.as_deref());
                        changes.extend(edited.map(|data_type| (item.clone(), Change::DataType(data_type))));
                    }
                    Value::Switches(switches) => {
                        for (label, on, change) in switches {
                            if ui.checkbox(&mut { on }, label).clicked() {
                                changes.push((item.clone(), change));
                            }
                        }
                    }
                }
                ui.add_space(8.0);
            }

            if is_empty {
                ui.weak(texts().nothing_to_show);
            }
        });

        changes
    }

    /// An input field. Returns the new text once it is finished.
    fn show_field(
        &mut self,
        ui: &mut Ui,
        item: &Item,
        field: TextField,
        text: String,
        hint: &str,
        label: Id,
    ) -> Option<String> {
        let is_typed = self.typed.as_ref().is_some_and(|(_, typed, _)| *typed == field);
        let mut shown = match &self.typed {
            Some((_, _, typed)) if is_typed => typed.clone(),
            _ => text.clone(),
        };

        let edit = if matches!(field, TextField::Comment | TextField::Description) {
            let rows = if field == TextField::Comment { 12 } else { 3 };
            TextEdit::multiline(&mut shown).desired_rows(rows)
        } else {
            TextEdit::singleline(&mut shown)
        };
        let edit = edit.id_salt((item, field as usize)).hint_text(hint).desired_width(f32::INFINITY);
        let response = edit.margin(Margin::symmetric(8, 5)).ui(ui).labelled_by(label);

        if response.changed() {
            self.typed = Some((item.clone(), field, shown.clone()));
        }

        if !response.lost_focus() {
            return None;
        }

        self.typed = None;
        let is_dropped = ui.input(|input| input.key_pressed(Key::Escape));

        (!is_dropped && shown.trim() != text.trim()).then_some(shown)
    }
}

fn show_text(ui: &mut Ui, text: &str) {
    let palette = Palette::from_ui(ui);

    // Flat, unlike the input fields, so that it does not look like one.
    Frame::new().fill(palette.stripe).inner_margin(Margin::symmetric(8, 5)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add(Label::new(text).wrap().selectable(true));
    });
}

fn show_choice(ui: &mut Ui, name: &str, options: Vec<(String, Change)>, chosen: &str, label: Id) -> Option<Change> {
    let mut change = None;

    let combo = ComboBox::from_id_salt(name).selected_text(chosen).width(ui.available_width()).truncate();
    let shown = combo.show_ui(ui, |ui| {
        for (text, option) in options {
            let is_chosen = text == chosen;

            if ui.selectable_label(is_chosen, text).clicked() && !is_chosen {
                change = Some(option);
            }
        }
    });
    shown.response.labelled_by(label);

    change
}
