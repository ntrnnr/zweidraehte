//! The properties of one thing in a project, or those that several have in
//! common, and the edits made there.
//!
//! [`properties`] says what there is to show and which of it can be edited,
//! [`Form`] draws that and collects what is typed, and [`apply`] turns a
//! change into an edit of the project.

use std::collections::BTreeSet;

use eframe::egui::{
    Align, Checkbox, ComboBox, Frame, Id, Key, Label, Layout, Margin, RichText, ScrollArea, TextEdit, TextStyle, Ui,
    Widget, WidgetInfo, accesskit, vec2,
};
use zweidraehte_editor::keys::EditableKey;
use zweidraehte_editor::topology::TopologyAction;
use zweidraehte_editor::{Error, ObjectFlag, ProductEditor, ProjectEditor, Result, Session, error_message};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{
    AuthoredProject, BuildingSpace, Completion, CouplerRoutingPolicy, DraftNet, FunctionPoint, GroupAddressStyle,
    GroupRange, GroupRangeDraft, IpAssignment, Labels, Medium, NetId, NetSecurityPolicy, ObjectPriority,
    ProductReference, ProjectDevice, ProjectDeviceId, RenderError, SecretBytes, SegmentRef, SpaceDraft, SpaceId,
    SpaceKind, TopologyLine, TopologyPart, TopologySegment, TradeId, format_serial, parse_serial,
};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use crate::catalog;
use crate::certificates;
use crate::contents::{
    addresses_of, device_node, linked_data_types, linked_nets, medium_label, name_or, priority_label, security_label,
    segments, space_kind_label,
};
use crate::data_types::{self, Chosen, DataTypePicker};
use crate::details;
use crate::functions;
use crate::home::project_name;
use crate::icons;
use crate::interfaces;
use crate::key_change::secured_nets;
use crate::language::texts;
use crate::navigation::Item;
use crate::network::{self, IpField, IpService, LineField};
use crate::renumber::{explain_medium, media, set_medium, set_number};
use crate::secrets::{KeyringUse, StoredKeys, keys_of};
use crate::status;
use crate::structure::Addition;
use crate::theme::{Palette, strong};
use crate::trades;
use crate::widgets::small_button;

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
    /// Data Secure and KNX IP Secure, with their keys.
    Security,
    /// The KNX/IP side of a device or a line.
    Network,
    Comment,
    /// What else there is to know of it.
    Information,
}

impl Section {
    pub const ALL: [Self; 5] = [Self::Settings, Self::Security, Self::Network, Self::Comment, Self::Information];

    /// Few items have a KNX/IP side, and only some have anything to protect.
    /// The other sections are always there, so that their tabs stay in place
    /// from one item to the next.
    const fn is_optional(self) -> bool {
        matches!(self, Self::Security | Self::Network)
    }
}

/// A property that is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextField {
    Name,
    Description,
    Comment,
    Address,
    /// Of an area, a line or a segment.
    Number,
    /// What the user numbers a room, a function, a trade or the project by.
    OwnNumber,
    SerialNumber,
    Language,
    Contract,
    Start,
    End,
    InstallationHints,
    /// What a group object does, in the words of the user.
    ObjectFunction,
    TaskAbout,
    /// All the addresses an object is linked with, the sending one first.
    GroupAddresses,
    Ip(IpField),
    Line(LineField),
}

impl TextField {
    const fn section(self) -> Section {
        match self {
            Self::Comment | Self::InstallationHints => Section::Comment,
            Self::Ip(_) => Section::Network,
            Self::Line(LineField::Domain) => Section::Settings,
            Self::Line(_) => Section::Network,
            _ => Section::Settings,
        }
    }

    /// Whether several items can have the same text here. The others tell one
    /// item from the next.
    const fn can_be_shared(self) -> bool {
        match self {
            Self::Description
            | Self::Comment
            | Self::GroupAddresses
            | Self::InstallationHints
            | Self::ObjectFunction
            | Self::TaskAbout => true,
            Self::Name
            | Self::Address
            | Self::Number
            | Self::OwnNumber
            | Self::SerialNumber
            | Self::Language
            | Self::Contract
            | Self::Start
            | Self::End => false,
            Self::Ip(field) => matches!(field, IpField::SubnetMask | IpField::Gateway | IpField::MulticastTtl),
            Self::Line(field) => {
                matches!(field, LineField::Installation | LineField::LatencyTolerance | LineField::SyncLatency)
            }
        }
    }
}

/// One edit of an item.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Text(TextField, String),
    SpaceKind(SpaceKind),
    Room(Option<SpaceId>),
    /// Put a device on a line or a segment, or on none. It gets an address
    /// there.
    Place(Option<SegmentRef>),
    /// Put a space into another one, or at the top of the building.
    Parent(Option<SpaceId>),
    /// How far the work on it has come.
    Completion(Completion),
    /// What a room is used for.
    Usage(Option<String>),
    /// The line that new devices in a room go onto.
    DefaultLine(Option<(u8, u8)>),
    Broken(bool),
    /// Whether a device is in a trade.
    Trade(TradeId, bool),
    /// Put a trade into another one, or at the top.
    TradeParent(Option<TradeId>),
    GroupAddressStyle(GroupAddressStyle),
    TaskDone(bool),
    /// By its identifier in the Master Data.
    FunctionKind(String),
    /// What a group address does in a function, by its name in the Master Data.
    FunctionRole(Option<String>),
    /// Link an object with one more group address.
    Link(GroupAddress),
    /// Take these group addresses away from an object.
    Unlink(BTreeSet<NetId>),
    DataType(Option<String>),
    Security(NetSecurityPolicy),
    /// Mark a group address as one that a whole house or floor shares.
    Central(bool),
    /// Have couplers always pass on a group address, or all of a group.
    Unfiltered(bool),
    /// Of a line or a segment.
    Medium(Medium),
    DataSecure(bool),
    SecureService(IpService, bool),
    /// Secure the routing on a KNX/IP line.
    SecureRouting(bool),
    Assignment(IpAssignment),
    /// Give a device all the additional addresses it takes.
    FillAddresses,
    /// What a coupler passes on.
    Coupler(CouplerRoutingPolicy),
    RetransmitRf(bool),
    ResendRfSlowly(bool),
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

/// What the user asks for among the properties.
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    Edit(Change),
    /// The rest are dialogs.
    Add(Addition),
    FixAddress,
    EnterKey {
        key: EditableKey,
        /// Whether there is one already.
        replaces: bool,
    },
    RemoveKey(EditableKey),
    Keyring(KeyringUse),
    AddCertificates,
    /// Give the secured group addresses among the items new random keys.
    RenewGroupKeys,
}

impl Request {
    /// Whether it can be about several items at once.
    pub fn is_for_several(&self) -> bool {
        matches!(self, Self::Edit(_) | Self::RenewGroupKeys)
    }
}

/// Something that is on or off.
#[derive(Debug, Clone, PartialEq)]
pub struct Switch {
    label: String,
    /// `None` where it is on for some of several items only.
    on: Option<bool>,
    /// What a click does. Where it is not on for all, it is then.
    change: Change,
}

impl Switch {
    pub fn new(label: impl Into<String>, on: bool, change: Change) -> Self {
        Self { label: label.into(), on: Some(on), change }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// Nothing to edit, or nothing that can be edited here.
    Shown(String),
    Text {
        field: TextField,
        text: String,
        /// What an empty field stands for.
        hint: String,
    },
    Choice {
        options: Vec<(String, Request)>,
        chosen: String,
    },
    DataType {
        chosen: Option<String>,
        /// Whether several group addresses have different ones.
        is_mixed: bool,
        /// The types that the linked objects have.
        suggested: Vec<String>,
    },
    Switches(Vec<Switch>),
    Key {
        key: EditableKey,
        stored: Option<SecretBytes>,
        /// What to say while there is none.
        missing: &'static str,
        /// Who still has another one, which this one replaces.
        pending: Option<String>,
    },
    /// Buttons with an icon and a name.
    Buttons(Vec<(&'static str, &'static str, Request)>),
}

#[derive(Debug, Clone)]
struct Property {
    section: Section,
    label: String,
    value: Value,
    /// A button beside the label: its icon, its name and what it does.
    action: Option<(&'static str, &'static str, Change)>,
}

/// What the properties pane says of an item, or of what several items have in
/// common, in the order it says it.
#[derive(Debug, Clone, Default)]
pub struct Properties(Vec<Property>);

impl Properties {
    /// The sections to show a tab for.
    pub fn sections(&self) -> Vec<Section> {
        let has = |section| self.0.iter().any(|property| property.section == section);

        // Of a product there is nothing to set, only things to know.
        if has(Section::Information) && !Section::ALL.into_iter().any(|it| it != Section::Information && has(it)) {
            return vec![Section::Information];
        }

        Section::ALL.into_iter().filter(|section| !section.is_optional() || has(*section)).collect()
    }

    pub fn push(mut self, section: Section, label: impl Into<String>, value: Value) -> Self {
        self.0.push(Property { section, label: label.into(), value, action: None });
        self
    }

    /// Put a button beside the label of the last property.
    pub fn with_action(mut self, icon: &'static str, name: &'static str, change: Change) -> Self {
        if let Some(last) = self.0.last_mut() {
            last.action = Some((icon, name, change));
        }
        self
    }

    /// Something to know, left out where there is nothing to say.
    pub fn shown(self, section: Section, label: &'static str, text: impl Into<String>) -> Self {
        let text = text.into();

        if text.is_empty() { self } else { self.push(section, label, Value::Shown(text)) }
    }

    pub fn text(self, label: &'static str, field: TextField, text: impl Into<String>, hint: &str) -> Self {
        self.push(field.section(), label, Value::Text { field, text: text.into(), hint: hint.to_owned() })
    }

    pub fn choice(
        self,
        section: Section,
        label: &'static str,
        options: Vec<(String, Change)>,
        chosen: impl Into<String>,
    ) -> Self {
        let options = options.into_iter().map(|(text, change)| (text, Request::Edit(change))).collect();

        self.requests(section, label, options, chosen)
    }

    /// A choice of which some options need a dialog.
    pub fn requests(
        self,
        section: Section,
        label: &'static str,
        options: Vec<(String, Request)>,
        chosen: impl Into<String>,
    ) -> Self {
        self.push(section, label, Value::Choice { options, chosen: chosen.into() })
    }

    /// The keys of `item`, or why they cannot be read.
    fn keys(self, session: &Session, item: &Item, keys: &StoredKeys) -> Self {
        if let Some(problem) = keys.problem() {
            return self.shown(Section::Security, texts().keys, problem);
        }

        keys_of(session, item).into_iter().fold(self, |properties, row| {
            let stored = keys.get(&row.key).map(|stored| stored.text.clone());
            if !row.is_wanted && stored.is_none() {
                return properties;
            }

            let pending = keys.pending_note(session, &row.key);
            let value = Value::Key { key: row.key, stored, missing: row.missing, pending };
            properties.push(Section::Security, row.label, value)
        })
    }

    /// The button for new group keys, where `item` is or has a secured group
    /// address.
    fn group_keys(self, session: &Session, item: &Item) -> Self {
        if secured_nets(session, std::slice::from_ref(item)).is_empty() {
            return self;
        }

        let renew = (icons::KEY, texts().replace_and_program, Request::RenewGroupKeys);
        self.push(Section::Security, texts().group_keys, Value::Buttons(vec![renew]))
    }

    /// The name goes first. Without one the identifier stands in for it.
    pub fn name(self, labels: &Labels, id: &str) -> Self {
        self.text(texts().name, TextField::Name, labels.name.as_deref().unwrap_or_default(), id)
    }

    pub fn description_and_comment(self, labels: &Labels) -> Self {
        self.text(texts().description, TextField::Description, labels.description.as_deref().unwrap_or_default(), "")
            .text(texts().comment, TextField::Comment, labels.comment.as_deref().unwrap_or_default(), "")
    }
}

// ================================================================================
// Several items at once
// ================================================================================

impl Properties {
    /// What both have. What can only be read is left out where it differs, but
    /// not from a tab that would be gone with it: the products are only loaded
    /// there, and with them it may become something to edit.
    fn shared_with(self, other: &Self) -> Self {
        let shared = self.0.into_iter().filter_map(|property| {
            let same = other.0.iter().find(|it| it.section == property.section && it.label == property.label)?;

            Some(Property {
                value: property.value.shared_with(&same.value, property.section.is_optional())?,
                action: property.action.filter(|action| same.action.as_ref() == Some(action)),
                ..property
            })
        });

        Self(shared.collect())
    }

    /// Whether `change` would make a difference to the one item that these
    /// are the properties of.
    fn would_differ(&self, change: &Change) -> bool {
        self.0.iter().any(|property| {
            let by_value = match (&property.value, change) {
                (Value::Text { field, text, .. }, Change::Text(changed, new)) => {
                    field == changed && text.trim() != new.trim()
                }
                (Value::DataType { chosen, .. }, Change::DataType(new)) => chosen != new,
                (Value::Choice { options, chosen }, _) => options.iter().any(|(text, option)| {
                    text != chosen && matches!(option, Request::Edit(offered) if offered == change)
                }),
                (Value::Switches(switches), _) => switches.iter().any(|switch| switch.change == *change),
                _ => false,
            };

            by_value || property.action.as_ref().is_some_and(|(_, _, action)| action == change)
        })
    }
}

impl Value {
    /// `keeps` what can only be read also where it differs.
    fn shared_with(self, other: &Self, keeps: bool) -> Option<Self> {
        Some(match (self, other) {
            (Self::Text { field, text, hint }, Self::Text { field: same, text: other, .. })
                if field == *same && field.can_be_shared() =>
            {
                if text == *other {
                    Self::Text { field, text, hint }
                } else {
                    Self::Text { field, text: String::new(), hint: texts().different_values.to_owned() }
                }
            }

            // What needs a dialog is about one item.
            (Self::Choice { mut options, chosen }, Self::Choice { options: others, chosen: same }) => {
                options.retain(|option| matches!(option.1, Request::Edit(_)) && others.contains(option));
                let chosen = if chosen == *same { chosen } else { texts().different_values.to_owned() };

                Self::Choice { options, chosen }
            }

            // What can be chosen for one but not for the other cannot be chosen
            // for both.
            (
                Self::Shown(text) | Self::Choice { chosen: text, .. },
                Self::Shown(same) | Self::Choice { chosen: same, .. },
            ) => match text == *same {
                true => Self::Shown(text),
                false if keeps => Self::Shown(texts().different_values.to_owned()),
                false => return None,
            },

            (
                Self::DataType { chosen, is_mixed, mut suggested },
                Self::DataType { chosen: same, suggested: others, .. },
            ) => {
                suggested.extend(others.iter().filter(|id| !suggested.contains(id)).cloned().collect::<Vec<_>>());

                Self::DataType { is_mixed: is_mixed || chosen != *same, chosen, suggested }
            }

            (Self::Switches(switches), Self::Switches(others)) => {
                let both = switches.into_iter().filter_map(|switch| {
                    let other = others.iter().find(|other| other.label == switch.label)?;
                    if switch.on == other.on {
                        return Some(switch);
                    }

                    // The one that is off has the change that switches it on.
                    let change = if switch.on == Some(true) { other.change.clone() } else { switch.change };
                    Some(Switch { on: None, change, ..switch })
                });

                Self::Switches(both.collect())
            }

            // So are most buttons.
            (Self::Buttons(mut buttons), Self::Buttons(others)) => {
                buttons.retain(|button| button.2.is_for_several() && others.contains(button));
                if buttons.is_empty() {
                    return None;
                }

                Self::Buttons(buttons)
            }

            // Keys are about one item.
            _ => return None,
        })
    }
}

/// What all of `items` have in common. What the project no longer has is left
/// out.
pub fn shared_properties(session: &Session, items: &[Item]) -> Properties {
    // The keys are not among it.
    let keys = StoredKeys::default();
    let all = items.iter().filter_map(|item| properties(session, item, &keys));

    all.reduce(|shared, next| shared.shared_with(&next)).unwrap_or_default()
}

/// Those of `items` that `change` makes a difference to.
pub fn changed_by(session: &Session, items: Vec<Item>, change: &Change) -> Vec<Item> {
    let keys = StoredKeys::default();
    let is_changed =
        |item: &Item| properties(session, item, &keys).is_some_and(|properties| properties.would_differ(change));

    items.into_iter().filter(is_changed).collect()
}

// ================================================================================
// One item
// ================================================================================

/// `None` for an item the project no longer has.
pub fn properties(session: &Session, item: &Item, keys: &StoredKeys) -> Option<Properties> {
    use Section::{Information, Security, Settings};

    let project = session.editor().project();
    let new = Properties::default();

    Some(match item {
        Item::Project => {
            details::project_properties(project, &project.project_path().map(project_name).unwrap_or_default())
                .text(
                    texts().language,
                    TextField::Language,
                    project.language.as_deref().unwrap_or_default(),
                    texts().as_in_product,
                )
                .keys(session, item, keys)
                .group_keys(session, item)
                .push(
                    Security,
                    texts().certificates,
                    Value::Buttons(vec![(
                        icons::CERTIFICATE_BUTTON,
                        texts().add_certificates,
                        Request::AddCertificates,
                    )]),
                )
                .push(
                    Security,
                    texts().keyring,
                    Value::Buttons(vec![
                        (icons::IMPORT, texts().import, Request::Keyring(KeyringUse::Import)),
                        (icons::EXPORT, texts().export, Request::Keyring(KeyringUse::Export)),
                    ]),
                )
                .shown(
                    Information,
                    texts().file,
                    project.project_path().map(|path| path.display().to_string()).unwrap_or_default(),
                )
                .shown(Information, texts().devices, project.devices.len().to_string())
                .shown(Information, texts().group_addresses, project.nets.len().to_string())
                .shown(Information, texts().spaces, project.spaces.len().to_string())
        }

        Item::SearchFolders => new,
        Item::Unlinked => new.shown(Information, texts().shows, texts().shows_unlinked),
        Item::OutdatedDevice(_) => return properties(session, &item.found(), keys),
        Item::Outdated => new.shown(Information, texts().shows, texts().shows_outdated),
        Item::NoLine => new.shown(Information, texts().devices, project.devices_without_line().len().to_string()),
        Item::NoSpace => new.shown(Information, texts().devices, project.devices_without_location().len().to_string()),

        Item::Space(id) => {
            let space = project.spaces.get(id)?;
            let kinds =
                SpaceKind::ALL.iter().map(|kind| (space_kind_label(*kind).to_owned(), Change::SpaceKind(*kind)));

            let properties = new.name(&space.labels, id.as_str()).choice(
                Settings,
                texts().kind,
                kinds.collect(),
                space_kind_label(space.kind),
            );

            details::space_properties(properties, project, space)
                .completion(space.labels.completion)
                .description_and_comment(&space.labels)
                .shown(Information, texts().identifier, id.as_str())
        }

        Item::Area(number) => {
            let area = project.topology_tree().into_iter().find(|area| area.number == *number)?;

            new.text(texts().name, TextField::Name, area.name, "")
                .text(texts().number, TextField::Number, area.number.to_string(), "")
                .completion(area.labels.completion)
                .description_and_comment(&area.labels)
                .shown(Information, texts().lines, area.lines.len().to_string())
        }

        Item::Segment(at) => {
            let topology = project.segment(*at)?;
            let number = if at.is_main() { at.line } else { at.segment };
            let media = media(*at).into_iter().map(|medium| (medium_label(medium).to_owned(), Change::Medium(medium)));
            let coupler =
                topology.router.as_ref().and_then(|id| project.devices.get(id)).map(|device| device_node(device).label);

            let properties = new
                .text(texts().name, TextField::Name, segment_name(project, *at)?, "")
                .text(texts().number, TextField::Number, number.to_string(), "")
                .choice(Settings, texts().medium, media.collect(), medium_label(topology.medium));
            let labels = labels_on(project, *at)?;
            let properties = properties.completion(labels.completion).description_and_comment(&labels);

            network::line_properties(properties, &topology).keys(session, item, keys).shown(
                Information,
                texts().coupler,
                coupler.unwrap_or_default(),
            )
        }

        Item::Range(range) => {
            let GroupRangeDraft { name, description, comment, .. } = project.group_range_draft(*range);
            let labels = Labels { name, description, comment, ..Labels::default() };
            let unfiltered = project.is_range_unfiltered(*range);
            let switch = Switch::new(texts().unfiltered, unfiltered, Change::Unfiltered(!unfiltered));
            let by_main_group = GroupRange::new(range.main(), None)
                .filter(|main| range.middle().is_some() && project.is_range_unfiltered(*main));

            new.name(&labels, &range.to_string())
                .shown(Settings, texts().address, range.to_string())
                .push(Settings, texts().special_function, Value::Switches(vec![switch]))
                .shown(Settings, texts().also_unfiltered, by_group(by_main_group))
                .group_keys(session, item)
                .description_and_comment(&labels)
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
                    is_mixed: false,
                    suggested: linked_data_types(session, id),
                })
                .push(
                    Settings,
                    texts().special_function,
                    Value::Switches(vec![
                        Switch::new(texts().central, net.central, Change::Central(!net.central)),
                        Switch::new(texts().unfiltered, net.unfiltered, Change::Unfiltered(!net.unfiltered)),
                    ]),
                )
                .shown(Settings, texts().also_unfiltered, by_group(project.unfiltered_group_of(net.address)))
                .choice(Security, texts().security, policies.into(), security_label(net.security))
                .shown(Security, texts().currently, currently)
                .keys(session, item, keys)
                .group_keys(session, item)
                .completion(net.labels.completion)
                .description_and_comment(&net.labels)
                .shown(Information, texts().identifier, id.as_str())
        }

        Item::Device(id) => {
            let device = project.devices.get(id)?;
            let ProductReference::Package { catalog_item, .. } = &device.product;
            let product = session.product_label(device);
            let serial = device.serial.map(|serial| format_serial(&serial)).unwrap_or_default();

            // Every floor can have a corridor, so the room is named as in the list.
            let rooms = rooms(project);
            let chosen = rooms.iter().find(|(_, room)| *room == device.location).map(|(name, _)| name.clone());
            let rooms = rooms.into_iter().map(|(name, room)| (name, Change::Room(room))).collect();
            let lines = lines(project);
            let place = lines.iter().find(|(_, at)| *at == device.place).map(|(name, _)| name.clone());
            let lines = lines.into_iter().map(|(name, at)| (name, Change::Place(at))).collect();
            let address = device.address.map(|address| address.to_string()).unwrap_or_default();
            let properties = new
                .name(&device.labels, id.as_str())
                .text(texts().address, TextField::Address, address, texts().no_address_yet)
                .choice(Settings, texts().line, lines, place.unwrap_or_default())
                .choice(Settings, texts().room, rooms, chosen.unwrap_or_default())
                .shown(Settings, texts().medium, device.medium.map(medium_label).unwrap_or_default())
                .text(texts().serial_number, TextField::SerialNumber, serial, texts().not_known)
                .shown(Settings, texts().left_out, if device.active { "" } else { texts().yes })
                .push(Security, texts().data_secure, data_secure(session, device));
            let properties = radio_properties(coupler_properties(properties, device), session, device);
            let properties = details::device_properties(properties, project, device);
            let hints = device.details.installation_hints.as_deref().unwrap_or_default();
            let properties = network::device_properties(properties, session, device);
            let properties = network::service_properties(properties, session, device)
                .keys(session, item, keys)
                .description_and_comment(&device.labels)
                .text(texts().installation_hints, TextField::InstallationHints, hints, "");

            let properties = properties
                .shown(Information, texts().programming_status, status::summary(session, device))
                .shown(Information, texts().last_loaded, status::last_download(session, id).unwrap_or_default());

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
        Item::Function(id) => return functions::properties(session, id),
        Item::FunctionPoint(id, index) => return functions::point_properties(session, id, *index),
        Item::Trade(id) => return trades::properties(project, id),
        Item::Task(index) => details::task_properties(project.information.tasks.get(*index)?),
        Item::Interface(device, number) => return interfaces::properties(session, device, *number),
        Item::AdditionalAddress(device, address) => {
            return interfaces::address_properties(project, device, *address);
        }
        Item::Manufacturer(_) | Item::CatalogSection(_) => new,
        Item::Product(selector) => return catalog::properties(session, selector),
        Item::Certificate(key) => {
            let device = certificates::device_of(project, key).and_then(|id| project.devices.get(id));
            let serial = certificates::serial_of(project, key).map(|serial| format_serial(&serial));

            new.shown(Settings, texts().serial_number, serial.unwrap_or_default())
                .shown(
                    Settings,
                    texts().device,
                    device.map_or(texts().no_device_yet.to_owned(), |_| certificates::name(project, key)),
                )
                .keys(session, item, keys)
        }
    })
}

/// Which group has the couplers pass an address on, so that its own switch
/// makes no difference. Nothing where none does.
fn by_group(range: Option<GroupRange>) -> String {
    range.map(|range| (texts().by_group)(&range.to_string())).unwrap_or_default()
}

/// Whether the product has Data Secure is known once it is loaded, and until
/// then there is nothing to choose.
fn data_secure(session: &Session, device: &ProjectDevice) -> Value {
    let label = |on: bool| if on { texts().on } else { texts().off }.to_owned();
    let chosen = label(device.data_secure.is_enabled());

    match session.editor().device(&device.id) {
        Some(product) if product.view().product_supports_data_secure() => {
            let options = [false, true].map(|on| (label(on), Request::Edit(Change::DataSecure(on))));

            Value::Choice { options: options.into(), chosen }
        }
        _ => Value::Shown(chosen),
    }
}

/// What a coupler passes on. Only the one of a line or an area can choose.
fn coupler_properties(properties: Properties, device: &ProjectDevice) -> Properties {
    if device.coupler_role().is_none() {
        return properties;
    }

    let label = |policy| match policy {
        CouplerRoutingPolicy::Filter => texts().filter_telegrams,
        CouplerRoutingPolicy::RouteAll => texts().pass_all,
        CouplerRoutingPolicy::BlockAll => texts().block_all,
    };
    let policies = [CouplerRoutingPolicy::Filter, CouplerRoutingPolicy::RouteAll, CouplerRoutingPolicy::BlockAll];
    let options = policies.map(|policy| (label(policy).to_owned(), Change::Coupler(policy)));
    let chosen = device.routing.map_or(texts().not_chosen, label);

    properties.choice(Section::Settings, texts().group_telegrams, options.into(), chosen)
}

/// What the hardware of an RF device can do for others.
fn radio_properties(properties: Properties, session: &Session, device: &ProjectDevice) -> Properties {
    let Some(product) = session.editor().device(&device.id).map(|product| product.view()) else { return properties };
    let (retransmits, resends) = (device.rf.retransmitter, device.rf.slow_resender);

    let mut switches = Vec::new();
    if product.can_retransmit_rf() {
        switches.push(Switch::new(texts().retransmitter, retransmits, Change::RetransmitRf(!retransmits)));
    }
    if product.can_resend_rf_slowly() {
        switches.push(Switch::new(texts().slow_resender, resends, Change::ResendRfSlowly(!resends)));
    }

    if switches.is_empty() {
        properties
    } else {
        properties.push(Section::Settings, texts().radio, Value::Switches(switches))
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

    let Some(object) = object else {
        // The links of an object that is switched off can still be taken away.
        return Some(new.shown(Settings, texts().name, texts().switched_off).text(
            texts().group_addresses,
            TextField::GroupAddresses,
            addresses,
            texts().addresses_hint,
        ));
    };
    let own = device.objects.get(&number).map(|object| object.texts.clone()).unwrap_or_default();
    let new = details::object_properties(new, &own, object)
        .text(texts().group_addresses, TextField::GroupAddresses, addresses, texts().addresses_hint)
        .push(Settings, texts().data_type, Value::DataType {
            chosen: own.dpt,
            is_mixed: false,
            suggested: linked_nets(project, device, number).iter().filter_map(|net| net.dpt.clone()).collect(),
        });

    let flags = [
        (texts().communication, ObjectFlag::Communication, object.flag_c),
        (texts().read, ObjectFlag::Read, object.flag_r),
        (texts().write, ObjectFlag::Write, object.flag_w),
        (texts().transmit, ObjectFlag::Transmit, object.flag_t),
        (texts().update, ObjectFlag::Update, object.flag_u),
        (texts().read_on_init, ObjectFlag::ReadOnInit, object.flag_i),
    ];
    let flags = flags.map(|(label, flag, on)| Switch::new(label, on, Change::Flag(flag, !on)));

    let priorities = [
        (texts().priority_low, ObjectPriority::Low),
        (texts().priority_high, ObjectPriority::High),
        (texts().priority_urgent, ObjectPriority::Alarm),
        (texts().priority_system, ObjectPriority::System),
    ];
    let priorities = priorities.map(|(label, priority)| (label.to_owned(), Change::Priority(priority)));

    Some(
        new.push(Settings, texts().flags, Value::Switches(flags.into()))
            .choice(Settings, texts().priority, priorities.into(), priority_label(&object.priority))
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
pub fn rooms(project: &AuthoredProject) -> Vec<(String, Option<SpaceId>)> {
    fn add(spaces: Vec<BuildingSpace>, outside: &str, rooms: &mut Vec<(String, Option<SpaceId>)>) {
        for space in spaces {
            let name = format!("{outside}{}", name_or(&space.labels, space.id.as_str()));
            let inside = format!("{name} / ");

            rooms.push((name, Some(space.id)));
            add(space.spaces, &inside, rooms);
        }
    }

    let mut rooms = vec![(texts().in_no_room.to_owned(), None)];
    add(project.building_tree(), "", &mut rooms);

    rooms
}

/// The lines and segments that a device can be on, and that it can be on none.
pub fn lines(project: &AuthoredProject) -> Vec<(String, Option<SegmentRef>)> {
    let lines = segments(project).into_iter().map(|(name, at)| (name, Some(at)));

    std::iter::once((texts().in_no_line.to_owned(), None)).chain(lines).collect()
}

pub fn find_line(project: &AuthoredProject, at: SegmentRef) -> Option<TopologyLine> {
    let lines = project.topology_tree().into_iter().flat_map(|area| area.lines);

    lines.into_iter().find(|line| (line.area, line.number) == (at.area, at.line))
}

pub fn find_segment(project: &AuthoredProject, at: SegmentRef) -> Option<TopologySegment> {
    find_line(project, at)?.segments.into_iter().find(|segment| segment.at == at)
}

fn segment_name(project: &AuthoredProject, at: SegmentRef) -> Option<String> {
    if at.is_main() {
        find_line(project, at).map(|line| line.name)
    } else {
        find_segment(project, at).map(|segment| segment.name)
    }
}

/// What a line or a segment says of itself besides its name.
fn labels_on(project: &AuthoredProject, at: SegmentRef) -> Option<Labels> {
    if at.is_main() {
        find_line(project, at).map(|line| line.labels)
    } else {
        find_segment(project, at).map(|segment| segment.labels)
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
                    let place = editor.project().devices.get(id).and_then(|device| device.place);
                    // Without one it stays on its line.
                    if text.is_empty() {
                        return place_device(editor, id, place, None);
                    }
                    let address = text.parse().map_err(|_| (texts().no_individual_address)(text))?;
                    // On another line the segment it was on is not there.
                    let place = place.filter(|at| same_line(*at, address));
                    let place = place.unwrap_or(SegmentRef::main(address.area(), address.line()));

                    return place_device(editor, id, Some(place), Some(address));
                }
                (_, TextField::Number) => return set_number(editor, item, text),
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
                (Item::Function(id), TextField::GroupAddresses) => {
                    let nets = functions::nets_at(editor.project(), &parse_addresses(text)?)?;

                    functions::set_nets(editor, id, nets)
                }
                (Item::Interface(id, number), TextField::GroupAddresses) => {
                    let nets = functions::nets_at(editor.project(), &parse_addresses(text)?)?;

                    interfaces::edit(editor, id, *number, |interface| interface.nets = nets)
                }
                (Item::Project, TextField::Start) => {
                    let start = details::date(text, editor.project().information.start.as_deref())?;

                    details::edit_information(editor, |information| information.start = start)
                }
                (Item::Project, TextField::End) => {
                    let end = details::date(text, editor.project().information.end.as_deref())?;

                    details::edit_information(editor, |information| information.end = end)
                }
                (Item::Device(id), TextField::Ip(field)) => return network::enter_for_device(editor, id, field, text),
                (Item::Segment(at), TextField::Line(field)) => {
                    return network::enter_for_line(editor, *at, field, text);
                }
                (_, field) => edit_text(editor, item, field, text),
            }
        }

        Change::SpaceKind(kind) => edit_space(editor, item, |space| space.kind = kind),

        Change::Room(room) => match item {
            Item::Device(id) => editor.edit_project((texts().moved_named)(id.as_str()), |project| {
                project.render_device_location_update(std::slice::from_ref(id), room.as_ref())
            }),
            Item::Function(id) if let Some(room) = room => editor
                .edit_project((texts().moved_named)(id.as_str()), |project| project.render_function_move(id, &room)),
            _ => Ok(()),
        },

        Change::Place(place) => match item {
            Item::Device(id) => {
                let address = place.map(|at| address_at(editor.project(), id, at)).transpose()?;
                return place_device(editor, id, place, address);
            }
            _ => Ok(()),
        },

        Change::Parent(parent) => match item {
            Item::Space(id) => editor.edit_project((texts().moved_named)(id.as_str()), |project| {
                project.render_space_move(id, parent.as_ref())
            }),
            _ => Ok(()),
        },

        Change::Completion(completion) => edit_labels(editor, item, |labels| labels.completion = completion),
        Change::Usage(usage) => edit_space(editor, item, |space| space.details.usage = usage),
        Change::DefaultLine(line) => edit_space(editor, item, |space| space.details.default_line = line),

        Change::Broken(on) => match item {
            Item::Device(id) => details::set_condition(editor, id, |_, is_broken| *is_broken = on),
            _ => Ok(()),
        },

        Change::Trade(trade, is_in) => match item {
            Item::Device(id) => details::set_membership(editor, id, &trade, is_in),
            _ => Ok(()),
        },

        Change::TradeParent(parent) => match item {
            Item::Trade(id) => editor.edit_project((texts().moved_named)(id.as_str()), |project| {
                project.render_trade_move(id, parent.as_ref())
            }),
            _ => Ok(()),
        },

        Change::GroupAddressStyle(style) => {
            details::edit_information(editor, |information| information.group_address_style = style)
        }

        Change::TaskDone(is_done) => match item {
            Item::Task(index) => details::edit_task(editor, *index, |task| task.is_done = is_done),
            _ => Ok(()),
        },

        Change::FunctionKind(kind) => match item {
            Item::Function(id) => functions::edit(editor, id, |function| function.kind = kind),
            _ => Ok(()),
        },

        Change::FunctionRole(role) => match item {
            Item::FunctionPoint(id, index) => functions::edit_point(editor, id, *index, |point| point.role = role),
            _ => Ok(()),
        },

        Change::Link(address) => match item {
            Item::Function(id) => {
                let nets = functions::nets_at(editor.project(), &[address])?;
                let points = nets.into_iter().map(|net| FunctionPoint { net, role: None, name: None });

                functions::edit(editor, id, |function| function.points.extend(points))
            }
            Item::Interface(id, number) => {
                let nets = functions::nets_at(editor.project(), &[address])?;

                interfaces::edit(editor, id, *number, |interface| interface.nets.extend(nets))
            }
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
            Item::Object(id, number) => {
                details::edit_object_texts(editor, id, *number, |object| object.dpt = data_type)
            }
            _ => Ok(()),
        },

        Change::Security(policy) => match item {
            Item::Net(id) => editor.set_net_security(id, policy),
            _ => Ok(()),
        },

        Change::Central(on) => match item {
            Item::Net(id) => edit_net(editor, id, |net| net.central = on),
            _ => Ok(()),
        },

        Change::Unfiltered(on) => match item {
            Item::Net(id) => edit_net(editor, id, |net| net.unfiltered = on),
            Item::Range(range) => editor.edit_project((texts().changed_named)(&range.to_string()), |project| {
                project
                    .render_group_range_update(&GroupRangeDraft { unfiltered: on, ..project.group_range_draft(*range) })
            }),
            _ => Ok(()),
        },

        Change::Medium(medium) => match item {
            Item::Segment(at) => return set_medium(editor, *at, medium),
            _ => Ok(()),
        },

        Change::DataSecure(on) => match item {
            Item::Device(id) => editor.set_data_secure(id, (texts().changed_named)(id.as_str()), on),
            _ => Ok(()),
        },

        Change::SecureService(service, on) => match item {
            Item::Device(id) => return network::secure_service(editor, id, service, on),
            _ => Ok(()),
        },

        Change::SecureRouting(on) => match item {
            Item::Segment(at) => network::secure_routing(editor, *at, on),
            _ => Ok(()),
        },

        Change::Assignment(assignment) => match item {
            Item::Device(id) => return network::assign(editor, id, assignment),
            _ => Ok(()),
        },

        Change::FillAddresses => match item {
            Item::Device(id) => return network::fill_addresses(editor, id),
            _ => Ok(()),
        },

        Change::Coupler(policy) => match item {
            Item::Device(id) => editor.set_routing(id, (texts().changed_named)(id.as_str()), policy),
            _ => Ok(()),
        },

        Change::RetransmitRf(on) => edit_radio(editor, item, |product| {
            product.view().rf.retransmitter != on && product.toggle_rf_retransmitter()
        }),

        Change::ResendRfSlowly(on) => edit_radio(editor, item, |product| {
            product.view().rf.slow_resender != on && product.toggle_rf_slow_resender()
        }),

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
    .map_err(|error| explain(editor, &error))
}

/// The error as a line for the user, in the language of the window where it is
/// one that is to be expected.
fn explain(editor: &ProjectEditor, error: &Error) -> String {
    if let Error::DataTypeMismatch { device, object, .. } = error
        && let Some(device) = editor.project().devices.get(device)
    {
        return (texts().object_has_other_type)(*object, name_or(&device.labels, device.id.as_str()));
    }

    error_message(error)
}

fn edit_radio(editor: &mut ProjectEditor, item: &Item, edit: impl FnOnce(&mut ProductEditor) -> bool) -> Result<()> {
    let Item::Device(id) = item else { return Ok(()) };

    editor.edit_device(id, (texts().changed_named)(id.as_str()), edit).map(drop)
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
fn parse_address(text: &str) -> core::result::Result<GroupAddress, String> {
    let address = text.parse().ok().filter(|_| text.matches('/').count() == 2);

    address.ok_or_else(|| (texts().no_group_address)(text))
}

/// The address for a device that comes onto `at`: the one it has while it stays
/// on its line, the same number on another line if that is free, and the first
/// free one otherwise.
fn address_at(
    project: &AuthoredProject,
    id: &ProjectDeviceId,
    at: SegmentRef,
) -> core::result::Result<IndividualAddress, String> {
    let own = project.devices.get(id).and_then(|device| device.address);
    if let Some(own) = own.filter(|own| same_line(at, *own)) {
        return Ok(own);
    }

    let same_number = own.map(|own| IndividualAddress::new(at.area, at.line, own.device()));
    let same_number =
        same_number.filter(|address| address.device() != 0 && !project.used_addresses().contains(&address.0));

    same_number.or_else(|| project.free_address(at)).ok_or_else(|| texts().too_few_numbers.to_owned())
}

fn place_device(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    place: Option<SegmentRef>,
    address: Option<IndividualAddress>,
) -> core::result::Result<(), String> {
    let placed = editor.placing(id, place, address).and_then(|action| {
        editor.check_media(&action)?;
        editor.apply_topology(&action)
    });

    placed.map_err(|error| explain_medium(editor, &error))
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
        central: net.central,
        unfiltered: net.unfiltered,
        security: net.security,
    };
    edit(&mut draft);

    editor.edit_project((texts().changed_named)(id.as_str()), |project| project.render_net_update(&draft))
}

fn edit_space(editor: &mut ProjectEditor, item: &Item, edit: impl FnOnce(&mut SpaceDraft)) -> Result<()> {
    let Item::Space(id) = item else { return Ok(()) };
    let space = editor.project().spaces.get(id).ok_or_else(|| RenderError::UnknownSpace(id.clone()))?;
    let mut draft =
        SpaceDraft { id: id.clone(), kind: space.kind, labels: space.labels.clone(), details: space.details.clone() };
    edit(&mut draft);

    editor.edit_project((texts().changed_named)(id.as_str()), |project| project.render_space_update(&draft))
}

/// The texts that are taken as they are. An empty one is taken away.
fn edit_text(editor: &mut ProjectEditor, item: &Item, field: TextField, text: &str) -> Result<()> {
    let given = (!text.is_empty()).then(|| text.to_owned());

    match (item, field) {
        (Item::Project, TextField::Language) => editor.set_language(given.as_deref()),
        (Item::Project, TextField::Contract) => {
            details::edit_information(editor, |information| information.contract = given)
        }
        (Item::Project, TextField::OwnNumber) => {
            details::edit_information(editor, |information| information.number = given)
        }
        (Item::Space(_), TextField::OwnNumber) => edit_space(editor, item, |space| space.details.number = given),
        (Item::Function(id), TextField::OwnNumber) => functions::edit(editor, id, |function| function.number = given),
        (Item::Trade(id), TextField::OwnNumber) => trades::edit(editor, id, |trade| trade.number = given),
        (Item::Device(id), TextField::InstallationHints) => {
            details::set_condition(editor, id, |hints, _| *hints = given)
        }

        (Item::FunctionPoint(id, index), TextField::Name) => {
            functions::edit_point(editor, id, *index, |point| point.name = given)
        }
        // A task is nothing but its text.
        (Item::Task(_), TextField::Name) if given.is_none() => Err(RenderError::EmptyName.into()),
        (Item::Task(index), TextField::Name) => details::edit_task(editor, *index, |task| task.text = text.to_owned()),
        (Item::Task(index), TextField::TaskAbout) => details::edit_task(editor, *index, |task| task.about = given),
        (Item::Object(id, number), _) => details::edit_object_texts(editor, id, *number, |object| match field {
            TextField::Name => object.name = given,
            TextField::ObjectFunction => object.function = given,
            TextField::Description => object.description = given,
            _ => {}
        }),

        // In the topology the name is not one of the labels: it has to be there.
        (Item::Area(number), TextField::Name) => editor.apply_topology(&TopologyAction::UpdateArea {
            number: *number,
            new_number: *number,
            name: text.to_owned(),
        }),
        (Item::Segment(at), TextField::Name) if at.is_main() => {
            network::edit_line(editor, *at, |line| line.name = text.to_owned())
        }
        (Item::Segment(at), TextField::Name) => {
            network::edit_segment(editor, *at, |segment| segment.name = text.to_owned())
        }

        _ => edit_labels(editor, item, |labels| match field {
            TextField::Name => labels.name = given,
            TextField::Description => labels.description = given,
            TextField::Comment => labels.comment = given,
            _ => {}
        }),
    }
}

/// Change what an item is called and said to be. Those that have no such texts
/// stay as they are.
fn edit_labels(editor: &mut ProjectEditor, item: &Item, edit: impl FnOnce(&mut Labels)) -> Result<()> {
    match item {
        Item::Project => details::edit_information(editor, |information| edit(&mut information.labels)),
        Item::Space(_) => edit_space(editor, item, |space| edit(&mut space.labels)),
        Item::Net(id) => edit_net(editor, id, |net| edit(&mut net.labels)),
        Item::Function(id) => functions::edit(editor, id, |function| edit(&mut function.labels)),
        Item::Trade(id) => trades::edit(editor, id, |trade| edit(&mut trade.labels)),
        Item::Interface(id, number) => interfaces::edit(editor, id, *number, |interface| edit(&mut interface.labels)),
        Item::AdditionalAddress(id, address) => interfaces::edit_address_labels(editor, id, *address, edit),

        Item::Area(number) => {
            let area = editor.project().topology_tree().into_iter().find(|area| area.number == *number);
            let labels = area.map(|area| area.labels).unwrap_or_default();

            edit_topology_labels(editor, TopologyPart::Area(*number), &number.to_string(), labels, edit)
        }
        Item::Segment(at) => {
            let labels = labels_on(editor.project(), *at).unwrap_or_default();
            let (part, name) = if at.is_main() {
                (TopologyPart::Line(at.area, at.line), format!("{}.{}", at.area, at.line))
            } else {
                (TopologyPart::Segment(*at), at.to_string())
            };

            edit_topology_labels(editor, part, &name, labels, edit)
        }

        Item::Range(range) => {
            let draft = editor.project().group_range_draft(*range);
            let mut labels = Labels {
                name: draft.name.clone(),
                description: draft.description.clone(),
                comment: draft.comment.clone(),
                ..Labels::default()
            };
            edit(&mut labels);
            let Labels { name, description, comment, .. } = labels;

            editor.edit_project((texts().changed_named)(&range.to_string()), |project| {
                project.render_group_range_update(&GroupRangeDraft { name, description, comment, ..draft })
            })
        }

        Item::Device(id) => {
            let device = editor.project().devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
            let mut labels = device.labels.clone();
            edit(&mut labels);

            editor.edit_project((texts().changed_named)(id.as_str()), |project| {
                project.render_device_labels_update(id, &labels)
            })
        }

        Item::SearchFolders | Item::Object(..) => Ok(()),
        Item::NoSpace | Item::NoLine | Item::Unlinked | Item::Outdated | Item::OutdatedDevice(_) => Ok(()),
        Item::FunctionPoint(..) | Item::Task(_) => Ok(()),
        Item::Manufacturer(_) | Item::CatalogSection(_) | Item::Product(_) | Item::Certificate(_) => Ok(()),
    }
}

fn edit_topology_labels(
    editor: &mut ProjectEditor,
    part: TopologyPart,
    name: &str,
    mut labels: Labels,
    edit: impl FnOnce(&mut Labels),
) -> Result<()> {
    edit(&mut labels);

    editor.edit_project((texts().changed_named)(name), |project| project.render_topology_labels_update(part, &labels))
}

// ================================================================================
// Drawing
// ================================================================================

/// What is being typed into the properties, and of which items.
///
/// A text becomes an edit when its field loses the focus and not with each
/// key: every edit goes through the whole project, and is a step to undo.
#[derive(Default)]
pub struct Form {
    typed: Option<(Vec<Item>, TextField, String)>,
    data_type: DataTypePicker,
    /// The key that is shown, until another item is.
    revealed: Option<(Vec<Item>, EditableKey)>,
}

impl Form {
    /// What is typed and not yet an edit. A click elsewhere may bring up
    /// another item before the field can see that it lost the focus, so
    /// whoever moves on or saves asks for it.
    pub fn take(&mut self) -> Option<(Vec<Item>, Change)> {
        self.typed.take().map(|(items, field, text)| (items, Change::Text(field, text)))
    }

    pub fn is_typing(&self) -> bool {
        self.typed.is_some()
    }

    /// Draw one section of the properties that `items` have in common, and
    /// return the edits made in it.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        session: &Session,
        items: &[Item],
        properties: Option<Properties>,
        section: Section,
    ) -> Vec<(Vec<Item>, Request)> {
        let mut requests = Vec::new();
        self.revealed.take_if(|(revealed, _)| revealed != items);

        if self.typed.as_ref().is_some_and(|(typed, field, _)| typed != items || field.section() != section) {
            requests.extend(self.take().map(|(items, change)| (items, Request::Edit(change))));
        }

        let Some(Properties(properties)) = properties else { return requests };
        let mut is_empty = true;

        ScrollArea::vertical().id_salt(section as usize).auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;

            for property in properties.into_iter().filter(|property| property.section == section) {
                is_empty = false;
                let mut wanted = None;

                let label = match (&property.value, property.action) {
                    (Value::Key { key, stored, .. }, _) => {
                        let (label, request) = self.show_key_head(ui, items, &property.label, key, stored.as_ref());
                        wanted = request;
                        label
                    }
                    (_, Some((icon, name, change))) => head(ui, &property.label, |ui| {
                        if small_button(ui, icon, name).clicked() {
                            wanted = Some(Request::Edit(change));
                        }
                    }),
                    (_, None) => ui.label(strong(&property.label)).id,
                };

                match property.value {
                    Value::Shown(text) => show_text(ui, &text),
                    Value::Text { field, text, hint } => {
                        let edited = self.show_field(ui, items, field, text, &hint, label);
                        wanted = edited.map(|text| Request::Edit(Change::Text(field, text))).or(wanted);
                    }
                    Value::Choice { options, chosen } => {
                        wanted = show_choice(ui, &property.label, options, &chosen, label);
                    }
                    Value::DataType { chosen, is_mixed, suggested } => {
                        let types = session.datapoint_types();
                        let chosen = if is_mixed { Chosen::Several } else { Chosen::One(chosen.as_deref()) };
                        let edited = self.data_type.show(ui, label, types, &suggested, chosen);
                        wanted = edited.map(|data_type| Request::Edit(Change::DataType(data_type)));
                    }
                    Value::Switches(switches) => {
                        for Switch { label, on, change } in switches {
                            let mut is_on = on.unwrap_or_default();
                            if ui.add(Checkbox::new(&mut is_on, label).indeterminate(on.is_none())).clicked() {
                                wanted = Some(Request::Edit(change));
                            }
                        }
                    }
                    Value::Key { key, stored, missing, pending } => {
                        match stored {
                            Some(stored) => show_secret(ui, &property.label, &stored, self.is_revealed(&key)),
                            None => _ = ui.weak(missing),
                        }
                        if let Some(pending) = pending {
                            ui.weak(pending);
                        }
                    }
                    Value::Buttons(buttons) => {
                        ui.horizontal(|ui| {
                            for (icon, name, request) in buttons {
                                if ui.button(format!("{icon}  {name}")).clicked() {
                                    wanted = Some(request);
                                }
                            }
                        });
                    }
                }
                requests.extend(wanted.map(|request| (items.to_vec(), request)));
                ui.add_space(8.0);
            }

            if is_empty {
                ui.weak(texts().nothing_to_show);
            }
        });

        requests
    }

    fn is_revealed(&self, key: &EditableKey) -> bool {
        self.revealed.as_ref().is_some_and(|(_, revealed)| revealed == key)
    }

    /// The name of a key with what can be done with it. Returns the identifier
    /// of the name too, for what is below it.
    fn show_key_head(
        &mut self,
        ui: &mut Ui,
        items: &[Item],
        label: &str,
        key: &EditableKey,
        stored: Option<&SecretBytes>,
    ) -> (Id, Option<Request>) {
        let mut wanted = None;

        let id = head(ui, label, |ui| {
            let Some(stored) = stored else {
                if small_button(ui, icons::ENTER, &(texts().enter_named)(label)).clicked() {
                    wanted = Some(Request::EnterKey { key: key.clone(), replaces: false });
                }
                return;
            };

            // From the right, so the last one comes first.
            if key.is_removable() && small_button(ui, icons::DELETE, &(texts().remove_named)(label)).clicked() {
                wanted = Some(Request::RemoveKey(key.clone()));
            }
            if small_button(ui, icons::ENTER, &(texts().replace_named)(label)).clicked() {
                wanted = Some(Request::EnterKey { key: key.clone(), replaces: true });
            }
            if small_button(ui, icons::COPY, &(texts().copy_named)(label)).clicked()
                && let Ok(text) = stored.as_str()
            {
                ui.ctx().copy_text(text.to_owned());
            }

            let is_revealed = self.is_revealed(key);
            let (icon, name) = if is_revealed {
                (icons::HIDE, (texts().hide_named)(label))
            } else {
                (icons::REVEAL, (texts().show_named)(label))
            };
            if small_button(ui, icon, &name).clicked() {
                self.revealed = (!is_revealed).then(|| (items.to_vec(), key.clone()));
            }
        });

        (id, wanted)
    }

    /// An input field. Returns the new text once it is finished.
    fn show_field(
        &mut self,
        ui: &mut Ui,
        items: &[Item],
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

        let edit = match field {
            TextField::Comment => TextEdit::multiline(&mut shown).desired_rows(12),
            TextField::InstallationHints => TextEdit::multiline(&mut shown).desired_rows(6),
            TextField::Description => TextEdit::multiline(&mut shown).desired_rows(3),
            _ => TextEdit::singleline(&mut shown),
        };
        let edit = edit.id_salt((items, field)).hint_text(hint).desired_width(f32::INFINITY);
        let response = edit.margin(Margin::symmetric(8, 5)).ui(ui).labelled_by(label);

        if response.changed() {
            self.typed = Some((items.to_vec(), field, shown.clone()));
        }

        if !response.lost_focus() {
            return None;
        }

        self.typed = None;
        let is_dropped = ui.input(|input| input.key_pressed(Key::Escape));

        (!is_dropped && shown.trim() != text.trim()).then_some(shown)
    }
}

/// The name of a property, with buttons at the other end of the line.
fn head(ui: &mut Ui, label: &str, buttons: impl FnOnce(&mut Ui)) -> Id {
    let size = vec2(ui.available_width(), ui.text_style_height(&TextStyle::Body));

    ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        buttons(ui);

        ui.with_layout(Layout::left_to_right(Align::Center), |ui| ui.add(Label::new(strong(label)).truncate()).id).inner
    })
    .inner
}

/// A key, of which nobody sees more than that it is there until the user asks
/// for it.
fn show_secret(ui: &mut Ui, label: &str, secret: &SecretBytes, is_revealed: bool) {
    /// As long for all of them, since the length of a password says something.
    const HIDDEN: &str = "••••••••••••";

    let palette = Palette::from_ui(ui);
    let text = if is_revealed { secret.as_str().unwrap_or_default() } else { HIDDEN };

    Frame::new().fill(palette.stripe).inner_margin(Margin::symmetric(8, 5)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let shown = ui.add(Label::new(RichText::new(text).monospace()).wrap().selectable(is_revealed));

        if !is_revealed {
            let name = (texts().hidden_named)(label);
            shown.widget_info(|| WidgetInfo::labeled(accesskit::Role::Label, true, &name));
        }
    });
}

fn show_text(ui: &mut Ui, text: &str) {
    let palette = Palette::from_ui(ui);

    // Flat, unlike the input fields, so that it does not look like one.
    Frame::new().fill(palette.stripe).inner_margin(Margin::symmetric(8, 5)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add(Label::new(text).wrap().selectable(true));
    });
}

fn show_choice(ui: &mut Ui, name: &str, options: Vec<(String, Request)>, chosen: &str, label: Id) -> Option<Request> {
    let mut wanted = None;

    let combo = ComboBox::from_id_salt(name).selected_text(chosen).width(ui.available_width()).truncate();
    let shown = combo.show_ui(ui, |ui| {
        for (text, option) in options {
            let is_chosen = text == chosen;

            if ui.selectable_label(is_chosen, text).clicked() && !is_chosen {
                wanted = Some(option);
            }
        }
    });
    shown.response.labelled_by(label);

    wanted
}
