//! The properties of one thing in a project, and the edits made there.
//!
//! [`properties`] says what there is to show and which of it can be edited,
//! [`Form`] draws that and collects what is typed, and [`apply`] turns a
//! change into an edit of the project.

use eframe::egui::{ComboBox, Frame, Id, Key, Label, Margin, ScrollArea, TextEdit, Ui, Widget};
use zweidraehte_editor::topology::TopologyAction;
use zweidraehte_editor::{Error, ProjectEditor, Result, Session, error_message};
use zweidraehte_project::{
    AuthoredProject, BuildingSpace, DomainAddress, DraftNet, Labels, LineDraft, NetId, NetSecurityPolicy,
    ProductReference, RenderError, SegmentDraft, SegmentRef, SpaceDraft, SpaceId, SpaceKind, TopologyLine,
    TopologySegment, format_serial, parse_serial,
};
use zweidraehte_proto::address::IndividualAddress;

use crate::contents::{device_node, medium_label, name_or, place_of, security_label, space_kind_label};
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
    DataType,
    SerialNumber,
    Language,
}

impl TextField {
    const fn section(self) -> Section {
        if matches!(self, Self::Comment) { Section::Comment } else { Section::Settings }
    }
}

/// One edit of an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Text(TextField, String),
    SpaceKind(SpaceKind),
    Room(Option<SpaceId>),
    Security(NetSecurityPolicy),
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
        self.text("Name", TextField::Name, labels.name.as_deref().unwrap_or_default(), id)
    }

    fn description_and_comment(self, labels: &Labels) -> Self {
        self.text("Description", TextField::Description, labels.description.as_deref().unwrap_or_default(), "").text(
            "Comment",
            TextField::Comment,
            labels.comment.as_deref().unwrap_or_default(),
            "",
        )
    }
}

/// `None` for an item the project no longer has.
fn properties(session: &Session, item: &Item) -> Option<Properties> {
    use Section::{Information, Settings};

    let project = session.editor().project();
    let new = Properties::default();

    Some(match item {
        Item::Project => new
            .text("Language", TextField::Language, project.language.as_deref().unwrap_or_default(), "As in the product")
            .shown(
                Information,
                "File",
                project.project_path().map(|path| path.display().to_string()).unwrap_or_default(),
            )
            .shown(Information, "Devices", project.devices.len().to_string())
            .shown(Information, "Group addresses", project.nets.len().to_string())
            .shown(Information, "Spaces", project.spaces.len().to_string()),

        Item::SearchFolders => new,
        Item::Unlinked => new.shown(Information, "Shows", "Group addresses that no object is linked with"),
        Item::NoSpace => new.shown(Information, "Devices", project.devices_without_location().len().to_string()),

        Item::Space(id) => {
            let space = project.spaces.get(id)?;
            let kinds =
                SpaceKind::ALL.iter().map(|kind| (space_kind_label(*kind).to_owned(), Change::SpaceKind(*kind)));

            new.name(&space.labels, id.as_str())
                .choice("Kind", kinds.collect(), space_kind_label(space.kind))
                .description_and_comment(&space.labels)
                .shown(Information, "Identifier", id.as_str())
        }

        Item::Area(number) => {
            let area = project.topology_tree().into_iter().find(|area| area.number == *number)?;

            new.text("Name", TextField::Name, area.name, "").shown(Settings, "Address", area.number.to_string()).shown(
                Information,
                "Lines",
                area.lines.len().to_string(),
            )
        }

        Item::Segment(at) => {
            let topology = project.segment(*at)?;
            let address = if at.is_main() { format!("{}.{}", at.area, at.line) } else { at.to_string() };
            let domain = topology.domain.map(|domain| domain.to_string()).unwrap_or_default();
            let coupler =
                topology.router.and_then(|id| project.devices.get(&id)).map(|device| device_node(device).label);

            new.text("Name", TextField::Name, segment_name(project, *at)?, "")
                .shown(Settings, "Address", address)
                .shown(Settings, "Medium", medium_label(topology.medium))
                .shown(Settings, domain_label(topology.domain), domain)
                .shown(Information, "Coupler", coupler.unwrap_or_default())
        }

        Item::Range(range) => {
            let name = project.group_ranges.get(range).map(|named| named.name.as_str());

            new.text("Name", TextField::Name, name.unwrap_or_default(), &range.to_string()).shown(
                Settings,
                "Address",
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
            let policies = policies.map(|policy| (security_label(policy).to_owned(), Change::Security(policy)));

            new.name(&net.labels, id.as_str())
                .text("Address", TextField::Address, net.address.to_string(), "")
                .text("Data type", TextField::DataType, net.dpt.as_deref().unwrap_or_default(), "Not chosen")
                .choice("Security", policies.into(), security_label(net.security))
                .description_and_comment(&net.labels)
                .shown(Information, "Identifier", id.as_str())
        }

        Item::Device(id) => {
            let device = project.devices.get(id)?;
            let ProductReference::Package { catalog_item, .. } = &device.product;
            let product = session.product_label(device);
            let serial = device.serial.map(|serial| format_serial(&serial)).unwrap_or_default();

            let chosen = if device.location.is_some() { place_of(project, device) } else { NO_ROOM.to_owned() };
            let properties = new
                .name(&device.labels, id.as_str())
                .text("Address", TextField::Address, device.address.to_string(), "")
                .choice("Room", rooms(project), chosen)
                .shown(Settings, "Medium", medium_label(device.medium))
                .text("Serial number", TextField::SerialNumber, serial, "Not known")
                .shown(Settings, "Data Secure", if device.data_secure.is_enabled() { "On" } else { "Off" })
                .shown(Settings, "Left out of project operations", if device.active { "" } else { "Yes" })
                .description_and_comment(&device.labels);

            let properties = match product {
                Some(product) => properties
                    .shown(Information, "Product", &product.name)
                    .shown(Information, "Manufacturer", &product.manufacturer)
                    .shown(Information, "Order number", &product.order_number),
                None => properties,
            };

            properties.shown(Information, "Catalog item", catalog_item).shown(Information, "Identifier", id.as_str())
        }
    })
}

const NO_ROOM: &str = "In no room";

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

    let mut rooms = vec![(NO_ROOM.to_owned(), Change::Room(None))];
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
        Some(DomainAddress::Ip(_)) => "Multicast address",
        _ => "Domain address",
    }
}

// ================================================================================
// Editing
// ================================================================================

/// Make `change` to `item`, as one step to undo. What is wrong with it comes
/// back as a line for the user, and the project stays as it was.
pub fn apply(session: &mut Session, item: &Item, change: Change) -> core::result::Result<(), String> {
    let editor = session.editor_mut();

    match change {
        Change::Text(field, text) => {
            let text = text.trim();

            // The addresses and the serial number are read here, so that the
            // message can name what was typed.
            match (item, field) {
                (Item::Device(id), TextField::Address) => {
                    let address =
                        text.parse().map_err(|_| format!("“{text}” is no individual address, such as 1.1.10"))?;
                    let segment = editor.project().devices.get(id).map_or(0, |device| {
                        // On another line the segment it was on is not there.
                        let at = device.segment_ref();
                        if same_line(at, address) { at.segment } else { 0 }
                    });
                    let action = TopologyAction::MoveDevice { device: id.clone(), address, segment };

                    editor.check_media(&action).and_then(|()| editor.apply_topology(&action))
                }
                (Item::Net(id), TextField::Address) => {
                    let address = text.parse().map_err(|_| format!("“{text}” is no group address, such as 1/0/12"))?;

                    edit_net(editor, id, |net| net.address = address)
                }
                (Item::Device(id), TextField::SerialNumber) => {
                    let serial = if text.is_empty() {
                        None
                    } else {
                        Some(parse_serial(text).map_err(|error| error_message(&error))?)
                    };

                    editor.edit_project(format!("Changed the serial number of {id}"), |project| {
                        project.render_device_serial_update(id, serial)
                    })
                }
                (_, field) => edit_text(editor, item, field, text),
            }
        }

        Change::SpaceKind(kind) => edit_space(editor, item, |space| space.kind = kind),

        Change::Room(room) => match item {
            Item::Device(id) => editor.edit_project(format!("Moved {id}"), |project| {
                project.render_device_location_update(std::slice::from_ref(id), room.as_ref())
            }),
            _ => Ok(()),
        },

        Change::Security(policy) => match item {
            Item::Net(id) => editor.set_net_security(id, policy),
            _ => Ok(()),
        },
    }
    .map_err(|error| error_message(&error))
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

    editor.edit_project(format!("Changed {id}"), |project| project.render_net_update(&draft))
}

fn edit_space(editor: &mut ProjectEditor, item: &Item, edit: impl FnOnce(&mut SpaceDraft)) -> Result<()> {
    let Item::Space(id) = item else { return Ok(()) };
    let space = editor.project().spaces.get(id).ok_or_else(|| RenderError::UnknownSpace(id.clone()))?;
    let mut draft = SpaceDraft { id: id.clone(), kind: space.kind, labels: space.labels.clone() };
    edit(&mut draft);

    editor.edit_project(format!("Changed {id}"), |project| project.render_space_update(&draft))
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
        Item::SearchFolders | Item::NoSpace | Item::Unlinked => Ok(()),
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

        Item::Range(range) => editor.edit_project(format!("Renamed {range}"), |project| {
            project.render_group_range_update(*range, given.as_deref())
        }),
        Item::Net(id) if field == TextField::DataType => edit_net(editor, id, |net| net.dpt = given),
        Item::Net(id) => edit_net(editor, id, |net| relabel(&mut net.labels)),

        Item::Device(id) => {
            let device = editor.project().devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
            let mut labels = device.labels.clone();
            relabel(&mut labels);

            editor.edit_project(format!("Changed {id}"), |project| project.render_device_labels_update(id, &labels))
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
                }
                ui.add_space(8.0);
            }

            if is_empty {
                ui.weak("Nothing to show.");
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
