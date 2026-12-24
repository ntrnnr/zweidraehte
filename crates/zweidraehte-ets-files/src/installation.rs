//! What a `.knxproj` says about an installation, for an import.
//!
//! [`schema::project`](crate::schema::project) has the documents this crate
//! writes. This module reads the ones ETS writes, of any schema version, and
//! gives them one shape: references are spelled out, links are in one list
//! whose first one sends, and a line always has segments.
//!
//! A project holds much that an import has no use for or does not know. None
//! of it is dropped unnoticed: every element and attribute that is neither
//! read here nor known to say nothing about the installation is counted in
//! [`EtsInstallation::not_read`].

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

// ================================================================================
// The installation
// ================================================================================

/// One installation of a project. Most projects have a single one.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsInstallation {
    pub name: String,
    /// Its number in the project, which secure KNX/IP devices are told.
    pub number: u8,
    /// The key that devices without KNX Secure ask for before they are
    /// programmed, where one was set.
    pub bcu_key: Option<u32>,
    pub backbone_key: Option<Secret>,
    /// `Some` where it was decided whether to secure the routing.
    pub is_routing_secured: Option<bool>,
    pub multicast_address: Option<[u8; 4]>,
    /// How many routers the telegrams of a KNX/IP line pass, where that is not
    /// the usual 16.
    pub multicast_ttl: Option<u8>,
    /// As with [`EtsLabels::completion`].
    pub completion: Option<String>,
    pub latency_tolerance_ms: Option<u16>,
    /// The share of the latency tolerance, from 0 to 1.
    pub sync_latency_fraction: Option<f64>,
    pub areas: Vec<EtsArea>,
    /// Devices that were not put on a line yet.
    pub unassigned: Vec<EtsDevice>,
    pub spaces: Vec<EtsSpace>,
    pub trades: Vec<EtsTrade>,
    /// The ranges at the top, with the ones in them.
    pub ranges: Vec<EtsGroupRange>,
    pub group_addresses: Vec<EtsGroupAddress>,
    /// What was not read, such as `Function` or `ComObjectInstanceRef/Text`,
    /// and how often it occurs. An element stands for all that is in it.
    pub not_read: BTreeMap<String, usize>,
}

/// A secret as the file spells it: a password as its text, and a key in
/// Base64. It stays out of what is printed for debugging.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The key this is the Base64 text of.
    pub fn key16(&self) -> Option<[u8; 16]> {
        BASE64.decode(&self.0).ok()?.try_into().ok()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(..)")
    }
}

/// What is written about something for its reader. Empty texts are left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EtsLabels {
    pub name: Option<String>,
    pub description: Option<String>,
    /// Plain text. The file often has it as RTF.
    pub comment: Option<String>,
    /// How far the work on it has come, such as `Tested`, where that was said.
    pub completion: Option<String>,
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsArea {
    pub number: u8,
    pub labels: EtsLabels,
    pub lines: Vec<EtsLine>,
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsLine {
    /// Such as `L-4`. A space can refer to it.
    pub id: String,
    pub number: u8,
    pub labels: EtsLabels,
    /// The main segment, which has number 0, and the ones behind segment
    /// couplers.
    pub segments: Vec<EtsSegment>,
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsSegment {
    pub number: u8,
    pub labels: EtsLabels,
    /// The identifier of the medium in the Master Data, such as `MT-0`.
    pub medium: String,
    pub domain: Option<u64>,
    pub multicast_address: Option<[u8; 4]>,
    pub devices: Vec<EtsDevice>,
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsDevice {
    pub id: String,
    pub labels: EtsLabels,
    /// The last part of the individual address, once it has one.
    pub address: Option<u8>,
    pub product: String,
    pub hardware2program: String,
    pub serial: Option<[u8; 6]>,
    pub parameters: Vec<EtsParameter>,
    pub modules: Vec<EtsModule>,
    pub objects: Vec<EtsObject>,
    /// The last parts of the further individual addresses, in their order.
    pub additional_addresses: Vec<EtsAdditionalAddress>,
    pub ip: Option<EtsIpConfig>,
    pub tool_key: Option<Secret>,
    pub authentication_code: Option<Secret>,
    pub management_password: Option<Secret>,
    /// The connections it offers to computers. Only those are here that
    /// something is said of.
    pub interfaces: Vec<EtsInterface>,
    pub is_rf_retransmitter: bool,
    pub installation_hints: Option<String>,
    pub is_broken: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EtsAdditionalAddress {
    /// The last part of the individual address.
    pub number: u8,
    pub labels: EtsLabels,
}

/// A tunnel of a KNX/IP device, or the connection of a USB interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EtsInterface {
    /// Its number in the product. The tunnels on additional addresses count
    /// from 1, and 0 is the connection that has the address of the device.
    pub number: u8,
    pub labels: EtsLabels,
    /// The identifiers of the group addresses that are used through it.
    pub links: Vec<String>,
    pub password: Option<Secret>,
}

/// A value that was set. `reference` is a parameter reference as the file
/// spells it, with the module instance in it where it is one of a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtsParameter {
    pub reference: String,
    pub value: String,
}

/// An instance of a module of the application program.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EtsModule {
    /// Such as `MD-1_M-4_MI-2`, or `MD-1_M-4_MI-2_SM-1_M-3_MI-1` for a module
    /// inside that one.
    pub id: String,
    /// The module in the application program, after the ones that it is in:
    /// `MD-1_M-4` and `MD-1_M-4_SM-1_M-3`.
    pub module: String,
    /// For every repetition around the module, from the inside out, the
    /// round that made this instance. The first round is 1. For a module
    /// inside another one, those of the outer one are first, with one more
    /// that is always 1 after them.
    pub rounds: Vec<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EtsObject {
    pub reference: String,
    /// Its own name and function, where they are not those of the product.
    pub text: Option<String>,
    pub function_text: Option<String>,
    pub description: Option<String>,
    /// As with [`EtsGroupAddress::data_type`].
    pub data_type: Option<String>,
    /// The identifiers of its group addresses. The first one is sent to.
    pub links: Vec<String>,
    pub read: Option<bool>,
    pub write: Option<bool>,
    pub communication: Option<bool>,
    pub transmit: Option<bool>,
    pub update: Option<bool>,
    pub read_on_init: Option<bool>,
    /// `Low`, `High`, `Alert` or `System`.
    pub priority: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EtsIpConfig {
    pub is_fixed: bool,
    pub address: Option<[u8; 4]>,
    pub subnet_mask: Option<[u8; 4]>,
    pub default_gateway: Option<[u8; 4]>,
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsSpace {
    /// `Building`, `Floor`, `Room` and so on.
    pub kind: String,
    pub labels: EtsLabels,
    pub number: Option<String>,
    /// Such as `tag:kitchen`, or `SU-3` in older files.
    pub usage: Option<String>,
    /// The identifier of the line that new devices go on.
    pub default_line: Option<String>,
    pub devices: Vec<String>,
    pub functions: Vec<EtsFunction>,
    pub spaces: Vec<EtsSpace>,
}

/// What a space does for the people in it, such as a light.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsFunction {
    /// Its type in the Master Data, such as `FT-1`.
    pub kind: Option<String>,
    pub labels: EtsLabels,
    pub number: Option<String>,
    pub points: Vec<EtsFunctionPoint>,
}

/// A group address of a function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EtsFunctionPoint {
    pub link: String,
    pub role: Option<String>,
    pub name: Option<String>,
}

/// A group of devices by who looks after them.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsTrade {
    pub labels: EtsLabels,
    pub number: Option<String>,
    pub devices: Vec<String>,
    pub trades: Vec<EtsTrade>,
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsGroupRange {
    pub start: u16,
    pub end: u16,
    pub labels: EtsLabels,
    pub is_unfiltered: bool,
    pub ranges: Vec<EtsGroupRange>,
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsGroupAddress {
    /// Without the project and the installation: `GA-12`. Links refer to it.
    pub id: String,
    pub address: u16,
    pub labels: EtsLabels,
    /// Such as `DPST-1-1`, or `DPT-1` for a main type alone.
    pub data_type: Option<String>,
    /// `Some` where it was decided whether to secure it.
    pub is_secured: Option<bool>,
    pub key: Option<Secret>,
    pub is_central: bool,
    pub is_unfiltered: bool,
}

/// What `project.xml` says about the project as a whole.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EtsInformation {
    /// The description is always empty: a project has none.
    pub labels: EtsLabels,
    pub number: Option<String>,
    pub contract: Option<String>,
    /// When the work starts and ends, such as `2026-01-31T10:00:00Z`.
    pub start: Option<String>,
    pub end: Option<String>,
    /// `ThreeLevel`, `TwoLevel` or `Free`.
    pub group_address_style: Option<String>,
    pub tasks: Vec<EtsTask>,
    pub certificates: Vec<EtsCertificate>,
    /// As with [`EtsInstallation::not_read`].
    pub not_read: BTreeMap<String, usize>,
}

/// An entry in the list of what is to be done.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EtsTask {
    pub text: String,
    pub is_done: bool,
    /// The path of what it is about, such as a device.
    pub about: Option<String>,
}

/// The factory key of the device with a serial number, from its label.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EtsCertificate {
    pub serial: [u8; 6],
    pub key: Secret,
}

/// Why a project document could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InstallationError {
    #[error("the project document is no XML")]
    Xml(#[from] quick_xml::Error),
    #[error("the project document is no XML: {0}")]
    Attribute(#[from] quick_xml::events::attributes::AttrError),
    #[error("the project document ends too early")]
    Incomplete,
    #[error("{element}/{attribute} has the value {value:?}, which is none")]
    Value { element: String, attribute: &'static str, value: String },
}

// ================================================================================
// The document as a tree
// ================================================================================

/// An element, which loses what is read of it. What is left in the end was
/// not read.
#[derive(Debug, Default)]
struct Element {
    name: String,
    attributes: BTreeMap<String, String>,
    children: Vec<Element>,
}

impl Element {
    fn parse(source: &str) -> Result<Self, InstallationError> {
        let mut reader = Reader::from_str(source.trim_start_matches('\u{feff}'));
        // The document itself is the parent of its root.
        let mut open = vec![Self::default()];

        loop {
            match reader.read_event()? {
                Event::Start(start) => open.push(Self::new(&start)?),
                Event::Empty(start) => {
                    let element = Self::new(&start)?;
                    open.last_mut().ok_or(InstallationError::Incomplete)?.children.push(element);
                }
                Event::End(_) => {
                    let element = open.pop().ok_or(InstallationError::Incomplete)?;
                    open.last_mut().ok_or(InstallationError::Incomplete)?.children.push(element);
                }
                Event::Eof => break,
                // The values are all in attributes.
                _ => {}
            }
        }

        match (open.pop(), open.is_empty()) {
            (Some(document), true) => Ok(document),
            _ => Err(InstallationError::Incomplete),
        }
    }

    fn new(start: &BytesStart<'_>) -> Result<Self, InstallationError> {
        let name = String::from_utf8_lossy(start.local_name().as_ref()).into_owned();
        let mut attributes = BTreeMap::new();

        for attribute in start.attributes() {
            let attribute = attribute?;
            let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
            attributes.insert(key, attribute.unescape_value()?.into_owned());
        }

        Ok(Self { name, attributes, children: Vec::new() })
    }

    /// Read the children called `name`.
    fn take_all(&mut self, name: &str) -> Vec<Element> {
        let (taken, left) = std::mem::take(&mut self.children).into_iter().partition(|child| child.name == name);
        self.children = left;

        taken
    }

    /// The children called `item` in the children called `list`. What else a
    /// list has stays with it.
    fn take_list(&mut self, list: &str, item: &str) -> Vec<Element> {
        self.children.iter_mut().filter(|child| child.name == list).flat_map(|list| list.take_all(item)).collect()
    }

    /// Read a text. An empty one says nothing.
    fn take(&mut self, attribute: &str) -> Option<String> {
        self.attributes.remove(attribute).filter(|value| !value.is_empty())
    }

    fn take_secret(&mut self, attribute: &str) -> Option<Secret> {
        self.take(attribute).map(Secret)
    }

    fn take_with<T>(
        &mut self,
        attribute: &'static str,
        read: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<T>, InstallationError> {
        let Some(value) = self.take(attribute) else { return Ok(None) };

        match read(&value) {
            Some(value) => Ok(Some(value)),
            None => Err(InstallationError::Value { element: self.name.clone(), attribute, value }),
        }
    }

    fn take_number<T: std::str::FromStr>(&mut self, attribute: &'static str) -> Result<Option<T>, InstallationError> {
        self.take_with(attribute, |value| value.trim().parse().ok())
    }

    fn take_ipv4(&mut self, attribute: &'static str) -> Result<Option<[u8; 4]>, InstallationError> {
        self.take_with(attribute, |value| Some(value.trim().parse::<std::net::Ipv4Addr>().ok()?.octets()))
    }

    fn take_switch(&mut self, attribute: &'static str) -> Result<Option<bool>, InstallationError> {
        self.take_with(attribute, |value| match value {
            "true" | "1" | "Enabled" | "On" => Some(true),
            "false" | "0" | "Disabled" | "Off" => Some(false),
            _ => None,
        })
    }

    /// `None` where the decision is left to the tool.
    fn take_security(&mut self, attribute: &'static str) -> Result<Option<bool>, InstallationError> {
        let security = self.take_with(attribute, |security| match security {
            "Auto" => Some(None),
            "On" => Some(Some(true)),
            "Off" => Some(Some(false)),
            _ => None,
        })?;

        Ok(security.flatten())
    }

    fn take_labels(&mut self) -> EtsLabels {
        EtsLabels {
            name: self.take("Name"),
            description: self.take("Description"),
            comment: self.take("Comment").map(|comment| plain_text(&comment)).filter(|comment| !comment.is_empty()),
            completion: self.take_unless("CompletionStatus", "Undefined"),
        }
    }

    /// A word that says nothing where it is `default`.
    fn take_unless(&mut self, attribute: &str, default: &str) -> Option<String> {
        self.take(attribute).filter(|value| value != default)
    }

    /// The identifier of something in the same project.
    fn take_reference(&mut self, attribute: &str) -> Option<String> {
        self.take(attribute).map(|id| local_id(&id).to_owned())
    }

    /// The data type. Some versions list several, the preferred one first.
    fn take_data_type(&mut self) -> Option<String> {
        self.take("DatapointType").and_then(|types| Some(types.split(' ').next()?.to_owned()))
    }

    /// The devices that this element lists.
    fn take_devices(&mut self, not_read: &mut BTreeMap<String, usize>) -> Vec<String> {
        let mut devices = Vec::new();
        for mut device in self.take_all("DeviceInstanceRef") {
            devices.extend(device.take_reference("RefId"));
            device.count_rest(not_read);
        }

        devices
    }

    /// Count what is left in `not_read`.
    fn count_rest(&self, not_read: &mut BTreeMap<String, usize>) {
        if SILENT_ELEMENTS.contains(&self.name.as_str()) {
            return;
        }
        if !READ_ELEMENTS.contains(&self.name.as_str()) {
            *not_read.entry(self.name.clone()).or_default() += 1;
            return;
        }

        for (attribute, value) in &self.attributes {
            if !value.is_empty() && !SILENT_ATTRIBUTES.contains(&attribute.as_str()) {
                *not_read.entry(format!("{}/{attribute}", self.name)).or_default() += 1;
            }
        }
        for child in &self.children {
            child.count_rest(not_read);
        }
    }
}

/// The elements whose content is read. What is left in them is counted one
/// by one.
const READ_ELEMENTS: &[&str] = &[
    "Installation",
    "Topology",
    "Area",
    "Line",
    "Segment",
    "UnassignedDevices",
    "DeviceInstance",
    "ParameterInstanceRefs",
    "ParameterInstanceRef",
    "ComObjectInstanceRefs",
    "ComObjectInstanceRef",
    "ChannelInstances",
    "ChannelInstance",
    "Connectors",
    "Connector",
    "ModuleInstances",
    "ModuleInstance",
    "AdditionalAddresses",
    "Address",
    "IPConfig",
    "Security",
    "BusInterfaces",
    "BusInterface",
    "Buildings",
    "Locations",
    "BuildingPart",
    "Space",
    "DeviceInstanceRef",
    "Function",
    "GroupAddressRef",
    "Trades",
    "Trade",
    "GroupAddresses",
    "GroupRanges",
    "GroupRange",
    "GroupAddress",
    "ProjectInformation",
    "DeviceCertificates",
    "DeviceCertificate",
    "ToDoItems",
    "ToDoItem",
];

/// What follows from the rest: the arguments of a module and the tree of the
/// objects come out of the product with its parameters. `BusAccess` is the
/// interface a computer uses, and says nothing about the installation.
const SILENT_ELEMENTS: &[&str] = &["Arguments", "GroupObjectTree", "BusAccess"];

/// Bookkeeping: identifiers, when something was changed or loaded, and what
/// follows from the product. Whether a device is loaded is among it, since
/// what an import makes has no record of a load.
const SILENT_ATTRIBUTES: &[&str] = &[
    "ApplicationProgramLoaded",
    "ArchivedVersion",
    "ChannelId",
    "CheckSums",
    "CodePage",
    "CommunicationPartLoaded",
    "DeviceCount",
    "DeviceAuthenticationCodeHash",
    "DeviceManagementPasswordHash",
    "Guid",
    "Id",
    "IndividualAddressLoaded",
    "InstallationId",
    "IsActive",
    "IsActivityCalculated",
    "IsCommunicationObjectVisibilityCalculated",
    "LastDownload",
    "LastModified",
    "LastUsedAPDULength",
    "LastUsedPuid",
    "LoadedDeviceAuthenticationCodeHash",
    "LoadedDeviceManagementPasswordHash",
    "LoadedIPRoutingBackboneKey",
    "LoadedImage",
    "LoadedToolKey",
    "MACAddress",
    "MediumConfigLoaded",
    "ParametersLoaded",
    "PasswordHash",
    "ProjectType",
    "Puid",
    "ReadMaxAPDULength",
    "ReadMaxRoutingAPDULength",
    "SequenceNumber",
    "SequenceNumberTimestamp",
];

// ================================================================================
// Reading
// ================================================================================

/// Read the installation in a topology document (`0.xml`).
pub fn read_installations(source: &str) -> Result<Vec<EtsInstallation>, InstallationError> {
    let mut document = Element::parse(source)?;
    let mut installations = Vec::new();

    for mut root in document.take_all("KNX") {
        for mut project in root.take_all("Project") {
            for installation in project.take_list("Installations", "Installation") {
                installations.push(read_installation(installation)?);
            }
        }
    }

    Ok(installations)
}

/// Read the document that names the project (`project.xml`).
pub fn read_information(source: &str) -> Result<EtsInformation, InstallationError> {
    let mut document = Element::parse(source)?;
    let mut information = EtsInformation::default();

    for mut root in document.take_all("KNX") {
        for mut element in root.take_list("Project", "ProjectInformation") {
            information.labels = element.take_labels();
            information.number = element.take("ProjectNumber");
            information.contract = element.take("ContractNumber");
            information.start = element.take("ProjectStart");
            information.end = element.take("ProjectEnd");
            information.group_address_style = element.take("GroupAddressStyle");

            for mut task in element.take_list("ToDoItems", "ToDoItem") {
                information.tasks.push(EtsTask {
                    text: task.take("Description").unwrap_or_default(),
                    is_done: task.take("Status").is_some_and(|status| status == "Accomplished"),
                    about: task.take("ObjectPath"),
                });
                task.count_rest(&mut information.not_read);
            }

            for mut certificate in element.take_list("DeviceCertificates", "DeviceCertificate") {
                let serial = certificate.take_with("SerialNumber", read_serial)?;
                if let (Some(serial), Some(key)) = (serial, certificate.take_secret("FDSK")) {
                    information.certificates.push(EtsCertificate { serial, key });
                }
                certificate.count_rest(&mut information.not_read);
            }

            element.count_rest(&mut information.not_read);
        }
    }

    Ok(information)
}

fn read_serial(text: &str) -> Option<[u8; 6]> {
    BASE64.decode(text).ok()?.try_into().ok()
}

fn read_installation(mut element: Element) -> Result<EtsInstallation, InstallationError> {
    let mut installation = EtsInstallation {
        name: element.take("Name").unwrap_or_default(),
        number: element.take_number("InstallationId")?.unwrap_or(0),
        // All bits set is the key of a device that has none.
        bcu_key: element
            .take_with("BCUKey", |key| key.trim().parse::<i64>().ok())?
            .map(|key| key as u32)
            .filter(|key| *key != u32::MAX),
        backbone_key: element.take_secret("IPRoutingBackboneKey"),
        is_routing_secured: element.take_security("IPRoutingBackboneSecurity")?,
        multicast_address: element.take_ipv4("IPRoutingMulticastAddress")?,
        multicast_ttl: element.take_number("MulticastTTL")?.filter(|ttl| *ttl != 16),
        completion: element.take_unless("CompletionStatus", "Undefined"),
        latency_tolerance_ms: element.take_number("IPRoutingLatencyTolerance")?,
        sync_latency_fraction: element.take_number("IPSyncLatencyFraction")?,
        ..EtsInstallation::default()
    };

    let mut topology = Element { children: element.take_all("Topology"), ..Element::default() };
    for area in topology.children.iter_mut().flat_map(|topology| topology.take_all("Area")) {
        installation.areas.push(read_area(area, &mut installation.not_read)?);
    }
    for device in
        topology.take_list("Topology", "UnassignedDevices").iter_mut().flat_map(|list| list.take_all("DeviceInstance"))
    {
        installation.unassigned.push(read_device(device, &mut installation.not_read)?);
    }

    for list in ["Buildings", "Locations"] {
        for part in ["BuildingPart", "Space"] {
            for space in element.take_list(list, part) {
                installation.spaces.push(read_space(space, &mut installation.not_read)?);
            }
        }
    }

    for trade in element.take_list("Trades", "Trade") {
        installation.trades.push(read_trade(trade, &mut installation.not_read));
    }

    let mut groups = Element { children: element.take_all("GroupAddresses"), ..Element::default() };
    for range in groups.children.iter_mut().flat_map(|groups| groups.take_list("GroupRanges", "GroupRange")) {
        let range = read_range(range, &mut installation.group_addresses, &mut installation.not_read)?;
        installation.ranges.push(range);
    }

    for rest in topology.children.iter().chain(&groups.children).chain([&element]) {
        rest.count_rest(&mut installation.not_read);
    }

    Ok(installation)
}

fn read_area(mut element: Element, not_read: &mut BTreeMap<String, usize>) -> Result<EtsArea, InstallationError> {
    let mut area = EtsArea {
        number: element.take_number("Address")?.unwrap_or(0),
        labels: element.take_labels(),
        lines: Vec::new(),
    };
    for line in element.take_all("Line") {
        area.lines.push(read_line(line, not_read)?);
    }
    element.count_rest(not_read);

    Ok(area)
}

/// Before schema 21 a line has its medium and its devices itself. That is the
/// main segment here.
fn read_line(mut element: Element, not_read: &mut BTreeMap<String, usize>) -> Result<EtsLine, InstallationError> {
    let id = element.take_reference("Id").unwrap_or_default();
    let number = element.take_number("Address")?.unwrap_or(0);
    let labels = element.take_labels();

    let mut segments = Vec::new();
    for segment in element.take_all("Segment") {
        segments.push(read_segment(segment, not_read)?);
    }
    if segments.is_empty() {
        segments.push(read_segment(element, not_read)?);
    } else {
        element.count_rest(not_read);
    }
    segments.sort_by_key(|segment| segment.number);

    Ok(EtsLine { id, number, labels, segments })
}

fn read_segment(mut element: Element, not_read: &mut BTreeMap<String, usize>) -> Result<EtsSegment, InstallationError> {
    let mut segment = EtsSegment {
        number: element.take_number("Number")?.unwrap_or(0),
        labels: element.take_labels(),
        medium: element.take("MediumTypeRefId").unwrap_or_else(|| "MT-0".to_owned()),
        domain: element.take_number("DomainAddress")?,
        multicast_address: element.take_ipv4("IPRoutingMulticastAddress")?,
        devices: Vec::new(),
    };
    for device in element.take_all("DeviceInstance") {
        segment.devices.push(read_device(device, not_read)?);
    }
    element.count_rest(not_read);

    Ok(segment)
}

fn read_device(mut element: Element, not_read: &mut BTreeMap<String, usize>) -> Result<EtsDevice, InstallationError> {
    let mut device = EtsDevice {
        id: element.take_reference("Id").unwrap_or_default(),
        labels: element.take_labels(),
        address: element.take_number("Address")?,
        product: element.take("ProductRefId").unwrap_or_default(),
        hardware2program: element.take("Hardware2ProgramRefId").unwrap_or_default(),
        serial: element.take_with("SerialNumber", read_serial)?,
        is_rf_retransmitter: element.take_switch("IsRFRetransmitter")?.unwrap_or(false),
        installation_hints: element.take("InstallationHints").map(|hints| plain_text(&hints)),
        is_broken: element.take_switch("Broken")?.unwrap_or(false),
        ..EtsDevice::default()
    };

    for mut parameter in element.take_list("ParameterInstanceRefs", "ParameterInstanceRef") {
        // An empty text is a value here, and none at all is not.
        if let Some(value) = parameter.attributes.remove("Value") {
            let reference = parameter.take("RefId").unwrap_or_default();
            device.parameters.push(EtsParameter { reference, value });
        }
        parameter.count_rest(not_read);
    }

    for mut module in element.take_list("ModuleInstances", "ModuleInstance") {
        // `RefId` is no help for a module inside another one: it has the
        // outer one there.
        module.take("RefId");
        let id = module.take("Id").unwrap_or_default();
        let is_module = |part: &&str| !part.starts_with("MI-");

        device.modules.push(EtsModule {
            module: id.split('_').filter(is_module).collect::<Vec<_>>().join("_"),
            id,
            rounds: module.take_with("RepeatIndex", read_rounds)?.unwrap_or_default(),
        });
        module.count_rest(not_read);
    }

    for object in element.take_list("ComObjectInstanceRefs", "ComObjectInstanceRef") {
        device.objects.push(read_object(object, not_read)?);
    }

    for mut address in element.take_list("AdditionalAddresses", "Address") {
        if let Some(number) = address.take_number("Address")? {
            device.additional_addresses.push(EtsAdditionalAddress { number, labels: address.take_labels() });
        }
        address.count_rest(not_read);
    }

    for mut ip in element.take_all("IPConfig") {
        let assignment = ip.take("Assign");
        device.ip = Some(EtsIpConfig {
            is_fixed: assignment.is_some_and(|assignment| assignment == "Fixed"),
            address: ip.take_ipv4("IPAddress")?,
            subnet_mask: ip.take_ipv4("SubnetMask")?,
            default_gateway: ip.take_ipv4("DefaultGateway")?,
        });
        ip.count_rest(not_read);
    }

    for mut security in element.take_all("Security") {
        device.tool_key = security.take_secret("ToolKey");
        device.authentication_code = security.take_secret("DeviceAuthenticationCode");
        device.management_password = security.take_secret("DeviceManagementPassword");
        security.count_rest(not_read);
    }

    for (index, mut interface) in element.take_list("BusInterfaces", "BusInterface").into_iter().enumerate() {
        // Where it is off there is no password, and that is all it says.
        interface.take_switch("IsSecureEnabled")?;

        // The identifier ends in the number: `BI-2`. A list without one is
        // taken as complete.
        let number = interface.take("RefId").and_then(|id| id.rsplit_once("_BI-")?.1.parse().ok());
        let number = number.or_else(|| u8::try_from(index + 1).ok()).unwrap_or(0);
        let mut read = EtsInterface {
            number,
            labels: interface.take_labels(),
            links: Vec::new(),
            password: interface.take_secret("Password"),
        };
        for mut link in interface.take_list("Connectors", "Connector") {
            read.links.extend(link.take_reference("GroupAddressRefId"));
            link.count_rest(not_read);
        }
        device.interfaces.push(read);
        interface.count_rest(not_read);
    }

    element.count_rest(not_read);

    Ok(device)
}

fn read_object(mut element: Element, not_read: &mut BTreeMap<String, usize>) -> Result<EtsObject, InstallationError> {
    // Newer files have the links in one attribute, older ones in elements.
    let mut links: Vec<String> = element
        .take("Links")
        .map(|links| links.split_ascii_whitespace().map(|link| local_id(link).to_owned()).collect())
        .unwrap_or_default();
    for role in ["Send", "Receive"] {
        for mut link in element.take_list("Connectors", role) {
            links.extend(link.take_reference("GroupAddressRefId"));
        }
    }

    let object = EtsObject {
        reference: element.take("RefId").unwrap_or_default(),
        text: element.take("Text"),
        function_text: element.take("FunctionText"),
        description: element.take("Description"),
        data_type: element.take_data_type(),
        links,
        read: element.take_switch("ReadFlag")?,
        write: element.take_switch("WriteFlag")?,
        communication: element.take_switch("CommunicationFlag")?,
        transmit: element.take_switch("TransmitFlag")?,
        update: element.take_switch("UpdateFlag")?,
        read_on_init: element.take_switch("ReadOnInitFlag")?,
        priority: element.take("Priority"),
    };
    element.count_rest(not_read);

    Ok(object)
}

fn read_space(mut element: Element, not_read: &mut BTreeMap<String, usize>) -> Result<EtsSpace, InstallationError> {
    let mut space = EtsSpace {
        kind: element.take("Type").unwrap_or_default(),
        labels: element.take_labels(),
        number: element.take("Number"),
        usage: element.take("Usage"),
        default_line: element.take_reference("DefaultLine"),
        devices: element.take_devices(not_read),
        ..Default::default()
    };

    for function in element.take_all("Function") {
        space.functions.push(read_function(function, not_read));
    }
    for part in ["BuildingPart", "Space"] {
        for inner in element.take_all(part) {
            space.spaces.push(read_space(inner, not_read)?);
        }
    }
    element.count_rest(not_read);

    Ok(space)
}

fn read_function(mut element: Element, not_read: &mut BTreeMap<String, usize>) -> EtsFunction {
    let mut function = EtsFunction {
        kind: element.take("Type"),
        labels: element.take_labels(),
        number: element.take("Number"),
        points: Vec::new(),
    };
    for mut point in element.take_all("GroupAddressRef") {
        if let Some(link) = point.take_reference("RefId") {
            function.points.push(EtsFunctionPoint { link, role: point.take("Role"), name: point.take("Name") });
        }
        point.count_rest(not_read);
    }
    element.count_rest(not_read);

    function
}

fn read_trade(mut element: Element, not_read: &mut BTreeMap<String, usize>) -> EtsTrade {
    let trade = EtsTrade {
        labels: element.take_labels(),
        number: element.take("Number"),
        devices: element.take_devices(not_read),
        trades: element.take_all("Trade").into_iter().map(|trade| read_trade(trade, not_read)).collect(),
    };
    element.count_rest(not_read);

    trade
}

fn read_range(
    mut element: Element,
    addresses: &mut Vec<EtsGroupAddress>,
    not_read: &mut BTreeMap<String, usize>,
) -> Result<EtsGroupRange, InstallationError> {
    let mut range = EtsGroupRange {
        start: element.take_number("RangeStart")?.unwrap_or(0),
        end: element.take_number("RangeEnd")?.unwrap_or(0),
        labels: element.take_labels(),
        is_unfiltered: element.take_switch("Unfiltered")?.unwrap_or(false),
        ranges: Vec::new(),
    };

    for inner in element.take_all("GroupRange") {
        range.ranges.push(read_range(inner, addresses, not_read)?);
    }
    for mut address in element.take_all("GroupAddress") {
        addresses.push(EtsGroupAddress {
            id: address.take_reference("Id").unwrap_or_default(),
            address: address.take_number("Address")?.unwrap_or(0),
            labels: address.take_labels(),
            data_type: address.take_data_type(),
            is_secured: address.take_security("Security")?,
            key: address.take_secret("Key"),
            is_central: address.take_switch("Central")?.unwrap_or(false),
            is_unfiltered: address.take_switch("Unfiltered")?.unwrap_or(false),
        });
        address.count_rest(not_read);
    }
    element.count_rest(not_read);

    Ok(range)
}

/// An identifier without the project and the installation ahead of it:
/// `GA-12` of `P-0193-0_GA-12`.
fn local_id(id: &str) -> &str {
    match id.split_once('_') {
        Some((project, local)) if project.starts_with("P-") => local,
        _ => id,
    }
}

/// The rounds in `9934x2 9935x1`, which is `[2]`.
///
/// There is an entry for each repetition around a module and one more, which is
/// always in its first round: the program as a whole. A module that nothing
/// repeats has that one alone. The number ahead of the `x` counts elements of
/// the program and is no identifier.
// TODO: no project known here has a repetition in another one. That their
// entries go from the inside out follows from the program being the last.
fn read_rounds(text: &str) -> Option<Vec<u32>> {
    let mut rounds: Vec<u32> =
        text.split_ascii_whitespace().map(|repeat| repeat.split_once('x')?.1.parse().ok()).collect::<Option<_>>()?;
    rounds.pop();

    Some(rounds)
}

/// The text of a comment, which is RTF where it was typed with formatting.
fn plain_text(comment: &str) -> String {
    if !comment.trim_start().starts_with("{\\rtf") {
        return comment.trim().to_owned();
    }

    rtf_text(comment).trim().to_owned()
}

/// The text in an RTF document. Formatting is dropped, and so are the groups
/// that hold none: tables of fonts and colours, and pictures.
fn rtf_text(document: &str) -> String {
    let mut text = String::new();
    // For every open group, whether it is skipped.
    let mut skipped = vec![false];
    // How many characters after a `\u` stand in for it and are left out.
    let mut stand_ins = 0;
    let mut rest = document.chars().peekable();

    while let Some(character) = rest.next() {
        let is_skipped = skipped.last().copied().unwrap_or(false);

        match character {
            '{' => skipped.push(is_skipped),
            '}' => {
                skipped.pop();
            }
            '\r' | '\n' => {}
            '\\' => match rest.next() {
                Some('\'') => {
                    let digits: String = rest.by_ref().take(2).collect();
                    if stand_ins > 0 {
                        stand_ins -= 1;
                    } else if !is_skipped && let Ok(byte) = u8::from_str_radix(&digits, 16) {
                        text.push(windows_1252(byte));
                    }
                }
                // A destination that may be unknown to the reader.
                Some('*') => {
                    if let Some(skip) = skipped.last_mut() {
                        *skip = true;
                    }
                }
                Some(first) if first.is_ascii_alphabetic() => {
                    let mut word = String::from(first);
                    while let Some(next) = rest.next_if(char::is_ascii_alphabetic) {
                        word.push(next);
                    }
                    let mut number = String::new();
                    while let Some(next) =
                        rest.next_if(|next| next.is_ascii_digit() || (*next == '-' && number.is_empty()))
                    {
                        number.push(next);
                    }
                    // A space ends the word and is not text.
                    rest.next_if_eq(&' ');

                    match word.as_str() {
                        "fonttbl" | "colortbl" | "stylesheet" | "info" | "pict" => {
                            if let Some(skip) = skipped.last_mut() {
                                *skip = true;
                            }
                        }
                        "par" | "line" if !is_skipped => text.push('\n'),
                        "tab" if !is_skipped => text.push('\t'),
                        "u" if !is_skipped => {
                            let unit = number.parse::<i32>().unwrap_or(0) as u16;
                            text.extend(char::from_u32(u32::from(unit)));
                            stand_ins = 1;
                        }
                        _ => {}
                    }
                }
                Some(symbol @ ('\\' | '{' | '}')) if !is_skipped => text.push(symbol),
                Some('~') if !is_skipped => text.push(' '),
                _ => {}
            },
            _ if is_skipped => {}
            _ if stand_ins > 0 => stand_ins -= 1,
            _ => text.push(character),
        }
    }

    text
}

/// The character of an octet above ASCII, in the code page of Western Europe.
/// It differs from Unicode from 0x80 to 0x9F.
fn windows_1252(byte: u8) -> char {
    const DIFFERENT: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘',
        '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
    ];

    match byte {
        0x80..=0x9f => DIFFERENT[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(installation: &str) -> EtsInstallation {
        let source = format!(
            "\u{feff}<?xml version=\"1.0\"?><KNX xmlns=\"http://knx.org/xml/project/23\"><Project Id=\"P-0001\"><Installations>{installation}</Installations></Project></KNX>"
        );

        read_installations(&source).expect("the document can be read").remove(0)
    }

    #[test]
    fn a_project_is_read_with_its_segments_modules_and_links() {
        let installation = read(
            r#"<Installation Name="House" BCUKey="4294967295" IPRoutingBackboneKey="" IPRoutingLatencyTolerance="400" IPSyncLatencyFraction="0.5">
  <Topology><Area Id="P-0001-0_A-1" Address="1" Name="Ground"><Line Id="P-0001-0_L-1" Address="2" Name="Living">
    <Segment Id="P-0001-0_S-1" Number="0" MediumTypeRefId="MT-0" Puid="5">
      <DeviceInstance Id="P-0001-0_DI-7" Address="10" Name="Push button" Comment="" ProductRefId="M-00FA_H-1-1_P-1" Hardware2ProgramRefId="M-00FA_H-1-1_HP-1" SerialNumber="APoAAAAB" LastModified="2026-01-01T00:00:00Z">
        <ParameterInstanceRefs><ParameterInstanceRef RefId="M-00FA_A-1_P-1_R-1" Value="" /></ParameterInstanceRefs>
        <ComObjectInstanceRefs>
          <ComObjectInstanceRef RefId="O-1_R-2" Links="GA-2 GA-1" ReadFlag="Disabled" Priority="Alert" ChannelId="CH-1" />
          <ComObjectInstanceRef RefId="MD-1_M-4_MI-2_O-1_R-1" Text="Own text" />
        </ComObjectInstanceRefs>
        <ModuleInstances><ModuleInstance Id="MD-1_M-4_MI-2" RefId="MD-1_M-4" RepeatIndex="9934x2 9935x1"><Arguments><Argument RefId="MD-1_A-1" Value="1" /></Arguments></ModuleInstance></ModuleInstances>
        <AdditionalAddresses><Address Address="101" Name="" /></AdditionalAddresses>
        <BusInterfaces><BusInterface RefId="M-00FA_A-1_BI-2" Name="Tablet" Password="secret"><Connectors><Connector GroupAddressRefId="P-0001-0_GA-2" /></Connectors></BusInterface></BusInterfaces>
        <ChannelInstances><ChannelInstance Id="CI-1" RefId="CH-1" IsActive="true" /><ChannelInstance Id="CI-2" RefId="CH-2" Name="Left" /></ChannelInstances>
        <IPConfig IPAddress="192.0.2.7" MACAddress="00:00:5E:00:53:01" />
        <Security ToolKey="AAECAwQFBgcICQoLDA0ODw==" />
      </DeviceInstance>
    </Segment></Line></Area></Topology>
  <Locations><Space Type="Building" Id="P-0001-0_BP-1" Name="House" Usage="SU-1" DefaultLine="P-0001-0_L-1" CompletionStatus="Tested"><Space Type="Room" Name="Kitchen" Number="1.2"><DeviceInstanceRef RefId="P-0001-0_DI-7" /><Function Id="P-0001-0_F-1" Type="FT-1" Name="Light"><GroupAddressRef RefId="P-0001-0_GA-1" Role="SwitchOnOff" Name="On" /></Function></Space></Space></Locations>
  <Trades><Trade Name="Electric" Number="4"><Trade Name="Light"><DeviceInstanceRef RefId="P-0001-0_DI-7" /></Trade></Trade></Trades>
  <GroupAddresses><GroupRanges><GroupRange RangeStart="2048" RangeEnd="4095" Name="Lights"><GroupRange RangeStart="2048" RangeEnd="2303" Name="Switching">
    <GroupAddress Id="P-0001-0_GA-1" Address="2049" Name="Kitchen" DatapointType="DPST-1-1" Security="Off" />
    <GroupAddress Id="P-0001-0_GA-2" Address="2050" Name="Hall" Key="AAECAwQFBgcICQoLDA0ODw==" Central="true" />
  </GroupRange></GroupRange></GroupRanges></GroupAddresses>
</Installation>"#,
        );

        assert_eq!(installation.bcu_key, None);
        assert_eq!(installation.backbone_key, None);
        assert_eq!((installation.latency_tolerance_ms, installation.sync_latency_fraction), (Some(400), Some(0.5)));

        let line = &installation.areas[0].lines[0];
        let device = &line.segments[0].devices[0];
        assert_eq!((line.number, device.address, device.id.as_str()), (2, Some(10), "DI-7"));
        assert_eq!(device.serial, Some([0, 0xfa, 0, 0, 0, 1]));
        assert_eq!(device.labels.comment, None);
        assert_eq!(device.parameters[0].value, "");
        assert_eq!(device.objects[0].links, ["GA-2", "GA-1"]);
        assert_eq!((device.objects[0].read, device.objects[0].priority.as_deref()), (Some(false), Some("Alert")));
        assert_eq!(device.modules[0].rounds, [2]);
        assert_eq!(device.objects[1].text.as_deref(), Some("Own text"));
        assert_eq!(device.additional_addresses[0].number, 101);
        let [tunnel] = &device.interfaces[..] else { panic!("there is one") };
        assert_eq!((tunnel.number, tunnel.labels.name.as_deref()), (2, Some("Tablet")));
        assert_eq!((&tunnel.links[..], tunnel.password.is_some()), (&["GA-2".to_owned()][..], true));
        assert!(!device.ip.as_ref().expect("it is read").is_fixed);
        assert_eq!(device.tool_key.as_ref().and_then(Secret::key16).map(|key| key[15]), Some(15));
        assert_eq!(format!("{:?}", device.tool_key), "Some(Secret(..))");

        let house = &installation.spaces[0];
        assert_eq!((house.usage.as_deref(), house.labels.completion.as_deref()), (Some("SU-1"), Some("Tested")));
        assert_eq!(house.default_line.as_deref(), Some(line.id.as_str()));
        let kitchen = &house.spaces[0];
        assert_eq!((kitchen.number.as_deref(), &kitchen.devices[..]), (Some("1.2"), &["DI-7".to_owned()][..]));
        let light = &kitchen.functions[0];
        assert_eq!((light.kind.as_deref(), light.points[0].link.as_str()), (Some("FT-1"), "GA-1"));
        assert_eq!(light.points[0].role.as_deref(), Some("SwitchOnOff"));
        let electric = &installation.trades[0];
        assert_eq!(
            (electric.number.as_deref(), &electric.trades[0].devices[..]),
            (Some("4"), &["DI-7".to_owned()][..])
        );
        assert_eq!(installation.ranges[0].ranges[0].labels.name.as_deref(), Some("Switching"));
        let [kitchen, hall] = &installation.group_addresses[..] else { panic!("there are two") };
        assert_eq!((kitchen.is_secured, kitchen.data_type.as_deref()), (Some(false), Some("DPST-1-1")));
        assert_eq!((hall.is_secured, hall.is_central), (None, true));

        // What an import can take no notice of is all that is left.
        let not_read = [("ChannelInstance/Name".to_owned(), 1), ("ChannelInstance/RefId".to_owned(), 2)];
        assert_eq!(installation.not_read, BTreeMap::from(not_read));
    }

    #[test]
    fn older_files_have_devices_on_the_line_and_links_as_elements() {
        let installation = read(
            r#"<Installation Name=""><Topology><Area Address="1" Name="Area"><Line Address="1" Name="Line" MediumTypeRefId="MT-2" DomainAddress="1099511627777">
  <DeviceInstance Id="P-0001-0_DI-1" Address="3"><ComObjectInstanceRefs><ComObjectInstanceRef RefId="M-00FA_A-1_O-1_R-1" IsActive="true">
    <Connectors><Receive GroupAddressRefId="P-0001-0_GA-1" /><Send GroupAddressRefId="P-0001-0_GA-2" /></Connectors></ComObjectInstanceRef></ComObjectInstanceRefs></DeviceInstance>
</Line></Area><UnassignedDevices><DeviceInstance Id="P-0001-0_DI-2" /></UnassignedDevices></Topology>
<Buildings><BuildingPart Type="Building" Name="Shed" /></Buildings></Installation>"#,
        );

        let segment = &installation.areas[0].lines[0].segments[0];
        assert_eq!((segment.number, segment.medium.as_str(), segment.domain), (0, "MT-2", Some(1_099_511_627_777)));
        assert_eq!(segment.devices[0].objects[0].links, ["GA-2", "GA-1"]);
        assert_eq!(installation.unassigned[0].id, "DI-2");
        assert_eq!(installation.spaces[0].kind, "Building");
        assert_eq!(installation.not_read, BTreeMap::new());
    }

    #[test]
    fn the_project_has_information_and_the_certificates_of_its_devices() {
        let information = read_information(
            r#"<KNX><Project Id="P-0001"><ProjectInformation Name="House" GroupAddressStyle="Free" ProjectNumber="7" ProjectStart="2026-01-31T10:00:00Z" Guid="0">
  <ToDoItems><ToDoItem Description="Paint" ObjectPath="1.1" Status="Accomplished" /></ToDoItems>
  <DeviceCertificates><DeviceCertificate SerialNumber="APoAAAAB" FDSK="AAECAwQFBgcICQoLDA0ODw==" /></DeviceCertificates>
  <ProjectTraces><ProjectTrace Comment="Moved in" /></ProjectTraces>
</ProjectInformation></Project></KNX>"#,
        )
        .expect("the document can be read");

        assert_eq!(information.labels.name.as_deref(), Some("House"));
        assert_eq!(
            (information.number.as_deref(), information.group_address_style.as_deref()),
            (Some("7"), Some("Free"))
        );
        assert_eq!(information.start.as_deref(), Some("2026-01-31T10:00:00Z"));
        assert_eq!(information.tasks, [EtsTask { text: "Paint".into(), is_done: true, about: Some("1.1".into()) }]);
        assert_eq!(information.certificates[0].serial, [0, 0xfa, 0, 0, 0, 1]);
        assert_eq!(information.certificates[0].key.key16().map(|key| key[15]), Some(15));
        let not_read = [("ProjectTraces".to_owned(), 1)];
        assert_eq!(information.not_read, BTreeMap::from(not_read));
    }

    #[test]
    fn a_document_that_is_cut_off_or_has_a_wrong_value_is_refused() {
        assert!(read_installations("<KNX><Project>").is_err());
        assert!(matches!(
            read_installations(
                "<KNX><Project><Installations><Installation><Topology><Area Address=\"one\"/></Topology></Installation></Installations></Project></KNX>"
            ),
            Err(InstallationError::Value { attribute: "Address", .. })
        ));
    }

    #[test]
    fn a_comment_loses_its_formatting() {
        let rtf = r"{\rtf1\ansi\ansicpg1252{\fonttbl{\f0 Segoe UI;}}{\colortbl ;\red0;}{\*\generator Riched20;}\pard\f0 K\'fcche\par Licht \u8364? \{1\}\par }";

        assert_eq!(plain_text(rtf), "Küche\nLicht € {1}");
        assert_eq!(plain_text(" as typed "), "as typed");
    }
}
