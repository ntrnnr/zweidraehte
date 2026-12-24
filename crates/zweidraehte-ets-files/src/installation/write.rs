//! The documents of a project, as the reader beside this reads them.
//!
//! They are of schema version 23, the first one that can say all of it: a line
//! with segments, tunnels with the group addresses that are used through them,
//! and links as an attribute of their object.
//!
//! ETS identifies what is in a project twice, by an identifier for each kind of
//! thing and by a number over all of them, the `Puid`. Both are given out here.
//! Only lines, devices and group addresses keep the identifier they come with,
//! because others refer to it.

use std::net::Ipv4Addr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::DateTime;

use super::{
    EtsDevice, EtsFunction, EtsGroupAddress, EtsGroupRange, EtsInformation, EtsInstallation, EtsLabels, EtsLine,
    EtsModule, EtsObject, EtsProgramming, EtsRest, EtsSegment, EtsSpace, EtsTrade, Secret,
};
use crate::element::Element;
use crate::schema::KnxSchemaVersion;

/// Why an installation cannot be written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WriteError {
    /// The document has the group addresses inside of their ranges.
    #[error("the group address {0} is not in any range")]
    NoRange(u16),
}

/// The topology document (`0.xml`) of the project `project`, which is an
/// identifier such as `P-0193`, and the highest `Puid` that is given out in it.
///
/// [`EtsInstallation::not_read`] is not written: it only says that there was
/// something.
pub fn write_installation(project: &str, installation: &EtsInstallation) -> Result<(String, u32), WriteError> {
    let mut writer = Writer {
        prefix: format!("{project}-{}", installation.number),
        ids: 0,
        addresses: installation.group_addresses.iter().collect(),
    };
    let element = writer.installation(installation);

    if let Some(address) = writer.addresses.first() {
        return Err(WriteError::NoRange(address.address));
    }

    let project = Element::named("Project").with("Id", project).child(Element::named("Installations").child(element));

    Ok((document(project), writer.ids))
}

/// The document that names the project (`project.xml`). `last_puid` is what
/// [`write_installation`] returned.
pub fn write_information(project: &str, information: &EtsInformation, last_puid: u32) -> String {
    let EtsRest(mut root) = information.rest.clone();
    root.name = "Project".to_owned();

    let position = root.children.iter().position(|child| child.name == "ProjectInformation");
    let mut element =
        position.map_or_else(|| Element::named("ProjectInformation"), |position| root.children.remove(position));

    let tasks = information.tasks.iter().map(|task| {
        Element::named("ToDoItem")
            .with("Description", &task.text)
            .maybe("ObjectPath", task.about.as_ref())
            .with("Status", if task.is_done { "Accomplished" } else { "Open" })
    });
    let certificates = information.certificates.iter().map(|certificate| {
        Element::named("DeviceCertificate")
            .with("SerialNumber", BASE64.encode(certificate.serial))
            .with("FDSK", certificate.key.expose())
    });
    element = element
        .labels(&information.labels, true)
        .maybe("ProjectNumber", information.number.as_ref())
        .maybe("ContractNumber", information.contract.as_ref())
        .maybe("ProjectStart", information.start.as_ref())
        .maybe("ProjectEnd", information.end.as_ref())
        .with("GroupAddressStyle", information.group_address_style.as_deref().unwrap_or("ThreeLevel"))
        .maybe("Guid", information.guid.as_ref())
        .with("LastUsedPuid", last_puid)
        .list("ToDoItems", tasks)
        .list("DeviceCertificates", certificates);

    // The schema has them in this order, and those that are not named here
    // ahead of them.
    const ORDER: [&str; 4] = ["HistoryEntries", "ToDoItems", "ProjectTraces", "DeviceCertificates"];
    element.children.sort_by_key(|child| ORDER.iter().position(|name| *name == child.name));

    root.attributes.insert("Id".to_owned(), project.to_owned());
    root.children.insert(0, element);

    document(root)
}

fn document(project: Element) -> String {
    let version = KnxSchemaVersion::V23;
    let root = Element::named("KNX")
        .with("xmlns", version.namespace_url())
        .with("CreatedBy", "zweidraehte")
        .with("ToolVersion", version.tool_version())
        .child(project);

    Element::default().child(root).to_document()
}

struct Writer<'s> {
    /// What every identifier starts with: the project and the installation.
    prefix: String,
    /// The last `Puid`. It numbers the identifiers that nothing refers to, too.
    ids: u32,
    /// The group addresses that are in no range yet.
    addresses: Vec<&'s EtsGroupAddress>,
}

impl Writer<'_> {
    fn id(&self, local: &str) -> String {
        format!("{}_{local}", self.prefix)
    }

    /// An element with an identifier of its own, which starts with `kind`.
    fn numbered(&mut self, name: &str, kind: &str) -> Element {
        self.ids += 1;

        Element::named(name).with("Id", self.id(&format!("{kind}-{}", self.ids))).with("Puid", self.ids)
    }

    /// An element that others know as `local`.
    fn known(&mut self, name: &str, local: &str) -> Element {
        self.ids += 1;

        Element::named(name).with("Id", self.id(local)).with("Puid", self.ids)
    }

    fn device_references(&self, devices: &[String]) -> Vec<Element> {
        devices.iter().map(|device| Element::named("DeviceInstanceRef").with("RefId", self.id(device))).collect()
    }

    fn installation(&mut self, source: &EtsInstallation) -> Element {
        let mut topology = Element::named("Topology");
        for area in &source.areas {
            let element = self.numbered("Area", "A").with("Address", area.number).labels(&area.labels, true);
            let lines = area.lines.iter().map(|line| self.line(line));

            topology.children.push(element.children(lines));
        }
        let unassigned: Vec<_> = source.unassigned.iter().map(|device| self.device(device)).collect();
        let topology = topology.list("UnassignedDevices", unassigned);

        let spaces: Vec<_> = source.spaces.iter().map(|space| self.space(space)).collect();
        let ranges: Vec<_> = source.ranges.iter().map(|range| self.range(range)).collect();
        let trades: Vec<_> = source.trades.iter().map(|trade| self.trade(trade)).collect();

        Element::named("Installation")
            .with("Name", &source.name)
            .maybe("InstallationId", (source.number != 0).then_some(source.number))
            .maybe("BCUKey", source.bcu_key)
            .maybe("IPRoutingMulticastAddress", source.multicast_address.map(Ipv4Addr::from))
            .maybe("MulticastTTL", source.multicast_ttl)
            .secret("IPRoutingBackboneKey", source.backbone_key.as_ref())
            .maybe("IPRoutingBackboneSecurity", source.is_routing_secured.map(security))
            .maybe("IPRoutingLatencyTolerance", source.latency_tolerance_ms)
            .maybe("IPSyncLatencyFraction", source.sync_latency_fraction)
            .maybe("CompletionStatus", source.completion.as_ref())
            .child(topology)
            .child(Element::named("Locations").children(spaces))
            .child(Element::named("GroupAddresses").child(Element::named("GroupRanges").children(ranges)))
            .list("Trades", trades)
    }

    // ================================================================================
    // Topology
    // ================================================================================

    fn line(&mut self, source: &EtsLine) -> Element {
        let element = self.known("Line", &source.id).with("Address", source.number).labels(&source.labels, true);
        let segments = source.segments.iter().map(|segment| self.segment(segment));

        element.children(segments)
    }

    fn segment(&mut self, source: &EtsSegment) -> Element {
        let element = self
            .numbered("Segment", "S")
            .with("Number", source.number)
            .labels(&source.labels, false)
            .with("MediumTypeRefId", &source.medium)
            .maybe("DomainAddress", source.domain)
            .maybe("IPRoutingMulticastAddress", source.multicast_address.map(Ipv4Addr::from));
        let mut children: Vec<_> = source.devices.iter().map(|device| self.device(device)).collect();
        children.extend(source.connection.as_ref().map(|connection| {
            Element::named("BusAccess")
                .with("Name", &connection.name)
                .maybe("Edi", connection.edi.as_ref())
                .with("Parameter", connection.parameter.expose())
        }));

        element.children(children)
    }

    fn device(&mut self, source: &EtsDevice) -> Element {
        let element = self
            .known("DeviceInstance", &source.id)
            .labels(&source.labels, false)
            .maybe("Address", source.address)
            .with("ProductRefId", &source.product)
            .with("Hardware2ProgramRefId", &source.hardware2program)
            .maybe("SerialNumber", source.serial.map(|serial| BASE64.encode(serial)))
            .maybe("InstallationHints", source.installation_hints.as_ref())
            .maybe("Broken", source.is_broken.then_some(true))
            .maybe("IsRFRetransmitter", source.is_rf_retransmitter.then_some(true));
        let element = programming(element, &source.programming);

        let parameters = source.parameters.iter().map(|parameter| {
            Element::named("ParameterInstanceRef").with("RefId", &parameter.reference).with("Value", &parameter.value)
        });
        let addresses = source
            .additional_addresses
            .iter()
            .map(|address| Element::named("Address").with("Address", address.number).labels(&address.labels, false));
        let interfaces = source.interfaces.iter().map(|interface| {
            let links =
                interface.links.iter().map(|link| Element::named("Connector").with("GroupAddressRefId", self.id(link)));

            Element::named("BusInterface")
                .with("RefId", &interface.reference)
                .labels(&interface.labels, false)
                .password("Password", interface.password.as_ref())
                .list("Connectors", links)
        });

        let security = Element::named("Security")
            .password("DeviceAuthenticationCode", source.authentication_code.as_ref())
            .password("DeviceManagementPassword", source.management_password.as_ref())
            .secret("ToolKey", source.tool_key.as_ref())
            .secret("LoadedToolKey", source.loaded_tool_key.as_ref())
            .maybe("SequenceNumber", source.sequence_number);
        // A device that was loaded with its tool key got its passwords with it.
        let are_loaded = source.are_passwords_loaded || source.loaded_tool_key.is_some();
        let loaded = |password: &Option<Secret>| {
            password.as_ref().and_then(|password| password.derived.clone()).filter(|_| are_loaded)
        };
        let security = security
            .maybe("LoadedDeviceAuthenticationCodeHash", loaded(&source.authentication_code))
            .maybe("LoadedDeviceManagementPasswordHash", loaded(&source.management_password));
        let (observed, rest): (Vec<_>, Vec<_>) =
            source.rest.0.children.iter().cloned().partition(|child| child.name == "IPConfig");
        let ip = source.ip.as_ref().map(|ip| {
            Element::named("IPConfig")
                .with("Assign", if ip.is_fixed { "Fixed" } else { "Auto" })
                .maybe("IPAddress", ip.address.map(Ipv4Addr::from))
                .maybe("SubnetMask", ip.subnet_mask.map(Ipv4Addr::from))
                .maybe("DefaultGateway", ip.default_gateway.map(Ipv4Addr::from))
        });
        // What is set goes before what was observed.
        let ip = ip.into_iter().chain(observed).reduce(|mut ip, observed| {
            ip.merge(observed);
            ip
        });

        element
            .list("ParameterInstanceRefs", parameters)
            .list("ComObjectInstanceRefs", source.objects.iter().map(object))
            .list("ModuleInstances", source.modules.iter().map(module))
            .list("AdditionalAddresses", addresses)
            .children(rest)
            .children(ip)
            .children((!security.attributes.is_empty()).then_some(security))
            .list("BusInterfaces", interfaces)
    }

    // ================================================================================
    // Building and trades
    // ================================================================================

    fn space(&mut self, source: &EtsSpace) -> Element {
        let element = self
            .numbered("Space", "BP")
            .with("Type", &source.kind)
            .labels(&source.labels, true)
            .maybe("Number", source.number.as_ref())
            .maybe("Usage", source.usage.as_ref())
            .maybe("DefaultLine", source.default_line.as_ref().map(|line| self.id(line)));
        let spaces: Vec<_> = source.spaces.iter().map(|space| self.space(space)).collect();
        let functions: Vec<_> = source.functions.iter().map(|function| self.function(function)).collect();

        element.children(spaces).children(self.device_references(&source.devices)).children(functions)
    }

    fn function(&mut self, source: &EtsFunction) -> Element {
        let element = self
            .numbered("Function", "F")
            .labels(&source.labels, true)
            .maybe("Type", source.kind.as_ref())
            .maybe("Number", source.number.as_ref());
        let points = source.points.iter().map(|point| {
            self.numbered("GroupAddressRef", "GF")
                .with("Name", point.name.as_deref().unwrap_or_default())
                .maybe("Role", point.role.as_ref())
                .with("RefId", self.id(&point.link))
        });

        element.children(points)
    }

    fn trade(&mut self, source: &EtsTrade) -> Element {
        let element = self.numbered("Trade", "T").labels(&source.labels, true).maybe("Number", source.number.as_ref());
        let trades: Vec<_> = source.trades.iter().map(|trade| self.trade(trade)).collect();

        element.children(trades).children(self.device_references(&source.devices))
    }

    // ================================================================================
    // Group addresses
    // ================================================================================

    fn range(&mut self, source: &EtsGroupRange) -> Element {
        let element = self
            .numbered("GroupRange", "GR")
            .with("RangeStart", source.start)
            .with("RangeEnd", source.end)
            .labels(&source.labels, true)
            .maybe("Unfiltered", source.is_unfiltered.then_some(true));

        // The ranges inside take theirs first, which leaves those that are in
        // none of them.
        let ranges: Vec<_> = source.ranges.iter().map(|range| self.range(range)).collect();
        let (inside, others) = std::mem::take(&mut self.addresses)
            .into_iter()
            .partition(|address| (source.start..=source.end).contains(&address.address));
        self.addresses = others;
        let inside: Vec<_> = inside;

        element.children(ranges).children(inside.into_iter().map(|address| self.address(address)))
    }

    fn address(&mut self, source: &EtsGroupAddress) -> Element {
        self.known("GroupAddress", &source.id)
            .with("Address", source.address)
            .labels(&source.labels, true)
            .maybe("DatapointType", source.data_type.as_ref())
            .maybe("Security", source.is_secured.map(security))
            .secret("Key", source.key.as_ref())
            .maybe("Central", source.is_central.then_some(true))
            .maybe("Unfiltered", source.is_unfiltered.then_some(true))
    }
}

/// Add what the device holds. A part that it does not hold is not mentioned.
fn programming(element: Element, source: &EtsProgramming) -> Element {
    let time = source.last_download.and_then(|seconds| DateTime::from_timestamp(seconds, 0));

    element
        .maybe("IndividualAddressLoaded", source.individual_address.then_some(true))
        .maybe("ApplicationProgramLoaded", source.application_program.then_some(true))
        .maybe("ParametersLoaded", source.parameters.then_some(true))
        .maybe("CommunicationPartLoaded", source.group_communication.then_some(true))
        .maybe("MediumConfigLoaded", source.medium_configuration.then_some(true))
        .maybe("LastDownload", time.map(|time| time.format("%Y-%m-%dT%H:%M:%SZ")))
        .maybe("LastUsedAPDULength", source.used_max_apdu)
        .maybe("ReadMaxAPDULength", source.max_apdu)
        .maybe("ReadMaxRoutingAPDULength", source.max_routing_apdu)
        .maybe("CheckSums", source.checksums.as_ref())
        .maybe("LoadedImage", source.image.as_ref())
}

fn object(source: &EtsObject) -> Element {
    let switch = |value: bool| if value { "Enabled" } else { "Disabled" };
    let links = (!source.links.is_empty()).then(|| source.links.join(" "));

    Element::named("ComObjectInstanceRef")
        .with("RefId", &source.reference)
        .maybe("Text", source.text.as_ref())
        .maybe("FunctionText", source.function_text.as_ref())
        .maybe("Description", source.description.as_ref())
        .maybe("DatapointType", source.data_type.as_ref())
        .maybe("Priority", source.priority.as_ref())
        .maybe("ReadFlag", source.read.map(switch))
        .maybe("WriteFlag", source.write.map(switch))
        .maybe("CommunicationFlag", source.communication.map(switch))
        .maybe("TransmitFlag", source.transmit.map(switch))
        .maybe("UpdateFlag", source.update.map(switch))
        .maybe("ReadOnInitFlag", source.read_on_init.map(switch))
        .maybe("Links", links)
}

fn module(source: &EtsModule) -> Element {
    // For a module inside another one this is the outer one.
    let outermost = source.id.split_once("_MI-").map_or(source.id.as_str(), |(module, _)| module);
    let order: Vec<_> = source.order.iter().map(|entry| format!("{}x{}", entry.element, entry.round)).collect();
    let arguments =
        source.arguments.iter().map(|(id, value)| Element::named("Argument").with("RefId", id).with("Value", value));

    Element::named("ModuleInstance")
        .with("Id", &source.id)
        .with("RefId", outermost)
        .with("RepeatIndex", order.join(" "))
        .list("Arguments", arguments)
}

fn security(is_secured: bool) -> &'static str {
    if is_secured { "On" } else { "Off" }
}

// ================================================================================
// Elements
// ================================================================================

impl Element {
    fn secret(self, attribute: &str, secret: Option<&Secret>) -> Self {
        self.maybe(attribute, secret.map(Secret::expose))
    }

    /// A password, and the key that is made from it where that is known.
    fn password(self, attribute: &str, password: Option<&Secret>) -> Self {
        let derived = password.and_then(|password| password.derived.as_ref());

        self.secret(attribute, password).maybe(&format!("{attribute}Hash"), derived)
    }

    /// Some elements must have a name, if only an empty one.
    fn labels(self, labels: &EtsLabels, is_name_required: bool) -> Self {
        let name = labels.name.as_deref().or(is_name_required.then_some(""));

        self.maybe("Name", name)
            .maybe("Description", labels.description.as_ref())
            .maybe("Comment", labels.comment.as_ref())
            .maybe("CompletionStatus", labels.completion.as_ref())
    }
}
