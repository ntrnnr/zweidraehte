//! Read identity, program and load-state information from a device.
//!
//! Nothing is written, and the device is not authorized: it is reached
//! under the tool key it was last left with, as for a comparison, and what
//! it does not let an unauthorized tool read is left out.
//!
//! The task reads what the device's mask names a place for, section by
//! section in a fixed order: the device itself, its IP parameters, what
//! makes it a coupler, its application programs, the state of its
//! security, the load states of its group communication tables and its
//! radio parameters. A value is
//! reported as the octets the device gave. What they mean is the caller's
//! to word, with the flavour the mask gives the resource: the same octet
//! is a load state on one mask and a set of flags on another.
//!
//! An item the device does not give is left out, and so is one its mask
//! has no place for. The task fails only where the device cannot be
//! reached, its mask is not known, or the connection is lost on the way:
//! a list that silently ends where the device stopped answering would
//! pass for the whole of it.

use super::compare::same_program;
use super::{LoadError, Target, path_apdu};
use crate::ResourceLocation;
use crate::access::{AccessError, AccessErrorKind, AccessResult, Credential, DeviceManagement, ObjectSelector};
use crate::interp::{PropertyTypes, Session};
use crate::path::{CommunicationPath, Domain};
use crate::profile::{DeviceAccess, ResourceFlavour, ResourceName};
use crate::provider::Device;
use crate::state::DeviceProgrammingState;
use std::collections::HashMap;
use zweidraehte_ets_files::MasterData;
use zweidraehte_proto::address::IndividualAddress;

/// The device to ask about itself.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct InfoRequest<'a> {
    /// The configured device, from the provider: its address, and the
    /// product its mask's profile is settled with.
    pub device: &'a Device,
    pub master_data: &'a MasterData,
    /// The couplers between the tool's interface and the device.
    pub path: &'a CommunicationPath,
    /// The medium and domain of the tool's interface, where the caller
    /// knows them ([`Self::with_interface`]). Without them a device on RF
    /// is never taken to be reached by radio, and the tool is on RF only
    /// where the path first passes a coupler upwards from RF.
    pub local: Option<Domain>,
}

impl<'a> InfoRequest<'a> {
    pub fn new(device: &'a Device, master_data: &'a MasterData, path: &'a CommunicationPath) -> Self {
        Self { device, master_data, path, local: None }
    }

    /// The same request from a tool whose interface is on `local`.
    #[must_use]
    pub fn with_interface(mut self, local: Domain) -> Self {
        self.local = Some(local);
        self
    }
}

/// Information returned by the device-info task.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceInfo {
    /// The mask version the device reported when it was connected to.
    pub mask_version: u16,
    /// The address the device was reached at.
    pub individual_address: IndividualAddress,
    /// Everything the device gave, in the order it was asked.
    pub items: Vec<InfoItem>,
}

impl DeviceInfo {
    /// What a device of `mask_version` at `individual_address` said, in
    /// the order of `items`.
    pub fn new(mask_version: u16, individual_address: IndividualAddress, items: Vec<InfoItem>) -> Self {
        Self { mask_version, individual_address, items }
    }

    /// The octets of the mask resource `name`, where the device gave it.
    pub fn resource(&self, name: ResourceName) -> Option<&[u8]> {
        self.items.iter().find_map(|item| match &item.value {
            InfoValue::Resource { name: found, octets, .. } if *found == name => Some(octets.as_slice()),
            _ => None,
        })
    }
}

/// One thing a device said, and the section it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InfoItem {
    pub section: InfoSection,
    pub value: InfoValue,
}

impl InfoItem {
    pub fn new(section: InfoSection, value: InfoValue) -> Self {
        Self { section, value }
    }
}

/// Category of a device-information item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InfoSection {
    /// The device itself: who made it, which one it is, how it runs.
    General,
    /// The IP parameters of a device with an IP interface.
    Ip,
    /// Coupler forwarding configuration.
    Coupler,
    Application,
    /// The second application program (the PEI program).
    SecondApplication,
    /// The state of a secured device's security.
    Security,
    /// The load states of the group communication tables.
    GroupCommunication,
    /// The radio parameters of a device on the RF medium.
    RadioFrequency,
}

/// A value a device gave, as its octets.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InfoValue {
    /// A resource of the mask. `flavour` is how the mask says its octets
    /// are to be read, where it says so.
    Resource { name: ResourceName, flavour: Option<ResourceFlavour>, octets: Vec<u8> },
    /// A property of an interface object no mask resource stands for.
    /// `elements` is the element count of an array property, whose
    /// `octets` are those elements one after the other.
    Property { object_type: u16, occurrence: u16, property: u16, elements: Option<u16>, octets: Vec<u8> },
    /// The state a function property gave when it was asked with `input`:
    /// the octets behind the return code.
    FunctionState { object_type: u16, occurrence: u16, property: u16, input: Vec<u8>, octets: Vec<u8> },
    /// The service families an IP device answered for, in the order they
    /// were asked.
    SecuredServices(Vec<SecuredServiceFamily>),
    /// Reported coupler type.
    Coupler(CouplerKind),
}

/// How far an IP device secures one of its service families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecuredServiceFamily {
    /// The family's number among the KNXnet/IP service families: 3 is
    /// device management, 4 tunnelling, 5 routing.
    pub family: u8,
    /// Secure service-family version, or zero when that family is unsecured.
    pub version: u8,
}

impl SecuredServiceFamily {
    pub fn new(family: u8, version: u8) -> Self {
        Self { family, version }
    }
}

/// What a device with a coupler's mask couples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CouplerKind {
    /// It sits at an area's coupler address.
    Backbone,
    /// It sits at a line's coupler address.
    Line,
    /// It sits at a device address and says itself what it is there: the
    /// value of its coupler type property.
    Declared(u8),
}

// ================================================================================
// What is asked, in order
// ================================================================================

/// The resources of the device itself.
///
/// The individual address is among them, although no device is asked for
/// it: it is the address the device answers at.
const GENERAL: [ResourceName; 15] = [
    ResourceName::IndividualAddress,
    ResourceName::DomainAddress,
    ResourceName::DeviceManufacturerId,
    ResourceName::DeviceOrderId,
    ResourceName::DeviceSerialNumber,
    ResourceName::HardwareType,
    ResourceName::FirmwareVersion,
    ResourceName::ManufacturerData,
    ResourceName::DeviceBusVoltage,
    ResourceName::ProgrammingMode,
    ResourceName::RunError,
    ResourceName::DevicePeiType,
    ResourceName::RfDeviceMode,
    ResourceName::ReConfig,
    ResourceName::MaxApduLength,
];

/// The resources of a coupler: how it routes, and how far it is loaded.
const COUPLER: [ResourceName; 11] = [
    ResourceName::LcConfig,
    ResourceName::MainLcConfig,
    ResourceName::SubLcConfig,
    ResourceName::LcGrpConfig,
    ResourceName::MainLcGrpConfig,
    ResourceName::SubLcGrpConfig,
    ResourceName::LcError,
    ResourceName::LcMode,
    ResourceName::GroupFilterTableLoadStatus,
    ResourceName::CouplServControl,
    ResourceName::MaxRoutingApduLength,
];

const APPLICATION: [ResourceName; 4] = [
    ResourceName::ApplicationId,
    ResourceName::ApplicationLoadStatus,
    ResourceName::ApplicationRunStatus,
    ResourceName::ApplicationPeiType,
];

const SECOND_APPLICATION: [ResourceName; 3] =
    [ResourceName::PeiprogId, ResourceName::PeiprogLoadStatus, ResourceName::PeiprogRunStatus];

const GROUP_COMMUNICATION: [ResourceName; 3] = [
    ResourceName::GroupAddressTableLoadStatus,
    ResourceName::GroupAssociationTableLoadStatus,
    ResourceName::GroupObjectTableLoadStatus,
];

/// A property no mask resource stands for: the object's type and
/// occurrence, the property, how many octets one value of it has, and
/// whether it is an array of such values, whose element count is asked
/// first.
struct Asked {
    object_type: u16,
    occurrence: u16,
    property: u16,
    size: u32,
    array: bool,
}

const fn asked(object_type: u16, occurrence: u16, property: u16, size: u32) -> Asked {
    Asked { object_type, occurrence, property, size, array: false }
}

const fn array(object_type: u16, occurrence: u16, property: u16, size: u32) -> Asked {
    Asked { object_type, occurrence, property, size, array: true }
}

/// The object types sections of their own belong to.
const IP_PARAMETERS: u16 = 11;
const SECURITY: u16 = 17;
const RF_MEDIUM: u16 = 19;
const FIRMWARE: u16 = 20;
const ROUTER: u16 = 6;

/// The IP parameter object: the device's name, its MAC address, its IP
/// address, subnet mask and gateway, the additional individual addresses
/// of its tunnels, and the multicast address it routes on.
const IP: [Asked; 7] = [
    array(IP_PARAMETERS, 0, 76, 1),
    asked(IP_PARAMETERS, 0, 64, 6),
    asked(IP_PARAMETERS, 0, 57, 4),
    asked(IP_PARAMETERS, 0, 58, 4),
    asked(IP_PARAMETERS, 0, 59, 4),
    array(IP_PARAMETERS, 0, 53, 2),
    asked(IP_PARAMETERS, 0, 66, 4),
];

/// What a security proxy does with point-to-point and with broadcast
/// frames, towards its primary side (the first router object) and towards
/// its secondary side (the second).
const SECURITY_PROXY: [Asked; 4] =
    [asked(ROUTER, 0, 80, 1), asked(ROUTER, 1, 80, 1), asked(ROUTER, 0, 82, 1), asked(ROUTER, 1, 82, 1)];

/// The device addresses a segment coupler passes on to its sub-segment,
/// a bit for each of the 256 of a line.
const DEVICE_ADDRESS_FILTER: Asked = asked(ROUTER, 1, 68, 32);

/// The state of a secured device, each a function property of the security
/// object and what it is asked with: whether security is on, the failure
/// counters, and the last failure.
const SECURITY_STATE: [(u16, &[u8]); 3] = [(51, &[0, 0]), (55, &[0, 0, 0]), (55, &[0, 1, 0])];

/// The function property of the IP parameter object that says in which
/// version a service family is secured, and the families asked for:
/// routing, device management and tunnelling.
const SECURED_SERVICES: u16 = 94;
const SERVICE_FAMILIES: [u8; 3] = [5, 3, 4];

/// The shortest frame a function property is asked in by its object's
/// type.
const TYPE_ADDRESSED_FUNCTION_APDU: u16 = 30;

/// The property a coupler at a device address says its kind in, and the
/// kind that makes it a segment coupler.
const COUPLER_TYPE: u16 = 59;
const SEGMENT_COUPLER: u8 = 2;

/// The RF medium object: the device's mode, its physical features, whether
/// it retransmits, its kind of media coupler, whether it receives on the
/// ready channel, and the mode it last sent in.
const RADIO_FREQUENCY: [Asked; 6] = [
    asked(RF_MEDIUM, 0, 51, 1),
    asked(RF_MEDIUM, 0, 52, 1),
    asked(RF_MEDIUM, 0, 57, 1),
    asked(RF_MEDIUM, 0, 78, 1),
    asked(RF_MEDIUM, 0, 88, 1),
    asked(RF_MEDIUM, 0, 89, 1),
];

// ================================================================================
// The task
// ================================================================================

/// Ask the device behind `device` about itself. `request` says which
/// device it is taken to be, `state` how to reach it.
///
/// # Errors
///
/// Any failure of the connection, also one on the way: a device that
/// stops answering leaves no info. A profile that does not exist for the
/// device's mask.
// TODO: the rows of the group communication (each object with its flags,
// size and group addresses) and a coupler's filter table, which a caller
// asks for besides.
// TODO: a device's firmware object is found below and not asked yet.
pub async fn device_info<D: DeviceManagement>(
    device: &mut D,
    request: InfoRequest<'_>,
    state: &DeviceProgrammingState,
) -> super::TaskOutcome<DeviceInfo> {
    if let Some(reason) = request.device.programmability.unreachable() {
        return super::TaskOutcome::unsent(Err(crate::BuildError::Unprogrammable(reason).into()));
    }

    super::prepare_bus(device, &request.device.product_quirks()).await;

    // The connection is bounded by the path as a load's is; nothing long
    // is sent, and reads take what the way to the device carries.
    let mut bounded = path_apdu::Bounded::new(
        device,
        &request.path.couplers,
        request.master_data,
        request.device,
        crate::access::Tool::of(request.local, &request.path.couplers),
    );
    let mut association_entry_size = None;
    let result = info(&mut bounded, request, state, &mut association_entry_size).await;

    // A failed task leaves the device's connection closed, as a completed
    // one does.
    bounded.close_after(result.is_err()).await;
    let coupler_lengths = bounded.take_reported();

    super::TaskOutcome { result, coupler_lengths, association_entry_size }
}

/// `learned` takes the device's association entry width, as a load asks
/// it, for the caller to keep.
async fn info<D: DeviceManagement>(
    device: &mut D,
    request: InfoRequest<'_>,
    state: &DeviceProgrammingState,
    learned: &mut Option<u8>,
) -> Result<DeviceInfo, LoadError> {
    // A device left with a tool key is read securely under it.
    let credential =
        state.loaded_key.key().map_or(Credential::Plain, |key| Credential::secure(*key, state.serial_number));

    let facts = device.connect(false, &credential).await?;
    let mask = crate::interp::device_mask_id(device, facts).await?;
    let profile = crate::build::device_profile(request.master_data, &mask, request.device)
        .map_err(|source| LoadError::Profile { mask: mask.clone(), source })?;
    let management_style = crate::interp::management_style(device, &profile, facts.max_apdu).await;

    if credential.is_secure() {
        device.synchronize().await?;
    }

    let mut session = Session::new(credential);
    session.connected(facts);
    session.management_style = management_style;
    session.quirks = request.device.product_quirks();
    session.individual_address = Some(request.device.individual_address);
    session.memory_little_endian = request.device.memory_little_endian();

    let property_types = PropertyTypes::from_master_data(request.master_data);
    let mut asking = Asking {
        target: Target::new(device, &profile, &property_types, session),
        address: request.device.individual_address,
        objects: HashMap::new(),
        items: Vec::new(),
    };

    // Asked as a load asks it; a device that does not say is described
    // all the same, as the width is not part of what it is asked for.
    *learned = super::association_entry_size(&mut asking.target).await.unwrap_or(None);

    // Which of the sections that belong to an object the device has is
    // settled before anything is read, so that the list of sections is
    // known when the first of them is filled. A device whose mask has no
    // interface objects is not asked.
    let mut sections = [(IP_PARAMETERS, false), (SECURITY, false), (RF_MEDIUM, false), (FIRMWARE, false)];

    if profile.supports_interface_objects() {
        for (object_type, present) in &mut sections {
            *present = asking.has_object(*object_type, 0).await?;
        }
    }

    let [(_, ip), (_, security), (_, radio_frequency), _] = sections;

    // Only a product made to be secured is asked for the state of its
    // security and for the services it secures, whatever objects the
    // device has.
    let secure_enabled =
        request.device.applications.first().is_some_and(|application| application.options.is_secure_enabled().value);

    for name in GENERAL {
        asking.resource(InfoSection::General, name).await?;
    }

    if ip {
        for property in &IP {
            asking.property(InfoSection::Ip, property).await?;
        }

        if secure_enabled {
            asking.secured_services().await?;
        }
    }

    asking.coupler().await?;

    for name in APPLICATION {
        asking.resource(InfoSection::Application, name).await?;
    }

    for name in SECOND_APPLICATION {
        asking.resource(InfoSection::SecondApplication, name).await?;
    }

    // A device that says it holds another program than the product's is
    // not the device the product describes, and what the product says
    // of security no longer counts for it. A device that names no
    // program is taken to be the product's.
    let reported = asking.items.iter().find_map(|item| match &item.value {
        InfoValue::Resource { name: ResourceName::ApplicationId, octets, .. } => Some(octets.as_slice()),
        _ => None,
    });

    let holds_another = match (reported, request.device.applications.first()) {
        (Some(reported), Some(first)) => {
            matches!(reported.len(), 4 | 5) && !same_program(reported, first, false, request.master_data)
        }
        _ => false,
    };

    if security && secure_enabled && !holds_another {
        for (property, input) in SECURITY_STATE {
            asking.function_state(InfoSection::Security, SECURITY, 0, property, input).await?;
        }
    }

    for name in GROUP_COMMUNICATION {
        asking.resource(InfoSection::GroupCommunication, name).await?;
    }

    if radio_frequency {
        for property in &RADIO_FREQUENCY {
            asking.property(InfoSection::RadioFrequency, property).await?;
        }
    }

    asking.target.device.disconnect().await?;

    Ok(DeviceInfo {
        mask_version: profile.mask_version(),
        individual_address: request.device.individual_address,
        items: asking.items,
    })
}

/// Device-information query state, including the connection and the results
/// collected so far.
struct Asking<'t, D> {
    target: Target<'t, D>,
    /// The address the device is reached at.
    address: IndividualAddress,
    /// The index of each object looked for, `None` for one the device
    /// does not have: an object is looked for once, however many items
    /// belong to it.
    objects: HashMap<(u16, u16), Option<u16>>,
    items: Vec<InfoItem>,
}

impl<D: DeviceManagement> Asking<'_, D> {
    /// Whether the address is a coupler's: the first of its line.
    fn at_coupler_address(&self) -> bool {
        self.address.0[1] == 0
    }

    /// An item the device did not give is left out. Where the connection
    /// went with it, nothing more can be asked, and the task fails.
    fn not_given(&self, error: AccessError) -> Result<(), LoadError> {
        if self.target.device.is_connected() { Ok(()) } else { Err(error.into()) }
    }

    /// Whether the device has the `occurrence`th object of `object_type`.
    ///
    /// # Errors
    ///
    /// Any answer but "there is no such object": the device's objects are
    /// then not known, which is not the same as not there.
    async fn has_object(&mut self, object_type: u16, occurrence: u16) -> Result<bool, LoadError> {
        if let Some(index) = self.objects.get(&(object_type, occurrence)) {
            return Ok(index.is_some());
        }

        let index = match self.target.locate_object(object_type, occurrence).await {
            Ok(index) => Some(index),
            Err(error) if error.kind == AccessErrorKind::ResourceNotFound => None,
            Err(error) => return Err(error.into()),
        };

        self.objects.insert((object_type, occurrence), index);

        Ok(index.is_some())
    }

    /// Ask for the mask resource `name`, where the device's mask has it.
    async fn resource(&mut self, section: InfoSection, name: ResourceName) -> Result<(), LoadError> {
        let style = self.target.session.management_style;
        let resource = self.target.profile.resource(name, DeviceAccess::Remote, style);
        let flavour = resource.and_then(|resource| resource.flavour);

        // The address is the one the device answers at, whatever place
        // its mask has for it.
        let octets = if name == ResourceName::IndividualAddress {
            self.address.0.to_vec()
        } else {
            let Some(resource) = resource else { return Ok(()) };

            // A coupler at a coupler address is what its address says, and
            // has no kind of its own to tell.
            if name == ResourceName::LcMode && flavour == Some(ResourceFlavour::Lc12) && self.at_coupler_address() {
                return Ok(());
            }

            let Some(location) = resource.location else { return Ok(()) };

            match self.target.read_resource(&location, resource.length).await {
                Ok(octets) => octets,
                Err(error) => return self.not_given(error),
            }
        };

        self.items.push(InfoItem { section, value: InfoValue::Resource { name, flavour, octets } });

        Ok(())
    }

    /// Ask for a property of an object, where the device has the object.
    async fn property(&mut self, section: InfoSection, asked: &Asked) -> Result<(), LoadError> {
        if !self.has_object(asked.object_type, asked.occurrence).await? {
            return Ok(());
        }

        self.property_unasked(section, asked).await
    }

    /// Ask for a property of an object without first settling whether the
    /// device has the object: a device without it refuses the read.
    async fn property_unasked(&mut self, section: InfoSection, asked: &Asked) -> Result<(), LoadError> {
        let object = ObjectSelector::Type { object_type: asked.object_type, occurrence: asked.occurrence };

        // An array says first how many elements it has.
        let elements = if asked.array {
            match self.target.read_property_elements(object, asked.property, 0, 1).await {
                Ok(count) => {
                    Some(u16::from_be_bytes([count.first().copied().unwrap_or(0), count.get(1).copied().unwrap_or(0)]))
                }
                Err(error) => return self.not_given(error),
            }
        } else {
            None
        };

        let size = asked.size * u32::from(elements.unwrap_or(1));

        let octets = if size == 0 {
            Vec::new()
        } else {
            let location = ResourceLocation::property(asked.object_type, asked.occurrence, asked.property, 0);

            match self.target.read_resource(&location, size).await {
                Ok(octets) => octets,
                Err(error) => return self.not_given(error),
            }
        };

        self.items.push(InfoItem {
            section,
            value: InfoValue::Property {
                object_type: asked.object_type,
                occurrence: asked.occurrence,
                property: asked.property,
                elements,
                octets,
            },
        });

        Ok(())
    }

    /// The state a function property of an object gives when asked with
    /// `input`: the octets behind its return code, `None` where the code
    /// refuses it or the device has no such object.
    async fn function(
        &mut self,
        object_type: u16,
        occurrence: u16,
        property: u16,
        input: &[u8],
    ) -> AccessResult<Option<Vec<u8>>> {
        let Some(index) = self.objects.get(&(object_type, occurrence)).copied().flatten() else { return Ok(None) };

        // The object is named by its type where the device knows that
        // service and the frame is long enough for it, else by the index
        // it was found at.
        let by_type = self.target.profile.supports_property_extended_services()
            && self.target.max_apdu() >= TYPE_ADDRESSED_FUNCTION_APDU;

        let object =
            if by_type { ObjectSelector::Type { object_type, occurrence } } else { ObjectSelector::Index(index) };

        let reply = self.target.device.function_property(object, property, input, true).await?;

        Ok(match reply.split_first() {
            Some((0, octets)) => Some(octets.to_vec()),
            _ => None,
        })
    }

    /// Ask a function property of an object for its state, where the
    /// device has the object. A state the device refuses by its return
    /// code is left out.
    async fn function_state(
        &mut self,
        section: InfoSection,
        object_type: u16,
        occurrence: u16,
        property: u16,
        input: &[u8],
    ) -> Result<(), LoadError> {
        if !self.has_object(object_type, occurrence).await? {
            return Ok(());
        }

        let octets = match self.function(object_type, occurrence, property, input).await {
            Ok(Some(octets)) => octets,
            Ok(None) => return Ok(()),
            Err(error) => return self.not_given(error),
        };

        let input = input.to_vec();
        let value = InfoValue::FunctionState { object_type, occurrence, property, input, octets };
        self.items.push(InfoItem { section, value });

        Ok(())
    }

    /// Ask which service families of an IP device are secured. The device
    /// answers for each family alone; a family it refuses is left out,
    /// and the item with it where it answers for none.
    async fn secured_services(&mut self) -> Result<(), LoadError> {
        let mut families = Vec::new();
        for family in SERVICE_FAMILIES {
            match self.function(IP_PARAMETERS, 0, SECURED_SERVICES, &[0, 0, family]).await {
                // The answer repeats what was asked and adds the version
                // the family is secured in.
                Ok(Some(answer)) => {
                    if let [_, _, version] = answer[..] {
                        families.push(SecuredServiceFamily { family, version });
                    }
                }
                Ok(None) => {}
                // A device that stops answering half way is not taken to
                // have said anything of the families asked before.
                Err(error) => return self.not_given(error),
            }
        }

        if !families.is_empty() {
            self.items.push(InfoItem { section: InfoSection::Ip, value: InfoValue::SecuredServices(families) });
        }

        Ok(())
    }

    /// What makes the device a coupler: its kind, how it routes, what a
    /// security proxy does, and which device addresses a segment coupler
    /// passes on.
    ///
    /// The router objects are looked for on every device, a coupler or
    /// not: a device is a security proxy by having them, whatever its
    /// mask says.
    async fn coupler(&mut self) -> Result<(), LoadError> {
        let kind = self.coupler_kind().await?;

        if let Some(kind) = kind {
            self.items.push(InfoItem { section: InfoSection::Coupler, value: InfoValue::Coupler(kind) });
        }

        for name in COUPLER {
            self.resource(InfoSection::Coupler, name).await?;
        }

        for property in &SECURITY_PROXY {
            match self.property(InfoSection::Coupler, property).await {
                // A device that does not say which objects it has is
                // asked no further about them: an older device knows no
                // objects at all and leaves the question unanswered.
                Err(LoadError::Access(_)) if self.target.device.is_connected() => return Ok(()),
                other => other?,
            }
        }

        // A device that says it is a segment coupler is asked for its
        // table whether or not its second router object was found: what
        // it says of itself is taken at its word.
        if kind == Some(CouplerKind::Declared(SEGMENT_COUPLER)) {
            self.property_unasked(InfoSection::Coupler, &DEVICE_ADDRESS_FILTER).await?;
        }

        Ok(())
    }

    /// The kind of coupler the device is, `None` for a device that is
    /// none or does not let its kind be read.
    async fn coupler_kind(&mut self) -> Result<Option<CouplerKind>, LoadError> {
        let profile = self.target.profile;
        if profile.mask_version() & 0x0F00 != 0x0900 {
            return Ok(None);
        }

        // A coupler address says what the coupler couples.
        if self.address.0[0] & 0x0F == 0 && self.at_coupler_address() {
            return Ok(Some(CouplerKind::Backbone));
        }

        if self.at_coupler_address() {
            return Ok(Some(CouplerKind::Line));
        }

        // At a device address only the coupler itself can say. It is asked
        // whatever its mask: an older coupler without interface objects
        // answers that it has no such object, and no kind is reported
        // then.
        //
        // What such a silence means is left to whoever words the report.
        // A tool is to take a coupler without the property for a TP1
        // repeater (AN195 §2.4.2.3.5.1), which holds for the twisted pair
        // couplers and not for a KNXnet/IP router or a media coupler,
        // neither of which can be one (ibid., note 9).
        let location = ResourceLocation::property(ROUTER, 0, COUPLER_TYPE, 0);

        match self.target.read_resource(&location, 1).await {
            Ok(octets) => Ok(octets.first().map(|kind| CouplerKind::Declared(*kind))),
            Err(error) => self.not_given(error).map(|()| None),
        }
    }
}
