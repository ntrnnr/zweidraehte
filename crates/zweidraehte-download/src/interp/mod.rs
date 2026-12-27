//! Execute a built load procedure against a device.
//!
//! The interpreter walks the procedure's controls in order and turns each
//! into management services on a [`DeviceManagement`]. Everything the
//! builder leaves open is decided here, against the live device: property
//! widths, element ranges, service variants, verification policy, write
//! optimizations and load-state-machine handshakes.
//!
//! Errors follow load-control semantics. A control's own `OnError` entries
//! are consulted first (the first entry whose cause matches); a control with
//! entries never consults the legacy `MapError` list. An unhandled error ends
//! the procedure, with the message its entry names; nothing is rolled back.

mod compare;
mod lsm;
mod memory;
mod property;
mod readback;
mod rehearsal;

pub use readback::OctetDifference;
pub(crate) use readback::differing_octets;
pub use rehearsal::{MemoryPlace, PropertyPlace, Rehearsal, RehearsalConditions, RehearsedStep, Service, rehearse};

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use zweidraehte_ets_files::schema::{LoadControl, OnError};

use crate::access::{
    AccessError, AccessErrorKind, AccessResult, ConnectionFacts, Credential, DeviceManagement, FastReception,
    ObjectSelector,
};
use crate::image::Image;
use crate::procedure::{Control, InternalAction, Procedure, ToleranceScope};
use crate::profile::{DeviceAccess, DeviceProfile, ManagementStyle, ResourceName};

// ================================================================================
// Errors
// ================================================================================

/// Why a procedure stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionErrorKind {
    /// A management service failed.
    Access(AccessErrorKind),
    /// A comparison found other data than expected.
    CompareMismatch,
    /// A load state machine reached an unexpected state.
    UnexpectedLoadState { expected: u8, actual: u8 },
    /// The procedure asks for something the interpreter does not implement.
    Unsupported,
    /// The procedure or image is inconsistent.
    Invalid,
}

impl ExecutionErrorKind {
    /// The `OnError` cause this outcome matches, if any.
    fn cause(&self) -> Option<&'static str> {
        match self {
            Self::Access(
                AccessErrorKind::ResourceUnavailable
                | AccessErrorKind::ValueVoid
                | AccessErrorKind::WriteProtected
                | AccessErrorKind::ResourceNotFound,
            ) => Some("ResourceNotFound"),
            Self::Access(AccessErrorKind::VerificationMismatch) | Self::CompareMismatch => Some("CompareMismatch"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionError {
    pub kind: ExecutionErrorKind,
    /// Index of the failing control in the procedure.
    pub control: usize,
    pub message: String,
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "control {}: {}", self.control, self.message)
    }
}

impl std::error::Error for ExecutionError {}

/// An error before it is attributed to a control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    kind: ExecutionErrorKind,
    message: String,
}

impl Failure {
    pub(crate) fn new(kind: ExecutionErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }

    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ExecutionErrorKind::Unsupported, message)
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(ExecutionErrorKind::Invalid, message)
    }
}

impl From<AccessError> for Failure {
    fn from(error: AccessError) -> Self {
        Self { kind: ExecutionErrorKind::Access(error.kind), message: error.message }
    }
}

pub(crate) type Outcome<T = ()> = Result<T, Failure>;

/// The function property of an application object through which some
/// devices take a reset of their links or parameters
/// ([`crate::Quirk::MasterResetAsApplicationFunction`]).
const RESET_FUNCTION: u16 = 52;

/// Decode a control's `InlineData`.
pub(crate) fn inline(digits: &str) -> Outcome<Vec<u8>> {
    crate::build::expand::hex(digits).ok_or_else(|| Failure::invalid(format!("inline data {digits} is not hex")))
}

// ================================================================================
// Options and state
// ================================================================================

/// How a procedure is run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExecutionOptions {
    /// How the management connection is secured. Controls marked
    /// secure-only are skipped on a plain connection.
    pub credential: Credential,
    /// A connection already open, identified ([`device_mask_id`]) and, when
    /// secured, synchronised; the procedure's first connect reuses it.
    pub connection: Option<ConnectionFacts>,
    /// The device's quirks (`provider::Device::product_quirks`); the
    /// caller reads from them afterwards which ones came into play.
    pub quirks: crate::QuirkSet,
    /// The individual address the device is reached under, where the
    /// caller knows it. A coupler away from a coupler address is not asked
    /// to clear its filter table through its memory.
    pub individual_address: Option<zweidraehte_proto::address::IndividualAddress>,
    /// Whether numbers in the device's memory have their least significant
    /// octet first (`provider::Device::memory_little_endian`). A
    /// comparison of memory with a range reads its number so.
    pub memory_little_endian: bool,
    /// Whether the device receives slowly in RF Multi
    /// (`provider::Device::rf`): it is then asked to receive
    /// fast around every connection the procedure opens. A task does that
    /// for its own connections; this is for a procedure run without one.
    pub receives_slowly: bool,
}

/// How a completed procedure left the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Executed {
    /// Whether the management connection is still open: the procedure did
    /// not end with a disconnect or restart.
    pub connection_open: bool,
}

/// Device access, mask profile, Master Data property types and session state shared
/// by the load stages and interpreter. Facts discovered by one stage are available
/// to subsequent stages.
pub struct Target<'a, D> {
    pub(crate) device: &'a mut D,
    /// Mask profile owned by this target.
    pub(crate) profile: DeviceProfile,
    /// Master Data's property types, shared by every target a task opens.
    pub(crate) property_types: Arc<PropertyTypes>,
    pub(crate) session: Session,
}

/// A stage outside a procedure reports its failures as the access error
/// they stand for.
fn access_error(failure: Failure) -> AccessError {
    match failure.kind {
        ExecutionErrorKind::Access(kind) => AccessError::new(kind, failure.message),
        _ => AccessError::new(AccessErrorKind::Failed, failure.message),
    }
}

impl<'a, D: DeviceManagement> Target<'a, D> {
    /// A target for the device behind `device`, which is known by now:
    /// `profile` is its mask's, and `session` holds its quirks.
    ///
    /// Knowing the device settles how much memory one service carries. A
    /// mask without long memory services is served 12 octets at a time
    /// however long a frame its connection carries for other services,
    /// and so are the few products that need it on a mask that has them.
    /// It is said here, once, for every connection the target opens.
    pub fn new(
        device: &'a mut D,
        profile: DeviceProfile,
        property_types: Arc<PropertyTypes>,
        session: Session,
    ) -> Self {
        let short =
            !profile.may_support_long_memory_services() || session.quirks.applies(crate::Quirk::ShortMemoryServices);
        device.limit_memory_services(short.then_some(SHORT_MEMORY_SERVICE));

        Self { device, profile, property_types, session }
    }

    /// The index of the `occurrence`th object of `object_type`, found as
    /// the procedure finds objects on the profile's mask.
    pub async fn locate_object(&mut self, object_type: u16, occurrence: u16) -> AccessResult<u16> {
        self.locate(object_type, occurrence).await.map_err(access_error)
    }

    /// The data type of property `pid` of `object`, found as the procedure
    /// finds it: Master Data, cached descriptions, then the device's own
    /// description.
    pub async fn property_type(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<u8> {
        self.pdt(object, pid).await.map(|pdt| pdt.0).map_err(access_error)
    }

    /// Read `length` octets of a mask resource at `location`, finding
    /// objects and property types as the procedure's own reads do: a
    /// property's type is looked up once, then whole elements are read
    /// through the extended service when it fits, else through the located
    /// index.
    pub async fn read_resource(&mut self, location: &crate::ResourceLocation, length: u32) -> AccessResult<Vec<u8>> {
        self.read_located(location, length).await.map_err(access_error)
    }

    /// Read `count` elements of property `pid` of `object` from `start`,
    /// by the service a procedure's own reads take; `start` 0 is the
    /// element count, two octets.
    pub(crate) async fn read_property_elements(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
    ) -> AccessResult<Vec<u8>> {
        self.read_elements(object, pid, start, count, 0).await.map_err(access_error)
    }

    async fn read_located(&mut self, location: &crate::ResourceLocation, length: u32) -> Outcome<Vec<u8>> {
        use crate::AddressSpace;

        let object = match location.space() {
            AddressSpace::StandardMemory => {
                return Ok(self.read_memory(crate::access::MemorySpace::Standard, location.start(), length).await?);
            }
            AddressSpace::UserMemory => {
                return Ok(self.read_memory(crate::access::MemorySpace::User, location.start(), length).await?);
            }
            AddressSpace::LcFilterMemory => {
                return Ok(self.read_memory(crate::access::MemorySpace::LcFilter, location.start(), length).await?);
            }
            AddressSpace::LcSlaveMemory => {
                return Ok(self.read_memory(crate::access::MemorySpace::LcSlave, location.start(), length).await?);
            }
            // An object's own memory lies behind the base its table
            // reference names.
            AddressSpace::RelativeMemory | AddressSpace::RelativeMemoryByObjectType => {
                let object = match location.space() {
                    AddressSpace::RelativeMemory => ObjectSelector::Index(location.object()),
                    _ => ObjectSelector::Type { object_type: location.object(), occurrence: location.occurrence() },
                };

                let address = self.relative_address(object, location.start()).await?;

                // Beyond the first 64 KiB the memory is reached by the
                // user memory services, unless the device has the
                // extended ones, which reach all of it.
                let space = if address < 0x1_0000 || self.extended_memory() {
                    crate::access::MemorySpace::Standard
                } else {
                    crate::access::MemorySpace::User
                };

                return Ok(self.read_memory(space, address, length).await?);
            }
            AddressSpace::SystemProperty => ObjectSelector::Index(location.object()),
            AddressSpace::AppProperty => {
                ObjectSelector::Index(location.object() + u16::from(self.profile.first_app_object_index()))
            }
            AddressSpace::Property => {
                ObjectSelector::Type { object_type: location.object(), occurrence: location.occurrence() }
            }
            // A constant is its own value, in as many octets as the
            // resource has, and nothing the device is asked for.
            AddressSpace::Constant => {
                let value = location.start().to_be_bytes();
                let length = (length as usize).min(value.len());

                return Ok(value[value.len() - length..].to_vec());
            }
            // An analogue input is its channel's value, summed over as
            // many conversions as a tool asks for to even a reading out.
            AddressSpace::Adc => {
                const CONVERSIONS: u8 = 8;

                let channel = u8::try_from(location.start())
                    .map_err(|_| Failure::invalid(format!("an analogue channel {}", location.start())))?;

                return Ok(self.device.read_adc(channel, CONVERSIONS).await?.to_be_bytes().to_vec());
            }
            other => return Err(Failure::unsupported(format!("reading a resource in {other:?}"))),
        };

        let pid = location.property_id();
        let width = self.pdt(object, pid).await?.element_size(false).max(1);
        let start = 1 + (location.start() / u32::from(width)) as u16;
        let count = length.div_ceil(u32::from(width)).max(1) as u16;

        let target = match object {
            ObjectSelector::Type { .. } if !self.extended_property(object, width) => {
                ObjectSelector::Index(self.indexed(object).await?)
            }
            object => object,
        };

        let mut data = self.device.read_property(target, pid, start, count, width).await?;

        let skip = (location.start() % u32::from(width)) as usize;
        data.drain(..skip.min(data.len()));
        data.truncate(length as usize);

        if location.start() == 0 {
            self.learn_relative_base(object, pid, &data).await?;
        }

        Ok(data)
    }

    /// Cache the relative memory base from a four-byte table-reference read (PID 7).
    /// Reuse it until an operation on the object's load state machine invalidates
    /// it.
    pub(crate) async fn learn_relative_base(&mut self, object: ObjectSelector, pid: u16, data: &[u8]) -> Outcome {
        if pid == TABLE_REFERENCE
            && let Ok(base) = <[u8; 4]>::try_from(data)
        {
            let index = self.indexed(object).await?;
            self.session.relative_bases.insert(index, u32::from_be_bytes(base));
        }

        Ok(())
    }
}

/// How the device behind a fresh connection says it is managed.
///
/// A mask whose `ManagementStyle` resource is a place in the device (the
/// BCU 2 masks: one byte of memory) leaves the style to the device: load
/// state machines where the byte is zero, simple management otherwise. A
/// device that does not answer the read counts as managed by load state
/// machines. Every connection to such a device asks.
///
/// The style decides which of the mask's resources exist: on those masks
/// the application's and the tables' load controls and statuses are
/// declared for load state machines only.
///
/// The byte is read as any memory resource is (`read_device_memory`). A
/// device that refuses the read counts as load state machines.
///
/// The question is asked before a secured connection synchronises, so in
/// plain: a device in secure mode refuses it and counts as load state
/// machines, and one reached under a key while its security mode is off
/// answers.
///
/// `None` for a mask that states its style as a constant, or not at all.
pub async fn management_style<D: DeviceManagement>(
    device: &mut D,
    profile: &DeviceProfile,
    max_apdu: u16,
) -> Option<ManagementStyle> {
    let resource = profile.resource(ResourceName::ManagementStyle, DeviceAccess::Remote, None)?;
    let location = resource.location.filter(|location| location.space() != crate::AddressSpace::Constant)?;

    // TODO: a style kept in a property; every mask that leaves the style
    // to the device keeps it in memory.
    let value = match location.space() {
        crate::AddressSpace::StandardMemory => read_device_memory(
            device,
            profile,
            max_apdu,
            crate::access::MemorySpace::Standard,
            location.start(),
            resource.length.max(1),
        )
        .await
        .ok(),
        _ => None,
    };

    Some(match value.as_deref() {
        Some([style, ..]) if *style != 0 => ManagementStyle::Simple,
        _ => ManagementStyle::LoadStateMachine,
    })
}

/// Read `count` octets of device memory at `address` by the memory service
/// the device and the connection call for.
///
/// A device with extended memory services is read by them once the
/// connection carries more than a standard frame, and wherever the range
/// ends beyond 64 KiB, which the standard service cannot address. In a
/// standard frame the standard service is used, which carries more octets
/// there. The extended service addresses all of memory by number, so user
/// memory is not a space of its own there.
///
/// Writes do not come through here: a device with extended memory
/// services is written by them whatever the frame carries, and a
/// verifying write reads back by the service it wrote with.
pub(crate) async fn read_device_memory<D: DeviceManagement>(
    device: &mut D,
    profile: &DeviceProfile,
    max_apdu: u16,
    space: crate::access::MemorySpace,
    address: u32,
    count: u32,
) -> AccessResult<Vec<u8>> {
    use crate::access::MemorySpace;

    let beyond_standard = u64::from(address) + u64::from(count) > 0x1_0000;
    let extended = profile.supports_memory_extended_services() && (max_apdu > 15 || beyond_standard);

    let space = match space {
        MemorySpace::User if extended => MemorySpace::Standard,
        space => space,
    };

    device.read_memory(space, address, count, extended).await
}

/// The exact mask ID of the device a fresh connection reached.
///
/// A mask whose devices come in variants tells its variant by the device
/// object's management descriptor (PID 72), which is read for that.
pub async fn device_mask_id<D: DeviceManagement>(device: &mut D, facts: ConnectionFacts) -> AccessResult<String> {
    if !crate::profile::mask_has_variants(facts.descriptor) {
        return Ok(crate::profile::mask_id(facts.descriptor, None));
    }

    let descriptor = device.read_property(ObjectSelector::Index(0), MANAGEMENT_DESCRIPTOR, 1, 1, 10).await?;

    Ok(crate::profile::mask_id(facts.descriptor, Some(&descriptor)))
}

/// The interpreter's policy switches, which `LdCtrlSetControlVariable`
/// changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Variables {
    pub(crate) segment_write: bool,
    pub(crate) optimistic_write: bool,
    /// `None` uses the mask's default.
    pub(crate) memory_auto_verify: Option<bool>,
}

impl Default for Variables {
    fn default() -> Self {
        Self { segment_write: true, optimistic_write: true, memory_auto_verify: None }
    }
}

/// Master Data's property definitions: the data type of each property ID,
/// per object type or for every object, in document order.
#[derive(Debug, Clone, Default)]
pub struct PropertyTypes {
    /// `(object type, PID, data type)`; no data type when the definition
    /// names alternatives (PID 7's two- or four-byte reference), which
    /// leaves the choice to the device's own description.
    definitions: Vec<(Option<u16>, u16, Option<u8>)>,
}

impl PropertyTypes {
    pub fn from_master_data(master_data: &zweidraehte_ets_files::MasterData) -> Self {
        let mut definitions = Vec::new();
        for property in master_data.interface_object_properties() {
            let object_type = match property.object_type.as_deref() {
                None => None,
                Some(reference) => match reference.strip_prefix("OT-").and_then(|number| number.parse().ok()) {
                    Some(object_type) => Some(object_type),
                    None => continue,
                },
            };

            let mut alternatives = property.property_data_types.as_deref().unwrap_or_default().split_whitespace();

            let pdt = match (alternatives.next(), alternatives.next()) {
                (Some(name), None) => master_data.property_data_type_number(name),
                _ => None,
            };

            definitions.push((object_type, property.number, pdt));
        }

        Self { definitions }
    }

    /// The type of `pid` on objects of `object_type`: the first definition
    /// for that type or for every object.
    pub fn by_type(&self, object_type: u16, pid: u16) -> Option<u8> {
        self.definitions
            .iter()
            .find(|(defined_for, number, _)| *number == pid && defined_for.is_none_or(|ty| ty == object_type))
            .and_then(|(_, _, pdt)| *pdt)
    }

    /// The type of `pid` on an object addressed by index. Properties up to
    /// 50 are the common ones every object shares; beyond that the object's
    /// type must be known.
    pub fn by_index(&self, object_type: Option<u16>, pid: u16) -> Option<u8> {
        if pid <= 50 {
            return self
                .definitions
                .iter()
                .find(|(defined_for, number, _)| *number == pid && defined_for.is_none())
                .and_then(|(_, _, pdt)| *pdt);
        }

        self.by_type(object_type?, pid)
    }
}

/// A property description known without asking the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Descriptor {
    pub(crate) pdt: u8,
}

/// The device object's first management descriptor.
const MANAGEMENT_DESCRIPTOR: u16 = 72;
/// An interface object's table reference: where its relative memory
/// starts.
pub(crate) const TABLE_REFERENCE: u16 = 7;

/// Interpreter state carried between controls in a single procedure run.
pub(crate) struct ProcedureRun<'a, 't, D: DeviceManagement> {
    pub(crate) target: &'a mut Target<'t, D>,
    pub(crate) image: &'a mut Image,
    pub(crate) variables: Variables,
    /// `(filter, original, mapped)` in registration order.
    pub(crate) tolerances: Vec<Tolerance>,
    /// Ranges the device filled with one byte value: relative segments
    /// allocated with mode 1, a cleared filter table. Writes from the image
    /// leave out runs of that value inside them.
    pub(crate) fills: Vec<(crate::location::ImageRange, u8)>,
    /// Known factory contents after a master reset. Skip image writes that already
    /// match these bytes.
    pub(crate) held: Vec<(crate::location::ResourceLocation, Vec<u8>)>,
    /// Recent comparison reads in oldest-first order, keyed by location and byte
    /// count. Only controls that permit cached reads may reuse an entry.
    /// [`COMPARED_KEPT`] bounds the cache.
    pub(crate) compared: Vec<(crate::location::ResourceLocation, u32, Vec<u8>)>,
    /// Whether the device is taken to hold whatever the procedure compares
    /// it with. Only a rehearsal says so, which has no device to ask: the
    /// range is read as ever, and the comparison then holds.
    pub(crate) comparisons_hold: bool,
}

/// How many comparison reads a procedure run remembers.
pub(crate) const COMPARED_KEPT: usize = 3;

/// Device connection and cached management information shared by the load stages and
/// interpreter. Disconnecting invalidates the session's discoveries except for
/// property descriptions keyed by type.
#[derive(Debug, Clone, Default)]
pub struct Session {
    connection: Connection,
    /// Receiver timing for standalone [`execute`] calls. An enclosing task can
    /// instead manage wake-up around its own connections.
    reception: FastReception,
    /// Declared or discovered property descriptions, under
    /// [`Session::descriptor_key`].
    descriptors: HashMap<(ObjectSelector, u16), Descriptor>,
    /// The object type each scanned index reported.
    scanned_types: HashMap<u16, u16>,
    /// The device's IO list once it was read.
    io_list: Option<Vec<u16>>,
    /// The base address each object's table reference (PID 7) points at.
    relative_bases: HashMap<u16, u32>,
    /// The device control byte (device object PID 14) once read, or `None`
    /// after reading it failed and automatic verification is off.
    device_control: Option<Option<u8>>,
    /// How the session's connections are secured.
    credential: Credential,
    /// How the device says it is managed, where its mask leaves that to
    /// the device ([`management_style`]). It selects which of the mask's
    /// resources the device has.
    management_style: Option<ManagementStyle>,
    /// Device quirks identified so far.
    quirks: crate::QuirkSet,
    /// The access key the project holds for the device. Every connection
    /// the session opens authorizes with it ([`authorize_connection`]).
    access_key: Option<u32>,
    /// The individual address the device is loaded under, where a load
    /// runs the procedure. What a coupler does for its main line it does
    /// only at a coupler address.
    individual_address: Option<zweidraehte_proto::address::IndividualAddress>,
    /// Whether an extended memory service failed on a device that then
    /// takes the standard ones
    /// ([`crate::Quirk::StandardMemoryAfterFailedExtended`]). It holds for
    /// the rest of the session, across its connections.
    standard_memory_only: bool,
    /// Whether numbers in the device's memory have their least significant
    /// octet first (`provider::Device::memory_little_endian`), for a
    /// comparison of memory with a range.
    memory_little_endian: bool,
    /// The texts of the device's programs by message id, for the errors
    /// whose `OnError` entry names one.
    messages: BTreeMap<String, String>,
}

/// The session's management connection and who closes it.
///
/// One value, so that the states exclude each other: a closed connection
/// belongs to nobody, and a device is waited for only while no connection
/// to it is open.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) enum Connection {
    #[default]
    Closed,
    /// Closed by a restart of the device, which accepts a connection again
    /// after this many milliseconds. The next connect waits that long.
    Restarting { milliseconds: u32 },
    /// An open connection, either established by a procedure control or adopted with
    /// [`Session::connected`]. A procedure's `Disconnect` closes either kind. To
    /// retain an adopted connection, first use
    /// [`Procedure::strip_outer_connection`](crate::procedure::Procedure::strip_outer_connection).
    Open(ConnectionFacts),
}

impl Connection {
    /// Capabilities reported by the currently open connection.
    fn facts(self) -> Option<ConnectionFacts> {
        match self {
            Self::Open(facts) => Some(facts),
            Self::Closed | Self::Restarting { .. } => None,
        }
    }
}

impl Session {
    /// A session without a connection; its connections are secured with
    /// `credential`.
    pub fn new(credential: Credential) -> Self {
        Self { credential, ..Self::default() }
    }

    /// The session of a task on the configured device `configured`: it
    /// knows the device's quirks and the byte order of its memory.
    ///
    /// What only some tasks tell a session (the project's access key, the
    /// address the device is loaded under) they add themselves.
    pub(crate) fn of(configured: &crate::provider::Device, credential: Credential) -> Self {
        Self {
            credential,
            quirks: configured.product_quirks(),
            memory_little_endian: configured.memory_little_endian(),
            messages: configured.applications.iter().flat_map(|application| application.messages.clone()).collect(),
            ..Self::default()
        }
    }

    /// Act on `quirks`, a task's own set: every part of a task shares one
    /// log of the quirks acted on.
    pub(crate) fn with_quirks(mut self, quirks: crate::QuirkSet) -> Self {
        self.quirks = quirks;
        self
    }

    /// Authorize every connection the session opens with the project's
    /// access key for the device.
    pub(crate) fn with_access_key(mut self, access_key: Option<u32>) -> Self {
        self.access_key = access_key;
        self
    }

    /// The individual address the device is loaded under.
    pub(crate) fn at(mut self, address: zweidraehte_proto::address::IndividualAddress) -> Self {
        self.individual_address = Some(address);
        self
    }

    /// How the device behind the session's connection said it is managed
    /// ([`management_style`]).
    pub(crate) fn managed(mut self, style: Option<ManagementStyle>) -> Self {
        self.management_style = style;
        self
    }

    /// How the device says it is managed, where its mask leaves that to
    /// the device.
    pub(crate) fn management_style(&self) -> Option<ManagementStyle> {
        self.management_style
    }

    /// How the session's connections are secured.
    pub(crate) fn credential(&self) -> &Credential {
        &self.credential
    }

    /// Device quirks identified so far.
    pub(crate) fn quirks(&self) -> &crate::QuirkSet {
        &self.quirks
    }

    /// Take on the quirks a task learned of only from the device itself.
    pub(crate) fn adopt_quirks(&mut self, more: &crate::QuirkSet) {
        self.quirks.adopt(more);
    }

    /// Key used to cache a property description.
    ///
    /// A property addressed by object type is described for the type: every
    /// instance of an object type has the same properties, so what one
    /// instance told holds for the next and is not asked again. A property
    /// addressed by index is described for that one object.
    pub(crate) fn descriptor_key(object: ObjectSelector, pid: u16) -> (ObjectSelector, u16) {
        let object = match object {
            ObjectSelector::Type { object_type, .. } => ObjectSelector::Type { object_type, occurrence: 0 },
            indexed @ ObjectSelector::Index(_) => indexed,
        };

        (object, pid)
    }

    /// Whether the session's connections are secured.
    pub fn is_secure(&self) -> bool {
        self.credential.is_secure()
    }

    /// Adopt a connection opened and prepared outside the interpreter.
    pub fn connected(&mut self, facts: ConnectionFacts) {
        self.connection = Connection::Open(facts);
    }

    /// Whether the session holds an open connection.
    pub fn is_connected(&self) -> bool {
        self.connection.facts().is_some()
    }
}

/// Maximum data in a standard memory-service APDU. Its three-byte service header
/// leaves 12 data bytes.
pub(crate) const SHORT_MEMORY_SERVICE: u16 = 12;

/// The key every level of an unprotected device holds: it grants such a
/// device's best access level.
pub(crate) const NO_ACCESS_KEY: u32 = 0xFFFF_FFFF;
/// The worst access level a download may run at.
pub(crate) const DOWNLOAD_LEVEL: u8 = 2;

/// The access level a connection was granted, and the key that granted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Granted {
    pub level: u8,
    pub key: u32,
}

/// Authorize a freshly opened connection-oriented connection with the
/// project's access key. `None` where there is nothing to authorize: the
/// project holds no key, or the mask has no access levels.
///
/// A device grants an access level per connection, so every connection a
/// download opens asks again, whatever it is opened for. The keys are
/// asked in turn until one grants the download level: the project's, the
/// unset key (a device that was never locked, or was unlocked since), and
/// the project's with its octets reversed for a device that may hold it
/// so. Where none does, the connection is left under the best of them.
pub(crate) async fn authorize_connection<D: DeviceManagement>(
    device: &mut D,
    profile: &DeviceProfile,
    project_key: Option<u32>,
    quirks: &crate::QuirkSet,
) -> AccessResult<Option<Granted>> {
    if profile.authorize_levels() == 0 {
        return Ok(None);
    }

    ask_access_level(device, project_key, quirks).await
}

/// Ask a device for the access level the project's key grants, whatever
/// its mask says of access levels ([`authorize_connection`] for the keys
/// and their order). `None` where the project holds no key.
pub(crate) async fn ask_access_level<D: DeviceManagement>(
    device: &mut D,
    project_key: Option<u32>,
    quirks: &crate::QuirkSet,
) -> AccessResult<Option<Granted>> {
    let Some(project_key) = project_key.filter(|key| *key != NO_ACCESS_KEY) else {
        return Ok(None);
    };

    let mut best = None::<Granted>;
    let mut asked = None;

    for attempt in 0..3 {
        let key = match attempt {
            0 => project_key,
            1 => NO_ACCESS_KEY,
            // The quirk is consulted only once the keys as the project
            // has them did not do, so that it is reported only where it
            // came into play.
            _ => {
                let reversed = project_key.swap_bytes();
                if reversed == project_key || !quirks.applies(crate::Quirk::AccessKeyOctetsReversed) {
                    break;
                }

                reversed
            }
        };

        let granted = Granted { level: device.authorize(key).await?, key };

        asked = Some(key);

        if granted.level <= DOWNLOAD_LEVEL {
            return Ok(Some(granted));
        }

        if best.is_none_or(|best| granted.level < best.level) {
            best = Some(granted);
        }
    }

    let mut best = best.expect("the project's key is always asked");

    if asked != Some(best.key) {
        best.level = device.authorize(best.key).await?;
    }

    Ok(Some(best))
}

impl<D: DeviceManagement> Target<'_, D> {
    pub(crate) async fn connect(&mut self) -> Outcome<ConnectionFacts> {
        if let Some(facts) = self.session.connection.facts() {
            return Ok(facts);
        }

        // The wait is spent once, also where the connect then fails.
        if let Connection::Restarting { milliseconds } = std::mem::take(&mut self.session.connection) {
            self.device.delay(milliseconds).await;
        }

        self.session.reception.wake(self.device, &self.session.credential).await;
        let facts = self.device.connect(false, &self.session.credential).await?;
        self.session.reception.opened(&self.session.credential);
        self.session.connection = Connection::Open(facts);

        // A connection is open for its user only once the device has
        // named its mask and, secured, agreed on a sequence number. One
        // that fails at either is closed again and not left half open:
        // nothing may be sent on it, and the device should not keep it.
        if let Err(error) = self.settle(facts).await {
            let _ = self.disconnect().await;

            return Err(error);
        }

        Ok(facts)
    }

    /// Open a connection in the middle of a procedure, with or without a
    /// transport connection, under the session's credential. It is
    /// secured like the one it replaces and owes nothing else: the device
    /// is known, and no access level is asked for.
    pub(crate) async fn reopen(&mut self, connectionless: bool) -> Outcome<ConnectionFacts> {
        self.session.reception.wake(self.device, &self.session.credential).await;
        let facts = self.device.connect(connectionless, &self.session.credential).await?;
        self.session.reception.opened(&self.session.credential);
        self.session.connection = Connection::Open(facts);

        if self.session.is_secure()
            && let Err(error) = self.device.synchronize().await
        {
            let _ = self.disconnect().await;

            return Err(error.into());
        }

        Ok(facts)
    }

    /// Setup required before a newly opened connection can execute procedure
    /// controls.
    async fn settle(&mut self, facts: ConnectionFacts) -> Outcome {
        device_mask_id(self.device, facts).await?;
        self.session.management_style = management_style(self.device, &self.profile, facts.max_apdu).await;

        // A secured session agrees on its sequence number before any
        // procedure service.
        if self.session.is_secure() {
            self.device.synchronize().await?;
        }

        // An access level is the connection's, and ends with it: a new
        // connection is authorized anew.
        authorize_connection(self.device, &self.profile, self.session.access_key, &self.session.quirks).await?;

        Ok(())
    }

    /// Open the session's connection again for a task that goes on with
    /// the device after its procedure ended the connection.
    ///
    /// The device is known and is not asked for its mask again. It is
    /// asked how it is managed, synchronised with where the session is
    /// secured, and authorized, as on every connection.
    pub(crate) async fn resume(&mut self) -> AccessResult<()> {
        if self.session.is_connected() {
            return Ok(());
        }

        let facts = self.device.connect(false, &self.session.credential).await?;
        self.session.management_style = management_style(self.device, &self.profile, facts.max_apdu).await;

        if self.session.is_secure() {
            self.device.synchronize().await?;
        }

        authorize_connection(self.device, &self.profile, self.session.access_key, &self.session.quirks).await?;
        self.session.connected(facts);

        Ok(())
    }

    /// Close the connection to a restarting device and wait `seconds`
    /// before the next connect.
    ///
    /// The device has taken the restart. A device that carries the connection
    /// of the tool can be gone before the connection to it is closed, which
    /// says nothing about the restart.
    // TODO: count the time controls without device traffic take against
    // the wait.
    async fn restarting(&mut self, seconds: u32) -> Outcome {
        let _ = self.disconnect().await;
        self.session.connection = Connection::Restarting { milliseconds: seconds * 1000 };

        Ok(())
    }

    /// Close the connection. What was learned about the device through it
    /// is forgotten: object types, descriptions by index, the IO list,
    /// relative bases and device control. Descriptions by type remain.
    /// The access level goes with the connection too: the next connect
    /// authorizes again, for every device and not only the products known
    /// to need it.
    pub(crate) async fn disconnect(&mut self) -> Outcome {
        // A device still restarting keeps its wait: nothing is open.
        let closed = if self.session.is_connected() {
            self.session.connection = Connection::Closed;
            let closed = self.device.disconnect().await;
            self.session.reception.release(self.device).await;

            closed
        } else {
            Ok(())
        };

        self.session.scanned_types.clear();
        self.session.io_list = None;
        self.session.relative_bases.clear();
        self.session.descriptors.retain(|(object, _), _| matches!(object, ObjectSelector::Type { .. }));
        self.session.device_control = None;

        Ok(closed?)
    }

    /// Capabilities reported at connection time, or `None` if disconnected.
    pub(crate) fn facts(&self) -> Option<ConnectionFacts> {
        self.session.connection.facts()
    }

    /// Current APDU limit, including any fallback to shorter frames since connection
    /// setup.
    pub(crate) fn max_apdu(&self) -> u16 {
        let opened = self.session.connection.facts().map_or(15, |facts| facts.max_apdu);
        self.device.carried_apdu().map_or(opened, |carried| carried.min(opened))
    }

    /// The length a service is chosen by: the connection's frames before
    /// any security envelope.
    ///
    /// The choice between services (extended property services or a
    /// located index, a standard or a long frame) is sized by the length
    /// the device and the way take, which on a secured connection still
    /// holds the envelope. Chosen by what is left inside it, a secured
    /// device on a 40-octet frame would have its 18-octet key table
    /// elements written at a located index rather than by type. What is
    /// sent is still sized by
    /// [`max_apdu`](Self::max_apdu).
    pub(crate) fn service_apdu(&self) -> u16 {
        let carried = self.max_apdu();

        if carried <= 15 { carried } else { carried + self.device.envelope() }
    }

    /// Read device memory by the service this device and connection call
    /// for (`read_device_memory`).
    pub(crate) async fn read_memory(
        &mut self,
        space: crate::access::MemorySpace,
        address: u32,
        count: u32,
    ) -> AccessResult<Vec<u8>> {
        let max_apdu = self.max_apdu();

        if self.standard_memory_only(address, count as usize) {
            return self.device.read_memory(space, address, count, false).await;
        }

        let read = read_device_memory(self.device, &self.profile, max_apdu, space, address, count).await;

        match read {
            Err(_) if self.falls_back_to_standard_memory(address, count as usize) => {
                self.device.read_memory(space, address, count, false).await
            }
            read => read,
        }
    }

    /// Whether the device's memory is reached by its extended services:
    /// its mask has them, and none has failed on a device that then takes
    /// the standard ones.
    pub(crate) fn extended_memory(&self) -> bool {
        self.profile.supports_memory_extended_services() && !self.session.standard_memory_only
    }

    /// Whether `length` octets at `address` are read and written by the
    /// standard services although the mask has the extended ones: after
    /// one of those failed, for memory the standard services reach.
    fn standard_memory_only(&self, address: u32, length: usize) -> bool {
        self.session.standard_memory_only && u64::from(address) + length as u64 <= 0x1_0000
    }

    /// After an extended memory service failed on `length` octets at
    /// `address`: whether the device is one that is then read and written
    /// as a device without those services, which it is for the rest of
    /// the session.
    ///
    /// An absolute location ending beyond 64 KiB keeps its failure: the
    /// procedure named an address only the extended services reach as
    /// given. So does a failed standard service: there is nothing to fall
    /// back to.
    pub(crate) fn falls_back_to_standard_memory(&mut self, address: u32, length: usize) -> bool {
        self.falls_back_from_extended_memory(u64::from(address) + length as u64 <= 0x1_0000)
    }

    /// As [`Self::falls_back_to_standard_memory`], for an access that can
    /// be made without the extended services (`possible`) wherever it
    /// lies.
    pub(crate) fn falls_back_from_extended_memory(&mut self, possible: bool) -> bool {
        if !self.extended_memory()
            || !possible
            || !self.session.quirks.applies(crate::Quirk::StandardMemoryAfterFailedExtended)
        {
            return false;
        }

        self.session.standard_memory_only = true;
        true
    }

    /// Write `data` to device memory, verified or not: by the extended
    /// memory service where the device has it, whatever a frame carries.
    /// It is for single values a task sets outside a load procedure; the
    /// procedure's own writes split, compare and verify in
    /// `ProcedureRun::write_memory`.
    pub(crate) async fn write_memory(
        &mut self,
        space: crate::access::MemorySpace,
        address: u32,
        data: &[u8],
        verify: bool,
    ) -> AccessResult<()> {
        let extended = self.extended_memory();

        match self.device.write_memory(space, address, data, verify, extended).await {
            Err(_) if extended && self.falls_back_to_standard_memory(address, data.len()) => {
                self.device.write_memory(space, address, data, verify, false).await
            }
            written => written,
        }
    }
}

// ================================================================================
// Execution
// ================================================================================

/// Run `procedure` against `device`, updating `image` with what the device
/// reports.
pub async fn execute<D: DeviceManagement>(
    procedure: &Procedure,
    image: &mut Image,
    profile: &DeviceProfile,
    property_types: &PropertyTypes,
    device: &mut D,
    options: ExecutionOptions,
) -> Result<Executed, ExecutionError> {
    let mut session = Session::new(options.credential);
    session.quirks = options.quirks;
    session.individual_address = options.individual_address;
    session.memory_little_endian = options.memory_little_endian;
    session.reception = FastReception::of(options.receives_slowly);

    if let Some(facts) = options.connection {
        session.connected(facts);
    }

    let mut target = Target::new(device, profile.clone(), Arc::new(property_types.clone()), session);
    target.execute(procedure, image, &mut |_, _, _| {}).await
}

impl<D: DeviceManagement> Target<'_, D> {
    /// Run `procedure`, keeping what it learns about the device for
    /// whatever follows. `progress` hears of each control before it runs:
    /// its index, the procedure's length and what it does.
    pub async fn execute(
        &mut self,
        procedure: &Procedure,
        image: &mut Image,
        progress: &mut dyn FnMut(usize, usize, crate::ProcedureStep),
    ) -> Result<Executed, ExecutionError> {
        let mut run = ProcedureRun::new(self, image);
        let length = procedure.controls().len();

        for (index, control) in procedure.controls().iter().enumerate() {
            if control.secure_only() && !run.target.session.is_secure() {
                continue;
            }

            progress(index, length, crate::ProcedureStep::of(control));

            run.attempt(index, control).await?;
        }

        Ok(Executed { connection_open: run.target.session.is_connected() })
    }
}

impl<'a, 't, D: DeviceManagement> ProcedureRun<'a, 't, D> {
    fn new(target: &'a mut Target<'t, D>, image: &'a mut Image) -> Self {
        Self {
            target,
            image,
            variables: Variables::default(),
            tolerances: Vec::new(),
            fills: Vec::new(),
            held: Vec::new(),
            compared: Vec::new(),
            comparisons_hold: false,
        }
    }
}

/// The first of a control's `OnError` entries for the cause of `failure`.
fn handler_of<'h>(handlers: &'h [OnError], failure: &Failure) -> Option<&'h OnError> {
    let cause = failure.kind.cause()?;

    handlers.iter().find(|handler| handler.cause == cause)
}

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    /// Run `control`, the one at `index`. A failure the procedure handles is
    /// none.
    async fn attempt(&mut self, index: usize, control: &Control) -> Result<(), ExecutionError> {
        let Err(failure) = self.run_control(control).await else { return Ok(()) };

        let handlers = control.as_record().map(LoadControl::on_errors).unwrap_or_default();
        if self.handled(handlers, control, &failure) {
            return Ok(());
        }

        // The manufacturer's text says what to do about the failure, ours what
        // was found; neither replaces the other.
        let message = match self.authored_message(handlers, &failure) {
            Some(authored) => format!("{authored} ({})", failure.message),
            None => failure.message,
        };

        Err(ExecutionError { kind: failure.kind, control: index, message })
    }

    /// The program's own text for `failure`, where the entry for its cause
    /// names one.
    fn authored_message(&self, handlers: &[OnError], failure: &Failure) -> Option<&str> {
        let id = handler_of(handlers, failure)?.message_ref.as_deref()?;

        self.target.session.messages.get(id).map(|text| text.trim()).filter(|text| !text.is_empty())
    }

    /// Whether the control's handlers or the legacy error map absorb `failure`.
    fn handled(&self, handlers: &[OnError], control: &Control, failure: &Failure) -> bool {
        if !handlers.is_empty() {
            return handler_of(handlers, failure).is_some_and(|handler| handler.ignore == Some(true));
        }

        // Without handlers, the procedure's declared tolerances decide: the
        // first one that covers this control and names the failure.
        let ExecutionErrorKind::Access(kind) = failure.kind else { return false };

        let indexed_write = match control.as_record() {
            Some(LoadControl::LdCtrlWriteProp(write)) if write.obj_type.is_none() => Some(write.verify),
            _ => None,
        };

        let lookup = |kind: AccessErrorKind| {
            self.tolerances
                .iter()
                .find(|tolerance| {
                    tolerance.failure == kind
                        && match tolerance.scope {
                            ToleranceScope::EveryControl => true,
                            ToleranceScope::UnverifiedIndexedPropertyWrites => indexed_write == Some(false),
                        }
                })
                .map(|tolerance| tolerance.tolerated)
        };

        // An index-addressed property write finds a missing property before
        // it writes. A procedure that tolerates the write being refused means
        // that case as well.
        let missing_property = indexed_write.is_some() && kind == AccessErrorKind::ResourceNotFound;
        lookup(kind)
            .or_else(|| missing_property.then(|| lookup(AccessErrorKind::WriteProtected)).flatten())
            .unwrap_or(false)
    }
}

/// A failure the procedure declared it tolerates, or one it declared to
/// stay a failure, on the controls of `scope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tolerance {
    scope: ToleranceScope,
    failure: AccessErrorKind,
    tolerated: bool,
}

/// Declare how `failure` on the controls of `scope` is taken from here on:
/// tolerated, a failure, or (`None`) as if never declared. A later
/// declaration for the same scope and failure replaces the earlier one.
fn declare(tolerances: &mut Vec<Tolerance>, scope: ToleranceScope, failure: AccessErrorKind, tolerated: Option<bool>) {
    tolerances.retain(|known| !(known.scope == scope && known.failure == failure));

    if let Some(tolerated) = tolerated {
        tolerances.push(Tolerance { scope, failure, tolerated });
    }
}

/// The number a `LdCtrlMapError` in Master Data's mask procedures names a
/// refused write by: the procedures tolerate it around property writes a
/// device may not accept.
const REFUSED_WRITE: u32 = 3_221_498_632;

/// The failure a `LdCtrlMapError` names by number.
// TODO: other numbers. The value above is the only one Master Data and
// the products seen so far carry; a map naming any other tolerates nothing.
fn named_failure(number: u32) -> Option<AccessErrorKind> {
    (number == REFUSED_WRITE).then_some(AccessErrorKind::WriteProtected)
}

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    async fn run_control(&mut self, control: &Control) -> Outcome {
        let Some(record) = control.as_record() else {
            match control.as_internal() {
                Some(InternalAction::Tolerate { failure, scope, tolerated }) => {
                    declare(&mut self.tolerances, *scope, *failure, tolerated.then_some(true));
                }
                // The device was just reset to factory data. Where it shows
                // that it holds that data, the data is known device content.
                // Deciding whether the device holds its factory data means
                // reading it over the bus. That read belongs in the body of
                // the arm, where it is visible, rather than in a match
                // guard, so the nested `if` is kept on purpose.
                #[allow(clippy::collapsible_match)]
                Some(InternalAction::FactoryDataOptimization { erase_code, restored }) => {
                    if self.holds_factory_data(&restored.proof, *erase_code).await? {
                        let held =
                            restored.segments.iter().map(|segment| (*segment.location(), segment.data().to_vec()));
                        self.held.extend(held);
                    }
                }
                // Reporting a credential is the caller's bookkeeping.
                _ => {}
            }

            return Ok(());
        };

        // Every active control but the connection controls needs a connection.
        if control.is_active() && !control.is_connect() && !control.is_disconnect() {
            self.target.connect().await?;
        }

        match record {
            LoadControl::LdCtrlConnect(_) => {
                self.target.connect().await?;
            }
            LoadControl::LdCtrlDisconnect(_) => self.target.disconnect().await?,
            // A restarting device drops its connection; the next control
            // reconnects once the restart time has passed.
            LoadControl::LdCtrlRestart(_) => {
                self.target.device.restart().await?;
                self.target.restarting((self.target.profile.restart_time() / 1000).max(3)).await?;
            }
            // Some devices take the master resets that erase links (5) and
            // parameters (6) as a function of their first application object
            // instead, and do not restart for it.
            LoadControl::LdCtrlMasterReset(reset)
                if reset.channel_number == 0
                    && matches!(reset.erase_code, 5 | 6)
                    && self.target.session.quirks.applies(crate::Quirk::MasterResetAsApplicationFunction) =>
            {
                let object = ObjectSelector::Index(u16::from(self.target.profile.first_app_object_index()));

                let argument = if reset.erase_code == 5 { 0x10 } else { 0x04 };

                self.target.device.function_property(object, RESET_FUNCTION, &[argument], false).await?;
                self.target.device.delay(200).await;
            }
            LoadControl::LdCtrlMasterReset(reset) => {
                let seconds = self.target.device.master_reset(reset.erase_code, reset.channel_number).await?;
                self.target.restarting(u32::from(seconds).max(3)).await?;
            }
            LoadControl::LdCtrlDelay(delay) => self.target.device.delay(u32::from(delay.milli_seconds)).await,
            LoadControl::LdCtrlSetControlVariable(variable) => {
                let value = variable.value;

                match variable.name.as_str() {
                    "EnableSegmentWrite" => self.variables.segment_write = value,
                    // A known switch that no write path consults: setting it
                    // changes nothing.
                    "EnableVerifyOnWriteDirect" => {}
                    "EnableOptimisticWrite" => self.variables.optimistic_write = value,
                    "EnableMemoryAutoVerify" => self.variables.memory_auto_verify = Some(value),
                    other => return Err(Failure::unsupported(format!("control variable {other}"))),
                }
            }
            // A map to zero tolerates the failure it names, a map to the same
            // number withdraws an earlier map, and a map to another number
            // keeps the failure one.
            // TODO: `LdCtrlFilter`, which narrows a map to one kind of control;
            // no procedure seen so far sets it, and a map that does is skipped.
            LoadControl::LdCtrlMapError(map) => {
                if let Some(failure) = named_failure(map.original_error)
                    && map.ld_ctrl_filter.unwrap_or(0) == 0
                {
                    let tolerated = (map.mapped_error != map.original_error).then_some(map.mapped_error == 0);
                    declare(&mut self.tolerances, ToleranceScope::EveryControl, failure, tolerated);
                }
            }
            LoadControl::LdCtrlDeclarePropDesc(declaration) => {
                let object = property::selector(declaration.obj_idx, declaration.obj_type, declaration.occurrence)?;
                let pdt = crate::PropertyDataType::from_name(&declaration.prop_type)
                    .ok_or_else(|| Failure::invalid(format!("unknown property type {}", declaration.prop_type)))?;
                let key = Session::descriptor_key(object, declaration.prop_id);
                self.target.session.descriptors.insert(key, Descriptor { pdt: pdt.0 });
            }
            LoadControl::LdCtrlClearCachedObjectTypes(_) => {
                self.target.session.scanned_types.clear();
                self.target.session.io_list = None;
            }
            LoadControl::LdCtrlProgressText(_) | LoadControl::LdCtrlMerge(_) => {}

            LoadControl::LdCtrlUnload(_)
            | LoadControl::LdCtrlLoad(_)
            | LoadControl::LdCtrlLoadCompleted(_)
            | LoadControl::LdCtrlAbsSegment(_)
            | LoadControl::LdCtrlRelSegment(_)
            | LoadControl::LdCtrlTaskSegment(_)
            | LoadControl::LdCtrlTaskPtr(_)
            | LoadControl::LdCtrlTaskCtrl1(_)
            | LoadControl::LdCtrlTaskCtrl2(_)
            | LoadControl::LdCtrlMaxLength(_) => self.drive_load_state_machine(control, record).await?,

            LoadControl::LdCtrlWriteMem(write) => self.write_mem(write).await?,
            LoadControl::LdCtrlWriteRelMem(write) => self.write_rel_mem(write).await?,
            LoadControl::LdCtrlLoadImageMem(load) => self.load_image_mem(load).await?,
            LoadControl::LdCtrlLoadImageRelMem(load) => self.load_image_rel_mem(load).await?,
            LoadControl::LdCtrlCompareMem(comparison) => self.compare_mem(comparison).await?,
            LoadControl::LdCtrlCompareRelMem(comparison) => self.compare_rel_mem(comparison).await?,

            LoadControl::LdCtrlWriteProp(write) => self.write_prop(write).await?,
            LoadControl::LdCtrlLoadImageProp(load) => self.load_image_prop(load).await?,
            LoadControl::LdCtrlCompareProp(comparison) => self.compare_prop(comparison).await?,
            LoadControl::LdCtrlInvokeFunctionProp(invoke) => self.invoke_function(invoke).await?,
            LoadControl::LdCtrlReadFunctionProp(read) => self.read_function(read).await?,
            LoadControl::LdCtrlClearLCFilterTable(clear) => self.clear_filter_table(clear).await?,

            LoadControl::Choose(_) => return Err(Failure::invalid("an unexpanded choose")),
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests;
