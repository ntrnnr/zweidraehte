//! Which management services a procedure takes, worked out without a device.
//!
//! The interpreter decides much of what goes over the bus only while it
//! runs: which object has which index, how wide a property is, by which
//! service memory is written and whether it is read back. So the way to know
//! the services of a procedure is to run it. A rehearsal does, with the very
//! code that loads a device, against an assumed one that notes down each
//! service and answers it.
//!
//! What a device answers steers what follows, so the assumed one has to have
//! some answer to everything:
//!
//! - It takes every service, and its load state machines go where they are
//!   told to.
//! - It holds what the procedure compares it with.
//! - It holds nothing else of the image: memory reads as erased (FFh), and a
//!   property as zero, until the procedure writes it.
//! - It allocates relative memory at addresses made up here. A service that
//!   reaches such memory says which object it belongs to.
//! - It lists the objects its mask places, followed by the others the
//!   procedure names.
//!
//! A real device can differ in each of these, and a real load does more than
//! its procedure: it looks at the device before, and leaves out what it finds
//! there. A service here is also one request of the interpreter. The access
//! to a real bus splits one that does not fit a frame, and adds the reading
//! back of a verified write.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::ops::Range;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_proto::messages::apdu::secure;

use super::memory::image_space;
use super::property::image_location;
use super::{ExecutionError, FastReception, ProcedureRun, PropertyTypes, Session, TABLE_REFERENCE, Target, inline};
use crate::access::{
    AccessResult, ConnectionFacts, Credential, DeviceManagement, MemorySpace, ObjectSelector, PropertyDescription,
};
use crate::build::key_octets;
use crate::factory::FactoryProof;
use crate::location::{AddressSpace, ResourceLocation};
use crate::procedure::{Control, InternalAction, Procedure};
use crate::profile::{DeviceAccess, DeviceProfile, ResourceName};
use crate::provider::Device;
use crate::{Build, Image};

// ================================================================================
// Services
// ================================================================================

/// Memory a service reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPlace {
    pub space: MemorySpace,
    pub address: u32,
    /// Whether the extended memory service is used, which addresses all
    /// memory by one number.
    pub extended: bool,
    /// The object whose relative memory it is, by its index, and the offset
    /// in there. `address` is made up then.
    pub relative: Option<(u16, u32)>,
}

/// A property a service reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertyPlace {
    /// The object as the service names it.
    pub object: ObjectSelector,
    /// The type of that object, where it is known.
    pub object_type: Option<u16>,
    pub property: u16,
}

/// One request of the interpreter to the device, or a wait between two.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Service {
    Connect {
        connectionless: bool,
    },
    Disconnect,
    /// Agree on the sequence numbers of a secured connection.
    Synchronize,
    /// Ask for the access level of a key. The key is not kept here.
    Authorize,
    ReadMemory {
        memory: MemoryPlace,
        length: u32,
    },
    WriteMemory {
        memory: MemoryPlace,
        data: Vec<u8>,
        verify: bool,
    },
    /// Element 0 is the number of elements.
    ReadProperty {
        property: PropertyPlace,
        start: u16,
        count: u16,
    },
    WriteProperty {
        property: PropertyPlace,
        start: u16,
        count: u16,
        data: Vec<u8>,
    },
    DescribeProperty {
        property: PropertyPlace,
    },
    /// Invoke a function property, or read its state.
    CallFunction {
        property: PropertyPlace,
        data: Vec<u8>,
        read: bool,
    },
    KeepFastReception {
        seconds: u8,
    },
    Restart,
    MasterReset {
        erase_code: u8,
        channel: u8,
    },
    /// Set the access key of a level. The key is not kept here.
    WriteKey {
        level: u8,
    },
    /// Set the tool key, which is not kept here.
    WriteToolKey,
    ReadAdc {
        channel: u8,
        count: u8,
    },
    /// Nothing is sent for this long.
    Wait {
        milliseconds: u32,
    },
}

impl Service {
    /// What the specification calls the service. `None` for a wait.
    pub fn name(&self) -> Option<&'static str> {
        let by_type = |property: &PropertyPlace| matches!(property.object, ObjectSelector::Type { .. });

        Some(match self {
            Self::Connect { connectionless: false } => "T_Connect",
            // Without a connection the first request is that for the mask.
            Self::Connect { connectionless: true } => "A_DeviceDescriptor_Read",
            Self::Disconnect => "T_Disconnect",
            Self::Synchronize => "S-A_Sync_Req",
            Self::Authorize => "A_Authorize_Request",
            Self::ReadMemory { memory, .. } => match memory.space {
                _ if memory.extended => "A_MemoryExtended_Read",
                MemorySpace::Standard => "A_Memory_Read",
                MemorySpace::User => "A_UserMemory_Read",
                MemorySpace::LcFilter => "A_FilterTable_Read",
                MemorySpace::LcSlave => "A_RouterMemory_Read",
            },
            Self::WriteMemory { memory, .. } => match memory.space {
                _ if memory.extended => "A_MemoryExtended_Write",
                MemorySpace::Standard => "A_Memory_Write",
                MemorySpace::User => "A_UserMemory_Write",
                MemorySpace::LcFilter => "A_FilterTable_Write",
                MemorySpace::LcSlave => "A_RouterMemory_Write",
            },
            Self::ReadProperty { property, .. } if by_type(property) => "A_PropertyExtValue_Read",
            Self::ReadProperty { .. } => "A_PropertyValue_Read",
            Self::WriteProperty { property, .. } if by_type(property) => "A_PropertyExtValue_WriteCon",
            Self::WriteProperty { .. } => "A_PropertyValue_Write",
            Self::DescribeProperty { property } if by_type(property) => "A_PropertyExtDescription_Read",
            Self::DescribeProperty { .. } => "A_PropertyDescription_Read",
            Self::CallFunction { property, read: false, .. } if by_type(property) => "A_FunctionPropertyExtCommand",
            Self::CallFunction { read: false, .. } => "A_FunctionPropertyCommand",
            Self::CallFunction { property, read: true, .. } if by_type(property) => "A_FunctionPropertyExtState_Read",
            Self::CallFunction { read: true, .. } => "A_FunctionPropertyState_Read",
            Self::KeepFastReception { .. } => "A_FunctionPropertyExtCommand",
            Self::Restart | Self::MasterReset { .. } => "A_Restart",
            Self::WriteKey { .. } => "A_Key_Write",
            // The tool key is a property of the security object.
            Self::WriteToolKey => "A_PropertyExtValue_WriteCon",
            Self::ReadAdc { .. } => "A_ADC_Read",
            Self::Wait { .. } => return None,
        })
    }

    /// The memory or the property the service names. A property is named
    /// from its first octet on; which of its elements are meant is in the
    /// service.
    pub fn location(&self) -> Option<ResourceLocation> {
        match self {
            Self::ReadMemory { memory, .. } | Self::WriteMemory { memory, .. } => Some(match memory.relative {
                Some((object, offset)) => ResourceLocation::relative_memory(object, offset),
                None => ResourceLocation::memory(image_space(memory.space), memory.address),
            }),
            Self::ReadProperty { property, .. }
            | Self::WriteProperty { property, .. }
            | Self::DescribeProperty { property }
            | Self::CallFunction { property, .. } => Some(image_location(property.object, property.property, 0)),
            _ => None,
        }
    }

    /// The octets sent to the device, or `None` for a service that has none.
    pub fn data(&self) -> Option<&[u8]> {
        match self {
            Self::WriteMemory { data, .. } | Self::WriteProperty { data, .. } | Self::CallFunction { data, .. } => {
                Some(data)
            }
            _ => None,
        }
    }

    /// Which of the octets in [`data`](Self::data) are keys, or what a key
    /// can be had from.
    pub fn key_octets(&self) -> Vec<Range<u32>> {
        let Self::WriteProperty { property, start, count, data } = self else { return Vec::new() };
        let Some(object_type) = property.object_type else { return Vec::new() };

        // The number of elements is no key.
        if *start == 0 {
            return Vec::new();
        }

        let size = data.len() as u32;
        let offset = u32::from(*start - 1) * (size / u32::from((*count).max(1)));

        key_octets(&ResourceLocation::property(object_type, 0, property.property, offset), size)
    }
}

// ================================================================================
// The rehearsal
// ================================================================================

/// What is known of the way to the device.
///
/// Exhaustive by design: a rehearsal has to be told each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RehearsalConditions {
    /// Whether the device is loaded under Data Secure.
    pub secure: bool,
    /// Whether the project has an access key for the device, which every
    /// connection asks for a level with.
    pub has_access_key: bool,
    /// The longest APDU that connections to the device carried so far. The
    /// longest its mask can have, where there was none.
    pub max_apdu: Option<u16>,
}

/// The services of each control of a procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rehearsal {
    /// One for each control, up to the one the rehearsal stopped at.
    pub steps: Vec<RehearsedStep>,
    /// Why the procedure did not get to its end.
    pub stopped: Option<ExecutionError>,
    /// The longest APDU the connection was taken to carry.
    pub max_apdu: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RehearsedStep {
    pub services: Vec<Service>,
    /// The control is only for a secured connection, and this is none.
    pub is_skipped: bool,
}

/// Run the procedure of `build` against an assumed device in place of
/// `device`. Nothing is sent anywhere, and `build` stays as it is.
///
/// As in a load, the device is connected to before the procedure starts, so
/// its first connect takes no service.
pub fn rehearse(
    device: &Device,
    build: &Build,
    profile: &DeviceProfile,
    property_types: Arc<PropertyTypes>,
    conditions: RehearsalConditions,
) -> Rehearsal {
    let max_apdu = assumed_apdu(device, profile, conditions);
    let Some(procedure) = &build.procedure else {
        return Rehearsal { steps: Vec::new(), stopped: None, max_apdu };
    };

    // The keys take no part in what is sent, only in how it is secured. So
    // the session gets some that are none.
    let credential = if conditions.secure { Credential::secure([0; 16], None) } else { Credential::Plain };
    let mut session = Session::of(device, credential)
        .with_access_key(conditions.has_access_key.then_some(0))
        .at(device.individual_address);
    session.reception = FastReception::of(device.rf.receives_slowly());

    let image = build.image.clone().unwrap_or_default();

    perform(procedure, image, profile, property_types, session, max_apdu)
}

/// Run `procedure` in `session`, over a connection opened before.
fn perform(
    procedure: &Procedure,
    mut image: Image,
    profile: &DeviceProfile,
    property_types: Arc<PropertyTypes>,
    mut session: Session,
    max_apdu: u16,
) -> Rehearsal {
    let mut assumed = AssumedDevice::new(profile, procedure, &image, max_apdu, session.is_secure());
    session.connected(assumed.facts());
    assumed.is_open = true;

    let mut target = Target::new(&mut assumed, profile.clone(), property_types, session);
    let (steps, stopped) = finish(run(&mut target, procedure, &mut image));

    Rehearsal { steps, stopped, max_apdu }
}

async fn run(
    target: &mut Target<'_, AssumedDevice>,
    procedure: &Procedure,
    image: &mut Image,
) -> (Vec<RehearsedStep>, Option<ExecutionError>) {
    let mut run = ProcedureRun::new(target, image);
    run.comparisons_hold = true;
    let mut steps = Vec::new();

    for (index, control) in procedure.controls().iter().enumerate() {
        if control.secure_only() && !run.target.session.is_secure() {
            steps.push(RehearsedStep { services: Vec::new(), is_skipped: true });
            continue;
        }

        let done = run.attempt(index, control).await;
        steps.push(RehearsedStep { services: std::mem::take(&mut run.target.device.services), is_skipped: false });

        if let Err(error) = done {
            return (steps, Some(error));
        }
    }

    (steps, None)
}

/// The result of a future that has nothing to wait for: the assumed device
/// answers at once.
fn finish<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("the assumed device answers at once"),
    }
}

/// The longest APDU of a standard frame, and of any.
const STANDARD_APDU: u16 = 15;
const LONGEST_APDU: u16 = 254;

fn assumed_apdu(device: &Device, profile: &DeviceProfile, conditions: RehearsalConditions) -> u16 {
    if !profile.may_support_long_frames() {
        return STANDARD_APDU;
    }

    let longest = conditions.max_apdu.unwrap_or_else(|| {
        let frame = device.max_apdu.unwrap_or(LONGEST_APDU);

        frame.saturating_sub(if conditions.secure { secure::OVERHEAD as u16 } else { 0 })
    });

    longest.clamp(STANDARD_APDU, LONGEST_APDU)
}

// ================================================================================
// The assumed device
// ================================================================================

const LOAD_STATE_CONTROL: u16 = 5;
const OBJECT_TYPE: u16 = 1;
const DEVICE_CONTROL: u16 = 14;
const IO_LIST: u16 = 71;
/// The router object, and the type an object of no known type reports.
const ROUTER: u16 = 6;
const UNKNOWN_OBJECT: u16 = 0xFFFF;

/// The transitions of a load state machine that change what memory its
/// object has, and the kind of segment that is relative memory.
const SEGMENT_EVENT: u8 = 3;
const UNLOAD_EVENT: u8 = 4;
const RELATIVE_SEGMENT: u8 = 0x0B;

/// What erased memory reads as.
const ERASED: u8 = 0xFF;
/// Relative memory lies from here on, or behind what the image has at
/// absolute addresses.
const RELATIVE_MEMORY: u32 = 0x4000;
/// How much of an object's memory is laid out where nothing says its size.
const UNKNOWN_SIZE: u32 = 0x100;

/// Relative memory of one object.
struct Allocation {
    object: u16,
    base: u32,
    size: u32,
}

struct AssumedDevice {
    profile: DeviceProfile,
    /// The type of each object, by its index.
    objects: Vec<u16>,
    /// How much relative memory of an object the image and the procedure
    /// reach, by its index.
    reach: HashMap<u16, u32>,
    /// The width of the elements of a property, by the index of its object,
    /// as far as the procedure tells it.
    widths: HashMap<(u16, u16), u16>,
    max_apdu: u16,
    is_secure: bool,

    is_open: bool,
    memory: HashMap<(MemorySpace, u32), u8>,
    /// The elements that were written, one behind the other from the first.
    properties: HashMap<(u16, u16), Vec<u8>>,
    allocations: Vec<Allocation>,
    /// Where relative memory begins.
    relative_start: u32,
    /// The control and status addresses of the load state machines in
    /// memory, by their number.
    machines: BTreeMap<u8, (u32, u32)>,

    services: Vec<Service>,
}

impl AssumedDevice {
    fn new(profile: &DeviceProfile, procedure: &Procedure, image: &Image, max_apdu: u16, is_secure: bool) -> Self {
        let located = |name| {
            let location = profile.remote_resource(name)?.location?;

            (location.space() == AddressSpace::StandardMemory).then(|| location.start())
        };
        let machines = [
            (1, ResourceName::GroupAddressTableLoadControl, ResourceName::GroupAddressTableLoadStatus),
            (2, ResourceName::GroupAssociationTableLoadControl, ResourceName::GroupAssociationTableLoadStatus),
            (3, ResourceName::ApplicationLoadControl, ResourceName::ApplicationLoadStatus),
            (4, ResourceName::PeiprogLoadControl, ResourceName::PeiprogLoadStatus),
        ];

        let absolute = image.iter().filter(|segment| segment.location().space() == AddressSpace::StandardMemory);
        let absolute_end = absolute.map(|segment| segment.location().start().saturating_add(segment.size())).max();

        let mut device = Self {
            profile: profile.clone(),
            objects: objects(profile, procedure, image),
            reach: HashMap::new(),
            widths: HashMap::new(),
            max_apdu,
            is_secure,
            is_open: false,
            memory: HashMap::new(),
            properties: HashMap::new(),
            allocations: Vec::new(),
            relative_start: absolute_end.unwrap_or(0).max(RELATIVE_MEMORY),
            machines: machines
                .into_iter()
                .filter_map(|(machine, control, status)| Some((machine, (located(control)?, located(status)?))))
                .collect(),
            services: Vec::new(),
        };
        device.learn(procedure, image);
        device.start_up();

        device
    }

    fn facts(&self) -> ConnectionFacts {
        ConnectionFacts { descriptor: self.profile.mask_version(), max_apdu: self.max_apdu }
    }

    /// Take from the image and the procedure how much relative memory each
    /// object has, and how wide its properties are.
    fn learn(&mut self, procedure: &Procedure, image: &Image) {
        for segment in image.iter() {
            let location = segment.location();
            let end = location.start().saturating_add(segment.size());

            let object = match location.space() {
                AddressSpace::RelativeMemory => Some(location.object()),
                AddressSpace::RelativeMemoryByObjectType => self.index_of(location.object(), location.occurrence()),
                _ => None,
            };
            if let Some(object) = object {
                let reach = self.reach.entry(object).or_default();
                *reach = end.max(*reach);
            }
        }

        let first_app = u16::from(self.profile.first_app_object_index());

        for record in procedure.controls().iter().filter_map(Control::as_record) {
            let (Some(object), Some(used)) = (named_object(record), used_property(record)) else { continue };
            let Some(index) = self.resolve(object) else { continue };

            // The octets for a number of elements tell the width of one.
            let brought = used.inline.and_then(|digits| inline(digits).ok()).map(|octets| octets.len());
            let octets = brought.or_else(|| {
                let (segment, _) = image.find_either_view(&image_location(object, used.property, 0), first_app)?;

                image.get(segment).map(|segment| segment.data().len())
            });

            if let Some(octets) = octets
                && let Ok(width) = u16::try_from(octets / usize::from(used.count.max(1)))
                && width > 0
            {
                self.widths.entry((index, used.property)).or_insert(width);
            }
        }
    }

    /// What the device holds of its own accord as it starts.
    fn start_up(&mut self) {
        // It is managed by load state machines, where its mask leaves that
        // to the device. Read as erased, the octet would say otherwise.
        let style = self.profile.resource(ResourceName::ManagementStyle, DeviceAccess::Remote, None);
        if let Some(location) = style.and_then(|resource| resource.location)
            && location.space() == AddressSpace::StandardMemory
        {
            self.memory.insert((MemorySpace::Standard, location.start()), 0);
        }

        // A coupler that was asked to clear its filter table has done so.
        if let Some(cells) = self.profile.coupler_memory() {
            const CLEAR_REQUESTED: u8 = 0xFF;
            const CLEARED: u8 = 0x02;

            if let Some(state) = self.memory.get_mut(&(MemorySpace::LcFilter, cells.filter_table_state))
                && *state == CLEAR_REQUESTED
            {
                *state = CLEARED;
            }
        }
    }

    // ====================================================================
    // Objects
    // ====================================================================

    fn index_of(&self, object_type: u16, occurrence: u16) -> Option<u16> {
        let mut of_type = self.objects.iter().enumerate().filter(|(_, listed)| **listed == object_type);

        of_type.nth(usize::from(occurrence)).map(|(index, _)| index as u16)
    }

    fn resolve(&self, object: ObjectSelector) -> Option<u16> {
        match object {
            ObjectSelector::Index(index) => Some(index),
            ObjectSelector::Type { object_type, occurrence } => self.index_of(object_type, occurrence),
        }
    }

    fn place(&self, object: ObjectSelector, property: u16) -> PropertyPlace {
        let object_type = match object {
            ObjectSelector::Type { object_type, .. } => Some(object_type),
            ObjectSelector::Index(index) => {
                self.objects.get(usize::from(index)).copied().filter(|listed| *listed != UNKNOWN_OBJECT)
            }
        };

        PropertyPlace { object, object_type, property }
    }

    fn width(&self, index: u16, property: u16) -> u16 {
        self.widths.get(&(index, property)).copied().unwrap_or(1)
    }

    // ====================================================================
    // Memory
    // ====================================================================

    /// Where a memory service leads. User memory is the same memory by
    /// another service.
    fn cell(space: MemorySpace, address: u32, extended: bool) -> (MemorySpace, u32) {
        match space {
            _ if extended => (MemorySpace::Standard, address),
            MemorySpace::User => (MemorySpace::Standard, address),
            space => (space, address),
        }
    }

    fn memory_place(&self, space: MemorySpace, address: u32, extended: bool) -> MemoryPlace {
        let (cells, _) = Self::cell(space, address, extended);
        let relative = self
            .allocations
            .iter()
            .filter(|_| cells == MemorySpace::Standard)
            .find(|allocation| (allocation.base..allocation.base + allocation.size).contains(&address))
            .map(|allocation| (allocation.object, address - allocation.base));

        MemoryPlace { space, address, extended, relative }
    }

    /// Give `object` relative memory of its own, behind that of all others.
    fn allocate(&mut self, object: u16, size: u32) -> u32 {
        self.allocations.retain(|allocation| allocation.object != object);

        let ends = self.allocations.iter().map(|allocation| allocation.base + allocation.size);
        let base = ends.max().unwrap_or(self.relative_start);
        // An object of no size still has a place that no other has.
        self.allocations.push(Allocation { object, base, size: size.clamp(1, 0x0100_0000) });

        base
    }

    /// The base a table reference names. An object the procedure allocates
    /// nothing for has its memory from an earlier download.
    fn base(&mut self, object: u16) -> u32 {
        if let Some(allocation) = self.allocations.iter().find(|allocation| allocation.object == object) {
            return allocation.base;
        }

        let size = self.reach.get(&object).copied().unwrap_or(0).max(UNKNOWN_SIZE);

        self.allocate(object, size)
    }

    // ====================================================================
    // Load state machines
    // ====================================================================

    /// Take an event of the load state machine of `object`, and answer the
    /// state it leads to.
    fn drive(&mut self, object: Option<u16>, event: &[u8]) -> u8 {
        let transition = event.first().copied().unwrap_or_default();

        if let Some(object) = object {
            match event {
                [SEGMENT_EVENT, RELATIVE_SEGMENT, a, b, c, d, ..] => {
                    self.allocate(object, u32::from_be_bytes([*a, *b, *c, *d]));
                }
                [UNLOAD_EVENT, ..] => self.allocations.retain(|allocation| allocation.object != object),
                _ => {}
            }
        }

        super::lsm::expected(transition)
    }
}

impl DeviceManagement for AssumedDevice {
    async fn connect(&mut self, connectionless: bool, _credential: &Credential) -> AccessResult<ConnectionFacts> {
        self.services.push(Service::Connect { connectionless });
        self.is_open = true;

        Ok(self.facts())
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.services.push(Service::Disconnect);
        self.is_open = false;

        // Verify mode ends with the connection (03/05/01 4.2.14.7).
        self.properties.remove(&(0, DEVICE_CONTROL));

        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.is_open
    }

    async fn synchronize(&mut self) -> AccessResult<()> {
        if self.is_secure {
            self.services.push(Service::Synchronize);
        }

        Ok(())
    }

    async fn read_memory(
        &mut self,
        space: MemorySpace,
        address: u32,
        count: u32,
        extended: bool,
    ) -> AccessResult<Vec<u8>> {
        let memory = self.memory_place(space, address, extended);
        self.services.push(Service::ReadMemory { memory, length: count });

        let octet = |offset| {
            let cell = Self::cell(space, address.wrapping_add(offset), extended);

            self.memory.get(&cell).copied().unwrap_or(ERASED)
        };

        Ok((0..count).map(octet).collect())
    }

    async fn write_memory(
        &mut self,
        space: MemorySpace,
        address: u32,
        data: &[u8],
        verify: bool,
        extended: bool,
    ) -> AccessResult<()> {
        let memory = self.memory_place(space, address, extended);
        self.services.push(Service::WriteMemory { memory, data: data.to_vec(), verify });

        for (offset, octet) in (0..).zip(data) {
            self.memory.insert(Self::cell(space, address.wrapping_add(offset), extended), *octet);
        }

        // A load state machine in memory takes its event with its number in
        // the upper half of the first octet, and shows its state elsewhere.
        if let [first, ..] = data
            && let Some((control, status)) = self.machines.get(&(first >> 4)).copied()
            && control == address
            && Self::cell(space, address, extended).0 == MemorySpace::Standard
        {
            let state = self.drive(None, &[first & 0x0F]);
            self.memory.insert((MemorySpace::Standard, status), state);
        }

        Ok(())
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        let property = self.place(object, pid);
        self.services.push(Service::ReadProperty { property, start, count });

        let index = self.resolve(object).unwrap_or(UNKNOWN_OBJECT);
        let listed: Vec<u8> = self.objects.iter().flat_map(|object| object.to_be_bytes()).collect();

        let (held, width) = match (index, pid) {
            (0, IO_LIST) if start == 0 => return Ok((self.objects.len() as u16).to_be_bytes().to_vec()),
            (0, IO_LIST) => (listed, 2),
            (_, OBJECT_TYPE) => {
                let listed = self.objects.get(usize::from(index)).copied().unwrap_or(UNKNOWN_OBJECT);

                (listed.to_be_bytes().to_vec(), 2)
            }
            (_, TABLE_REFERENCE) => (self.base(index).to_be_bytes().to_vec(), 4),
            _ => {
                let width = if element_size == 0 { self.width(index, pid) } else { element_size };

                (self.properties.get(&(index, pid)).cloned().unwrap_or_default(), width)
            }
        };

        // Of the number of elements nothing is known.
        if start == 0 {
            return Ok(vec![0; 2]);
        }

        let from = usize::from(start - 1) * usize::from(width);
        let octets = usize::from(count) * usize::from(width);

        Ok((from..from + octets).map(|at| held.get(at).copied().unwrap_or(0)).collect())
    }

    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        data: &[u8],
        _verify: bool,
    ) -> AccessResult<()> {
        let property = self.place(object, pid);
        self.services.push(Service::WriteProperty { property, start, count, data: data.to_vec() });

        if start > 0
            && let Some(index) = self.resolve(object)
        {
            let from = usize::from(start - 1) * (data.len() / usize::from(count.max(1)));
            let held = self.properties.entry((index, pid)).or_default();
            held.resize(held.len().max(from + data.len()), 0);
            held[from..from + data.len()].copy_from_slice(data);
        }

        Ok(())
    }

    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription> {
        /// `PDT_GENERIC_01` to `PDT_GENERIC_20` follow this number.
        const GENERIC: u16 = 16;
        const WIDEST: u16 = 20;

        self.services.push(Service::DescribeProperty { property: self.place(object, pid) });

        let width = self.resolve(object).map_or(1, |index| self.width(index, pid)).clamp(1, WIDEST);

        Ok(PropertyDescription {
            property_id: pid,
            pdt: (GENERIC + width) as u8,
            max_elements: u16::MAX,
            writable: true,
            read_level: 0,
            write_level: 0,
        })
    }

    async fn control_property(&mut self, object: ObjectSelector, pid: u16, data: &[u8]) -> AccessResult<u8> {
        let property = self.place(object, pid);
        self.services.push(Service::WriteProperty { property, start: 1, count: 1, data: data.to_vec() });

        Ok(self.drive(self.resolve(object), data))
    }

    async fn function_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        data: &[u8],
        read: bool,
    ) -> AccessResult<Vec<u8>> {
        let property = self.place(object, pid);
        self.services.push(Service::CallFunction { property, data: data.to_vec(), read });

        // The first octet says that all went well.
        Ok(match pid {
            LOAD_STATE_CONTROL if !read => vec![0, self.drive(self.resolve(object), data)],
            _ => vec![0],
        })
    }

    async fn keep_fast_reception(&mut self, seconds: u8, _credential: &Credential) -> AccessResult<()> {
        self.services.push(Service::KeepFastReception { seconds });
        Ok(())
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.services.push(Service::Restart);
        self.start_up();

        Ok(())
    }

    async fn master_reset(&mut self, erase_code: u8, channel: u8) -> AccessResult<u16> {
        self.services.push(Service::MasterReset { erase_code, channel });
        self.memory.clear();
        self.properties.clear();
        self.start_up();

        // How long it takes is the device's to say. The interpreter waits a
        // shortest time in any case.
        Ok(0)
    }

    async fn authorize(&mut self, _key: u32) -> AccessResult<u8> {
        self.services.push(Service::Authorize);
        Ok(0)
    }

    async fn write_tool_key(&mut self, _key: [u8; 16]) -> AccessResult<()> {
        self.services.push(Service::WriteToolKey);
        Ok(())
    }

    async fn write_key(&mut self, level: u8, _key: u32) -> AccessResult<u8> {
        self.services.push(Service::WriteKey { level });
        Ok(level)
    }

    async fn read_adc(&mut self, channel: u8, count: u8) -> AccessResult<u16> {
        self.services.push(Service::ReadAdc { channel, count });
        Ok(0)
    }

    async fn delay(&mut self, milliseconds: u32) {
        self.services.push(Service::Wait { milliseconds });
    }

    fn limit_apdu(&mut self, max_apdu: u16) -> u16 {
        self.max_apdu = self.max_apdu.min(max_apdu);
        self.max_apdu
    }

    fn envelope(&self) -> u16 {
        if self.is_secure { secure::OVERHEAD as u16 } else { 0 }
    }
}

// ================================================================================
// What the procedure asks of the device
// ================================================================================

/// The type of each object the device has, by its index: those its mask
/// places, then as many of the others as the procedure and the image name.
fn objects(profile: &DeviceProfile, procedure: &Procedure, image: &Image) -> Vec<u16> {
    let placed = profile.interface_objects().iter().filter_map(|object| object.index).max();
    let mut objects: Vec<u16> = (0..=placed.unwrap_or(0))
        .map(|index| profile.object_type_from_index(index).unwrap_or(UNKNOWN_OBJECT))
        .collect();

    // Nothing places the device object where the mask names no object.
    if objects[0] == UNKNOWN_OBJECT {
        objects[0] = 0;
    }

    let of_location = |location: &ResourceLocation| match location.space() {
        AddressSpace::Property | AddressSpace::RelativeMemoryByObjectType => {
            Some((location.object(), location.occurrence()))
        }
        _ => None,
    };

    let named = procedure.controls().iter().flat_map(|control| {
        if let Some(InternalAction::FactoryDataOptimization { restored, .. }) = control.as_internal()
            && let FactoryProof::Values(values) = &restored.proof
        {
            return values.iter().filter_map(|(location, _)| of_location(location)).collect();
        }

        match control.as_record() {
            // Its router object is the one the filter table belongs to.
            Some(LoadControl::LdCtrlClearLCFilterTable(_)) => {
                let table = profile.remote_resource(ResourceName::GroupFilterTable);

                vec![table.and_then(|table| of_location(&table.location?)).unwrap_or((ROUTER, 0))]
            }
            Some(record) => match named_object(record) {
                Some(ObjectSelector::Type { object_type, occurrence }) => vec![(object_type, occurrence)],
                _ => Vec::new(),
            },
            None => Vec::new(),
        }
    });
    let named: Vec<_> = named.chain(image.iter().filter_map(|segment| of_location(segment.location()))).collect();

    for (object_type, occurrence) in named {
        let present = objects.iter().filter(|listed| **listed == object_type).count();
        objects.extend((present..=usize::from(occurrence)).map(|_| object_type));
    }

    objects
}

/// The object a control names, by itself or by its load state machine.
fn named_object(record: &LoadControl) -> Option<ObjectSelector> {
    let (index, object_type, occurrence) = match record {
        LoadControl::LdCtrlUnload(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlLoad(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlMaxLength(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlLoadCompleted(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlAbsSegment(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlRelSegment(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlTaskSegment(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlTaskPtr(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlTaskCtrl1(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlTaskCtrl2(c) => (c.lsm_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlWriteProp(c) => (c.obj_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlCompareProp(c) => (c.obj_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlLoadImageProp(c) => (c.obj_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlInvokeFunctionProp(c) => (c.obj_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlReadFunctionProp(c) => (c.obj_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlWriteRelMem(c) => (c.obj_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlCompareRelMem(c) => (c.obj_idx, c.obj_type, c.occurrence),
        LoadControl::LdCtrlLoadImageRelMem(c) => (c.obj_idx, c.obj_type, c.occurrence),
        _ => return None,
    };

    // A control that names no object fails by itself when it runs.
    super::property::selector(index, object_type, occurrence).ok()
}

/// The elements of a property that a control writes, reads or compares.
struct UsedProperty<'a> {
    property: u16,
    count: u16,
    inline: Option<&'a str>,
}

fn used_property(record: &LoadControl) -> Option<UsedProperty<'_>> {
    let (property, start, count, inline) = match record {
        LoadControl::LdCtrlWriteProp(c) => (c.prop_id, c.start_element, c.count, c.inline_data.as_deref()),
        LoadControl::LdCtrlCompareProp(c) => (c.prop_id, c.start_element, c.count, c.inline_data.as_deref()),
        LoadControl::LdCtrlLoadImageProp(c) => (c.prop_id, c.start_element, c.count, None),
        _ => return None,
    };

    // The number of elements says nothing of their width.
    (start != Some(0)).then_some(UsedProperty { property, count: count.unwrap_or(1), inline })
}

#[cfg(test)]
mod tests;
