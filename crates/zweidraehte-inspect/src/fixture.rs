//! An assumed device to look into, for tests here and in a front end.

use std::collections::{BTreeMap, VecDeque};

use zweidraehte_download::access::{
    AccessError, AccessErrorKind, AccessResult, ConnectionFacts, Credential, DeviceManagement, MemorySpace,
    ObjectSelector, PropertyDescription,
};
use zweidraehte_proto::address::IndividualAddress;

use crate::{BusSearch, Presence};

pub const CONTROL: u8 = 0;
pub const UNSIGNED_INT: u8 = 4;
pub const GENERIC_06: u8 = 22;
pub const GENERIC_16: u8 = 32;
pub const UNSIGNED_CHAR: u8 = 2;
pub const UNSIGNED_LONG: u8 = 9;
pub const FUNCTION: u8 = 62;

/// A property of the assumed device: its number, type, room and value. Without a
/// value a read is refused.
pub struct Held {
    pub id: u16,
    pub pdt: u8,
    pub max_elements: u16,
    pub value: Option<Vec<u8>>,
}

impl Held {
    fn description(&self) -> PropertyDescription {
        PropertyDescription {
            property_id: self.id,
            pdt: self.pdt,
            // The reserved bits are as some devices have them.
            max_elements: self.max_elements | 0xF000,
            writable: true,
            read_level: 3,
            write_level: 2,
        }
    }
}

pub struct Assumed {
    pub descriptor: u16,
    /// By the index of the object. The first property is the object type.
    pub objects: Vec<Vec<Held>>,
    pub memory: BTreeMap<u32, u8>,
    /// The bits of written memory that stay as they were.
    pub stuck_bits: u8,
    is_open: bool,
    /// Whether it leaves a property service unanswered and ends the connection.
    pub knows_properties: bool,
    /// The key of each access level, the best one first. `None` for a device
    /// that knows none.
    pub access_keys: Option<Vec<u32>>,
    /// What the connection was granted.
    pub level: usize,
    /// The channels of its A/D converter with what each measures. A device that
    /// has none does not know the service.
    pub channels: Vec<(u8, u8)>,
    /// How many more requests get an answer before it is gone for good.
    pub answers_left: Option<usize>,
    /// The request that goes unanswered once, by its number.
    pub loses: Option<usize>,
    /// The longest APDU it announces.
    pub max_apdu: u16,
    /// The most octets of its memory that get through at once.
    pub passes: u32,
    pub requests: usize,
    pub connections: usize,
    pub restarts: usize,
    /// The erase code and the channel of each master reset.
    pub resets: Vec<(u8, u8)>,
}

impl Assumed {
    pub fn new(descriptor: u16, objects: Vec<Vec<Held>>) -> Self {
        Self {
            descriptor,
            objects,
            memory: BTreeMap::new(),
            stuck_bits: 0,
            is_open: false,
            knows_properties: true,
            access_keys: None,
            level: 0,
            channels: Vec::new(),
            answers_left: None,
            loses: None,
            max_apdu: 15,
            passes: u32::MAX,
            requests: 0,
            connections: 0,
            restarts: 0,
            resets: Vec::new(),
        }
    }

    /// Take a request. An unanswered one leaves nothing of the connection.
    fn request(&mut self, is_known: bool) -> AccessResult<()> {
        let number = self.requests;
        self.requests += 1;

        let is_gone = self.answers_left == Some(0);
        self.answers_left = self.answers_left.map(|left| left.saturating_sub(1));

        if !self.is_open || is_gone || !is_known || self.loses == Some(number) {
            self.is_open = false;
            return Err(AccessError::new(AccessErrorKind::Failed, "request timed out"));
        }

        Ok(())
    }

    fn property(&mut self, object: ObjectSelector, id: u16) -> AccessResult<&mut Held> {
        let ObjectSelector::Index(index) = object else { unreachable!("objects are asked for by their index") };

        self.objects
            .get_mut(usize::from(index))
            .and_then(|object| object.iter_mut().find(|property| property.id == id))
            .ok_or_else(|| refused(AccessErrorKind::ResourceUnavailable))
    }
}

fn refused(kind: AccessErrorKind) -> AccessError {
    AccessError::new(kind, "the device refused")
}

fn width(pdt: u8) -> usize {
    match pdt {
        CONTROL => 1,
        UNSIGNED_CHAR => 1,
        UNSIGNED_INT => 2,
        UNSIGNED_LONG => 4,
        generic => usize::from(generic - 16),
    }
}

impl DeviceManagement for Assumed {
    async fn connect(&mut self, _connectionless: bool, _credential: &Credential) -> AccessResult<ConnectionFacts> {
        self.connections += 1;
        if self.answers_left == Some(0) {
            return Err(AccessError::new(AccessErrorKind::DeviceNotFound, "nothing answers"));
        }
        self.is_open = true;
        // Until it is asked, everybody has what the unset key is good for.
        let keys = self.access_keys.as_deref().unwrap_or_default();
        self.level = keys.iter().position(|known| *known == u32::MAX).unwrap_or(keys.len());

        Ok(ConnectionFacts { descriptor: self.descriptor, max_apdu: self.max_apdu })
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.is_open = false;
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.is_open
    }

    async fn synchronize(&mut self) -> AccessResult<()> {
        Ok(())
    }

    async fn read_memory(
        &mut self,
        _space: MemorySpace,
        address: u32,
        count: u32,
        _extended: bool,
    ) -> AccessResult<Vec<u8>> {
        self.request(count <= self.passes)?;

        (address..address + count)
            .map(|at| self.memory.get(&at).copied().ok_or_else(|| refused(AccessErrorKind::ResourceUnavailable)))
            .collect()
    }

    async fn write_memory(
        &mut self,
        _space: MemorySpace,
        address: u32,
        data: &[u8],
        _verify: bool,
        _extended: bool,
    ) -> AccessResult<()> {
        self.request(true)?;

        for (at, octet) in (address..).zip(data) {
            if let Some(held) = self.memory.get_mut(&at) {
                *held = *held & self.stuck_bits | octet & !self.stuck_bits;
            }
        }

        Ok(())
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        _element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        self.request(self.knows_properties)?;

        let property = self.property(object, pid)?;
        let value = property.value.as_ref().ok_or_else(|| refused(AccessErrorKind::ResourceUnavailable))?;
        let width = width(property.pdt);
        if start == 0 {
            return Ok(((value.len() / width) as u16).to_be_bytes().to_vec());
        }

        let from = usize::from(start - 1) * width;
        let octets = value.get(from..from + usize::from(count) * width);

        octets.map(<[u8]>::to_vec).ok_or_else(|| refused(AccessErrorKind::ResourceUnavailable))
    }

    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        _count: u16,
        data: &[u8],
        _verify: bool,
    ) -> AccessResult<()> {
        self.request(self.knows_properties)?;

        let property = self.property(object, pid)?;
        let from = usize::from(start - 1) * width(property.pdt);
        let room = usize::from(property.max_elements) * width(property.pdt);
        let value = property.value.as_mut().filter(|value| from <= value.len() && from + data.len() <= room);
        let value = value.ok_or_else(|| refused(AccessErrorKind::WriteProtected))?;

        // Elements behind the last one are new ones.
        value.resize(value.len().max(from + data.len()), 0);
        value[from..from + data.len()].copy_from_slice(data);

        Ok(())
    }

    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription> {
        self.request(self.knows_properties)?;
        let property = self.property(object, pid).map_err(|_| refused(AccessErrorKind::ResourceNotFound))?;

        Ok(property.description())
    }

    async fn describe_property_at(
        &mut self,
        object_index: u16,
        property_index: u16,
    ) -> AccessResult<PropertyDescription> {
        self.request(self.knows_properties)?;

        let object = self.objects.get(usize::from(object_index));
        let property = object.and_then(|object| object.get(usize::from(property_index)));
        let property = property.ok_or_else(|| refused(AccessErrorKind::ResourceNotFound))?;

        Ok(property.description())
    }

    async fn control_property(&mut self, _object: ObjectSelector, _pid: u16, _data: &[u8]) -> AccessResult<u8> {
        unreachable!("that is for loads")
    }

    async fn function_property(
        &mut self,
        _object: ObjectSelector,
        _pid: u16,
        data: &[u8],
        read: bool,
    ) -> AccessResult<Vec<u8>> {
        self.request(true)?;

        Ok([&[0, u8::from(read)], data].concat())
    }

    async fn keep_fast_reception(&mut self, _seconds: u8, _credential: &Credential) -> AccessResult<()> {
        unreachable!("that is for loads")
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.request(true)?;
        self.restarts += 1;
        self.is_open = false;

        Ok(())
    }

    async fn master_reset(&mut self, erase_code: u8, channel: u8) -> AccessResult<u16> {
        self.request(true)?;
        self.resets.push((erase_code, channel));
        self.is_open = false;

        Ok(5)
    }

    async fn authorize(&mut self, key: u32) -> AccessResult<u8> {
        self.request(self.access_keys.is_some())?;
        let keys = self.access_keys.as_deref().unwrap_or_default();
        self.level = keys.iter().position(|known| *known == key).unwrap_or(keys.len());

        Ok(self.level as u8)
    }

    async fn write_tool_key(&mut self, _key: [u8; 16]) -> AccessResult<()> {
        unreachable!("nobody gave a key")
    }

    async fn write_key(&mut self, level: u8, key: u32) -> AccessResult<u8> {
        self.request(self.access_keys.is_some())?;
        let keys = self.access_keys.as_deref_mut().unwrap_or_default();

        match keys.get_mut(usize::from(level)) {
            Some(known) if usize::from(level) >= self.level => *known = key,
            _ => return Err(refused(AccessErrorKind::WriteProtected)),
        }

        Ok(level)
    }

    async fn read_adc(&mut self, channel: u8, count: u8) -> AccessResult<u16> {
        self.request(!self.channels.is_empty())?;
        let measured = self.channels.iter().find(|(known, _)| *known == channel);

        measured
            .map(|(_, value)| u16::from(*value) * u16::from(count))
            .ok_or_else(|| refused(AccessErrorKind::ResourceUnavailable))
    }

    async fn delay(&mut self, _milliseconds: u32) {}

    fn limit_apdu(&mut self, max_apdu: u16) -> u16 {
        max_apdu
    }
}

// ================================================================================
// Devices
// ================================================================================

pub fn held(id: u16, pdt: u8, max_elements: u16, value: &[u8]) -> Held {
    Held { id, pdt, max_elements, value: Some(value.to_vec()) }
}

pub fn object(object_type: u16, others: Vec<Held>) -> Vec<Held> {
    let mut properties = vec![held(1, UNSIGNED_INT, 1, &object_type.to_be_bytes())];
    properties.extend(others);

    properties
}

pub fn device_object() -> Vec<Held> {
    object(0, vec![held(11, GENERIC_06, 1, &[0, 0xFA, 1, 2, 3, 4]), held(14, 17, 1, &[0])])
}

/// The load state, and a table of two group addresses.
pub fn table(object_type: u16) -> Vec<Held> {
    object(object_type, vec![held(5, CONTROL, 1, &[1]), held(23, UNSIGNED_INT, 254, &[0x0A, 0x03, 0x0A, 0x04])])
}

/// A device of each mask family that has interface objects, as far as their
/// objects differ.
pub fn families() -> Vec<Assumed> {
    let tables = || vec![device_object(), table(1), table(2), table(3)];
    let system_b = [tables(), vec![table(9), object(17, vec![held(51, FUNCTION, 1, &[])])]].into_iter().flatten();
    let coupler = || vec![device_object(), object(6, vec![held(52, 17, 1, &[0x10])])];

    vec![
        Assumed::new(0x0021, tables()),
        Assumed::new(0x0705, tables()),
        Assumed::new(0x07B0, system_b.collect()),
        Assumed::new(0x0912, coupler()),
        Assumed::new(0x091A, coupler()),
        Assumed::new(0x2920, coupler()),
    ]
}

// ================================================================================
// A bus
// ================================================================================

/// The devices that a search finds, each by its address, mask version and serial
/// number.
#[derive(Default)]
pub struct AssumedBus {
    pub devices: Vec<(IndividualAddress, Option<u16>, Option<[u8; 6]>)>,
    /// Who is in programming mode, each time that is asked. The last one stays.
    pub rounds: VecDeque<Vec<(IndividualAddress, Option<[u8; 6]>)>>,
    /// Who is in it now, once there are no more [`rounds`](Self::rounds).
    pub in_programming_mode: Vec<(IndividualAddress, Option<[u8; 6]>)>,
    /// How often the serial numbers were asked for.
    pub asked_serials: usize,
    pub probed: Vec<IndividualAddress>,
    /// The interface is gone after that many probes.
    pub probes_left: Option<usize>,
}

impl BusSearch for AssumedBus {
    async fn probe(&mut self, address: IndividualAddress) -> AccessResult<Option<Presence>> {
        if self.probes_left == Some(self.probed.len()) {
            return Err(AccessError::new(AccessErrorKind::Failed, "the interface is gone"));
        }
        self.probed.push(address);
        let found = self.devices.iter().find(|(at, ..)| *at == address);

        Ok(found.map(|(_, mask_version, _)| Presence::Device { mask_version: *mask_version }))
    }

    async fn ask_programming_mode(&mut self, on_answer: &mut dyn FnMut(IndividualAddress)) -> AccessResult<()> {
        if let Some(round) = self.rounds.pop_front() {
            self.in_programming_mode = round;
        }
        for (address, _) in &self.in_programming_mode {
            on_answer(*address);
        }

        Ok(())
    }

    async fn serials_in_programming_mode(&mut self) -> AccessResult<Vec<(IndividualAddress, [u8; 6])>> {
        self.asked_serials += 1;
        let devices = self.in_programming_mode.iter();

        Ok(devices.filter_map(|(address, serial)| Some((*address, (*serial)?))).collect())
    }

    async fn pause(&mut self) {
        // Real time passes, so that a watch does not take all of a processor.
        std::thread::sleep(std::time::Duration::from_millis(1));
    }

    async fn with_serial(&mut self, serial: [u8; 6]) -> AccessResult<Vec<IndividualAddress>> {
        let devices = self.devices.iter().filter(|(.., held)| *held == Some(serial));

        Ok(devices.map(|(address, ..)| *address).collect())
    }
}
