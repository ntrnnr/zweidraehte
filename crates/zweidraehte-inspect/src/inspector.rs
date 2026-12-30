//! Asks a device, and keeps what it says in a [`Snapshot`].

use std::ops::ControlFlow;
use std::time::Duration;

use zweidraehte_download::access::{
    AccessError, AccessErrorKind, AccessResult, ConnectionFacts, Credential, DeviceManagement, ObjectSelector,
    PropertyDescription,
};
use zweidraehte_download::profile::DeviceProfile;
use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::messages::apdu::restart::EraseCode;
use zweidraehte_proto::pid;

use crate::snapshot::is_refusal;
use crate::tables::association_table;
use crate::{AccessKey, AnalogReading, MemoryService, Object, Property, Reading, Snapshot, Value};

/// The highest index a device is asked for, of objects and of properties. The
/// standard services have one octet for either.
const HIGHEST_INDEX: u16 = 0xFF;
/// How much of a property is read at first. A table of group addresses can have
/// many thousand octets, and nobody asked for all of them.
const MOST_OCTETS: u16 = 256;
/// The bits of a description's element count that are not reserved (03/03/07
/// Figure 43). Some devices have something in the others.
const ELEMENT_COUNT: u16 = 0x0FFF;
/// What `A_MemoryExtended_Read` needs besides the octets of the memory. It is
/// the most that any of the memory services needs.
const MEMORY_HEADER: u16 = 5;
/// The octets of the memory that a standard frame has room for.
const FEWEST_OCTETS: u16 = SHORT_FRAME_APDU - MEMORY_HEADER;

/// The longest APDU of a standard frame, which all devices and couplers take.
const SHORT_FRAME_APDU: u16 = 15;
/// From this many octets on it is worth to try longer frames. It takes another
/// connection to the device, and a wait if they do not get through.
const LONG_READING: usize = 128;

/// What the first object, that of the device itself, says about it.
const ABOUT_DEVICE: [u16; 10] = [
    pid::SERIAL_NUMBER,
    pid::MANUFACTURER_ID,
    pid::ORDER_INFO,
    pid::device::HARDWARE_TYPE,
    pid::FIRMWARE_REVISION,
    pid::VERSION,
    pid::device::MAX_APDU_LENGTH,
    pid::device::PROGMODE,
    pid::device::SUBNET_ADDRESS,
    pid::device::DEVICE_ADDRESS,
];
/// What the other objects say of what was loaded into them.
const ABOUT_LOADED: [u16; 3] = [pid::LOAD_STATE_CONTROL, pid::RUN_STATE_CONTROL, pid::PROGRAM_VERSION];

/// How a scan or a longer reading ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
#[non_exhaustive]
pub enum ScanEnd {
    /// All there is was asked for. What the device refused is in the snapshot.
    Complete,
    /// The caller wanted no more of it.
    Stopped,
    /// The device was lost on the way. What was read before is in the snapshot,
    /// and the same call goes on from there.
    Lost(AccessError),
}

/// A connection to a device to look into it.
///
/// It asks nothing by itself, and writes nothing unless told to. Dropping a
/// future of it between two services does no harm: the snapshot has what was
/// read until then.
pub struct Inspector<'d, D> {
    device: &'d mut D,
    credential: Credential,
    /// Each connection has to be authorized anew.
    access_key: Option<AccessKey>,
    facts: ConnectionFacts,
    /// The longest APDU that the interface and the device say they take.
    offered: u16,
    /// Whether the connection may use longer frames than standard ones.
    is_long: bool,
}

impl<'d, D: DeviceManagement> Inspector<'d, D> {
    /// Connect to the device, and secure the connection if `credential` says so.
    pub async fn open(device: &'d mut D, credential: Credential) -> AccessResult<Self> {
        let (facts, offered) = connect(device, &credential, false).await?;

        Ok(Self { device, credential, access_key: None, facts, offered, is_long: false })
    }

    /// What the device said when it was connected to.
    pub fn facts(&self) -> ConnectionFacts {
        self.facts
    }

    pub async fn close(self) -> AccessResult<()> {
        self.device.disconnect().await
    }

    /// Open the connection once more, after something went unanswered. A device
    /// that does not know a service often ends the connection, and then answers
    /// to nothing else on it either.
    async fn reconnect(&mut self) -> AccessResult<()> {
        // It fails if the connection is gone, which is why we are here.
        let _ = self.device.disconnect().await;
        (self.facts, self.offered) = connect(self.device, &self.credential, self.is_long).await?;
        if let Some(key) = self.access_key {
            self.device.authorize(key.get()).await?;
        }

        Ok(())
    }

    /// Ask for the access level that `key` is good for, now and after each
    /// reconnection. What was granted is in the snapshot.
    ///
    /// A device that does not know the key grants less than it does to anybody
    /// without one, if it was never locked. So the connection stays with the
    /// better of the two.
    ///
    /// A device without access levels is no error, but costs a wait and another
    /// connection. The snapshot says so.
    ///
    /// TODO: A load also tries the octets in reverse, for devices that were
    /// locked so.
    ///
    /// # Errors
    ///
    /// The device is lost.
    pub async fn authorize(&mut self, snapshot: &mut Snapshot, key: AccessKey) -> AccessResult<()> {
        self.access_key = None;

        match self.best_grant(key).await {
            Ok((level, key)) => {
                self.access_key = Some(key);
                snapshot.access_level = Reading::Read(level);
            }
            Err(error) => {
                self.recover(&error).await?;
                snapshot.access_level = Reading::from(&error);
            }
        }

        Ok(())
    }

    async fn best_grant(&mut self, key: AccessKey) -> AccessResult<(u8, AccessKey)> {
        let level = self.device.authorize(key.get()).await?;
        if level == 0 || key == AccessKey::UNSET {
            return Ok((level, key));
        }

        let without = self.device.authorize(AccessKey::UNSET.get()).await?;
        if without <= level {
            return Ok((without, AccessKey::UNSET));
        }

        // The last one that was asked for counts.
        Ok((self.device.authorize(key.get()).await?, key))
    }

    /// Have the device ask for `key` for access at `level`, or for none with
    /// [`AccessKey::UNSET`]. It takes that only from a connection with the same
    /// level or a better one.
    ///
    /// # Errors
    ///
    /// The device did not take it.
    pub async fn set_access_key(&mut self, level: u8, key: AccessKey) -> AccessResult<()> {
        let confirmed = self.device.write_key(level, key.get()).await?;
        if confirmed != level {
            let message = format!("the device confirmed the key for level {confirmed} instead of {level}");
            return Err(AccessError::new(AccessErrorKind::Failed, message));
        }

        Ok(())
    }

    /// What to make of an `error` before asking for something else.
    async fn recover(&mut self, error: &AccessError) -> AccessResult<()> {
        if is_refusal(error) { Ok(()) } else { self.reconnect().await }
    }

    // ================================================================================
    // Objects and properties
    // ================================================================================

    /// List all objects and properties. Their values take longer than the list,
    /// so they are left to [`read_properties`](Self::read_properties).
    ///
    /// Goes on where an earlier scan into `snapshot` ended. `follow` is called
    /// after each step, to show what there is and to stop.
    pub async fn scan(
        &mut self,
        snapshot: &mut Snapshot,
        mut follow: impl FnMut(&Snapshot) -> ControlFlow<()>,
    ) -> ScanEnd {
        loop {
            match self.scan_step(snapshot).await {
                Ok(true) => {}
                Ok(false) => return ScanEnd::Complete,
                Err(error) => return ScanEnd::Lost(error),
            }

            if follow(snapshot).is_break() {
                return ScanEnd::Stopped;
            }
        }
    }

    /// Ask for the next thing the snapshot does not have. `false` if there is
    /// none.
    ///
    /// # Errors
    ///
    /// The device is lost. A list that ended there would pass for the whole.
    async fn scan_step(&mut self, snapshot: &mut Snapshot) -> AccessResult<bool> {
        // An object is finished before the next one is looked for, so that there
        // is something to see early on.
        if let Some(object) = snapshot.objects.iter_mut().find(|object| !object.has_all_properties) {
            let next = object.properties.len() as u16;
            let found = if next > HIGHEST_INDEX { None } else { self.describe(object.index, next).await? };
            match found {
                Some(description) => {
                    let mut property = Property::new(description);
                    // Say so from the start, as nobody will read it.
                    if pid::is_secret(object.object_type.value().copied(), property.id()) {
                        property.value = Reading::Withheld;
                    }
                    object.properties.push(property);
                }
                None => object.has_all_properties = true,
            }

            return Ok(true);
        }

        if snapshot.has_all_objects {
            return Ok(false);
        }

        let next = snapshot.objects.len() as u16;
        match self.find_object(next).await? {
            Some(object) => snapshot.objects.push(object),
            None => snapshot.has_all_objects = true,
        }

        Ok(true)
    }

    /// The object at `index`, by its type. `None` behind the last one.
    async fn find_object(&mut self, index: u16) -> AccessResult<Option<Object>> {
        if index > HIGHEST_INDEX {
            return Ok(None);
        }

        let object_type = self.device.read_property(ObjectSelector::Index(index), pid::OBJECT_TYPE, 1, 1, 2).await;
        let error = match object_type {
            Ok(octets) => match octets[..] {
                [high, low] => {
                    let object_type = InterfaceObjectType::from(u16::from_be_bytes([high, low]));
                    return Ok(Some(Object::new(index, Reading::Read(object_type))));
                }
                _ => AccessError::new(
                    AccessErrorKind::ResourceUnavailable,
                    format!("the type of object {index} has {} octets instead of 2", octets.len()),
                ),
            },
            Err(error) => error,
        };
        self.recover(&error).await?;

        // An object can keep its type to itself. If it describes a property, it
        // is there all the same.
        let has_property = match self.describe(index, 0).await {
            Ok(description) => description.is_some(),
            // A device that can be connected to, but leaves unanswered whatever
            // is asked about its first object, has no interface objects. BCU 1
            // devices are like that.
            Err(error) if index == 0 => {
                self.recover(&error).await?;

                false
            }
            Err(error) => return Err(error),
        };

        Ok(has_property.then(|| Object::new(index, Reading::from(&error))))
    }

    /// The description of the property at `index`. `None` behind the last one.
    async fn describe(&mut self, object: u16, index: u16) -> AccessResult<Option<PropertyDescription>> {
        // One telegram that got lost must not end the list.
        let mut answer = self.device.describe_property_at(object, index).await;
        if let Err(error) = &answer
            && !is_refusal(error)
        {
            self.reconnect().await?;
            answer = self.device.describe_property_at(object, index).await;
        }

        match answer {
            Ok(mut description) => {
                description.max_elements &= ELEMENT_COUNT;

                Ok(Some(description))
            }
            Err(error) if is_refusal(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Look for a property by its number, and keep it in the snapshot. It does
    /// not have to be scanned before, or to be listed at all: some devices have
    /// properties, functions above all, that they do not describe.
    ///
    /// # Errors
    ///
    /// The device is lost. That it does not describe the property is no error,
    /// see [`Property::is_described`]. It is then not read either, as it can be
    /// a function.
    pub async fn find_property(&mut self, snapshot: &mut Snapshot, object: u16, property_id: u16) -> AccessResult<()> {
        if snapshot.property(object, property_id).is_none() {
            let described = self.described(object, property_id).await?;
            snapshot.by_number.push((object, described.unwrap_or_else(|| Property::undescribed(property_id))));
        }

        let property = snapshot.property(object, property_id).expect("it was added if it was missing");
        if property.is_described && !property.is_function() || self.is_secret(snapshot, object, property_id).await? {
            self.read_property(snapshot, object, property_id).await?;
        }

        Ok(())
    }

    /// The property as the device describes it, if it does.
    async fn described(&mut self, object: u16, property_id: u16) -> AccessResult<Option<Property>> {
        match self.device.describe_property(ObjectSelector::Index(object), property_id).await {
            Ok(mut description) => {
                description.max_elements &= ELEMENT_COUNT;

                Ok(Some(Property::new(description)))
            }
            Err(error) => {
                self.recover(&error).await?;

                Ok(None)
            }
        }
    }

    /// Whether the property is a key. Without a scan the type of its object has
    /// to be asked for, and if the device does not say, it counts as one if it
    /// is one in any object.
    async fn is_secret(&mut self, snapshot: &Snapshot, object: u16, property_id: u16) -> AccessResult<bool> {
        let holders = [InterfaceObjectType::Security, InterfaceObjectType::IPParameter];
        if !holders.iter().any(|holder| pid::is_secret(Some(*holder), property_id)) {
            return Ok(false);
        }

        let known = snapshot.object(object).and_then(|object| object.object_type.value()).copied();
        let object_type = match known {
            Some(object_type) => Some(object_type),
            None => match self.find_object(object).await? {
                Some(found) => found.object_type.value().copied(),
                None => None,
            },
        };

        Ok(object_type.is_none_or(|object_type| pid::is_secret(Some(object_type), property_id)))
    }

    /// Read a property once more, for example after it changed.
    ///
    /// # Errors
    ///
    /// The snapshot does not have the property, or the device is lost. That it
    /// does not give the value is no error, but in the snapshot.
    pub async fn read_property(&mut self, snapshot: &mut Snapshot, object: u16, property_id: u16) -> AccessResult<()> {
        let is_secret = self.is_secret(snapshot, object, property_id).await?;
        let property = snapshot.property_mut(object, property_id).ok_or_else(|| unknown(object, property_id))?;

        property.value =
            if is_secret { Reading::Withheld } else { self.value_or_reason(object, None, property).await? };

        Ok(())
    }

    /// Read several properties, given by the index of their object and their
    /// number. Functions have no value and are left out. `follow` is called
    /// after each, as for [`scan`](Self::scan).
    ///
    /// # Errors
    ///
    /// The snapshot does not have one of them. The others before it were read.
    pub async fn read_properties(
        &mut self,
        snapshot: &mut Snapshot,
        properties: &[(u16, u16)],
        mut follow: impl FnMut(&Snapshot) -> ControlFlow<()>,
    ) -> AccessResult<ScanEnd> {
        for (at, &(object, property_id)) in properties.iter().enumerate() {
            let property = snapshot.property(object, property_id).ok_or_else(|| unknown(object, property_id))?;
            if property.is_function() {
                continue;
            }

            if let Err(error) = self.read_property(snapshot, object, property_id).await {
                return Ok(ScanEnd::Lost(error));
            }
            if follow(snapshot).is_break() && at + 1 < properties.len() {
                return Ok(ScanEnd::Stopped);
            }
        }

        Ok(ScanEnd::Complete)
    }

    // ================================================================================
    // The device as a whole
    // ================================================================================

    /// Read what tells which device it is and how it is doing: the few properties
    /// that most devices have for it. It needs no scan, and finds the objects
    /// if there was none.
    ///
    /// Reads them again if they were read before. `follow` is called after each
    /// step, as for [`scan`](Self::scan).
    ///
    /// TODO: Devices without interface objects have some of it at fixed places
    /// in their memory, which depends on the mask.
    ///
    /// # Errors
    ///
    /// The device is lost. What was read until then is in the snapshot.
    pub async fn read_overview(
        &mut self,
        snapshot: &mut Snapshot,
        mut follow: impl FnMut(&Snapshot) -> ControlFlow<()>,
    ) -> AccessResult<ScanEnd> {
        while !snapshot.has_all_objects {
            let next = snapshot.objects.len() as u16;
            match self.find_object(next).await? {
                Some(object) => snapshot.objects.push(object),
                None => snapshot.has_all_objects = true,
            }
            if follow(snapshot).is_break() {
                return Ok(ScanEnd::Stopped);
            }
        }

        for object in 0..snapshot.objects.len() as u16 {
            let about: &[u16] = if object == 0 { &ABOUT_DEVICE } else { &ABOUT_LOADED };

            for &property in about {
                // A device that lists its properties does not have the others.
                // One that it does not describe is not worth to be kept, as
                // nobody asked for it.
                match snapshot.property(object, property) {
                    Some(known) if known.is_described => {}
                    Some(_) => continue,
                    None if snapshot.object(object).is_some_and(|object| object.has_all_properties) => continue,
                    None => match self.described(object, property).await? {
                        Some(described) => snapshot.by_number.push((object, described)),
                        None => continue,
                    },
                }
                self.read_property(snapshot, object, property).await?;

                if follow(snapshot).is_break() {
                    return Ok(ScanEnd::Stopped);
                }
            }
        }

        Ok(ScanEnd::Complete)
    }

    /// Switch the programming mode, as the button on the device does.
    ///
    /// TODO: Devices without `PID_PROGMODE` have a bit of their memory for it,
    /// and which one is up to the mask.
    ///
    /// # Errors
    ///
    /// The device has no such property or does not take it.
    pub async fn set_programming_mode(&mut self, snapshot: &mut Snapshot, is_on: bool) -> AccessResult<()> {
        self.find_property(snapshot, 0, pid::device::PROGMODE).await?;

        self.write_property(snapshot, 0, pid::device::PROGMODE, 1, 1, &[u8::from(is_on)]).await
    }

    /// Read `channel` of the A/D converter `count` times. The device adds up what
    /// it measures.
    ///
    /// # Errors
    ///
    /// The device has no such channel, or the sum is too high for it. One that
    /// has no converter does not answer.
    pub async fn read_analog(&mut self, channel: u8, count: u8) -> AccessResult<AnalogReading> {
        match self.device.read_adc(channel, count).await {
            Ok(sum) => Ok(AnalogReading::new(channel, count, sum)),
            Err(error) => {
                let _ = self.recover(&error).await;

                Err(error)
            }
        }
    }

    /// Restart the device. It does not answer, and ends the connection.
    pub async fn restart(&mut self) -> AccessResult<()> {
        self.device.restart().await
    }

    /// Let the device erase what `erase_code` says and restart (03/05/02 §3.7.1.2).
    /// Returns how long it says that this takes. `channel` is 0 for all of the
    /// device.
    ///
    /// Forgets what `snapshot` has of values and memory, as they are not the same
    /// any more. The list of the objects stays.
    pub async fn master_reset(
        &mut self,
        snapshot: &mut Snapshot,
        erase_code: EraseCode,
        channel: u8,
    ) -> AccessResult<Duration> {
        let seconds = self.device.master_reset(u8::from(erase_code), channel).await?;
        if erase_code != EraseCode::Confirmed {
            snapshot.forget_contents();
        }

        Ok(Duration::from_secs(u64::from(seconds)))
    }

    async fn value_or_reason(
        &mut self,
        object: u16,
        object_type: Option<InterfaceObjectType>,
        property: &Property,
    ) -> AccessResult<Reading<Value>> {
        if pid::is_secret(object_type, property.description.property_id) {
            return Ok(Reading::Withheld);
        }

        match self.value(object, property).await {
            Ok(value) => Ok(Reading::Read(value)),
            Err(error) => {
                self.recover(&error).await?;

                Ok(Reading::from(&error))
            }
        }
    }

    async fn value(&mut self, object: u16, property: &Property) -> AccessResult<Value> {
        let selector = ObjectSelector::Index(object);
        let id = property.description.property_id;

        // Element 0 of an array says how many elements it has (03/03/07
        // §3.4.4.1). A single value has no use for it.
        let elements = if property.description.max_elements > 1 {
            let count = self.device.read_property(selector, id, 0, 1, 2).await?;

            // Extended properties count in four octets.
            count.iter().fold(0u32, |count, octet| count << 8 | u32::from(*octet)).try_into().unwrap_or(u16::MAX)
        } else {
            1
        };

        // Of a type without a fixed width only the first element is read, as no
        // one can tell where the next one would begin.
        let width = property.data_type().element_size(false);
        let read_elements = elements.min(MOST_OCTETS.checked_div(width).unwrap_or(1).max(1));
        let octets = match read_elements {
            0 => Vec::new(),
            count => self.device.read_property(selector, id, 1, count, width).await?,
        };

        Ok(Value { elements, octets, read_elements })
    }

    /// Write `data` into `count` elements from `start` on, and read the property
    /// again: what it holds afterwards is for the device to say.
    ///
    /// # Errors
    ///
    /// The device did not take it. The snapshot is then as it was.
    pub async fn write_property(
        &mut self,
        snapshot: &mut Snapshot,
        object: u16,
        property_id: u16,
        start: u16,
        count: u16,
        data: &[u8],
    ) -> AccessResult<()> {
        if snapshot.property(object, property_id).is_none() {
            return Err(unknown(object, property_id));
        }

        let selector = ObjectSelector::Index(object);
        if let Err(error) = self.device.write_property(selector, property_id, start, count, data, true).await {
            // The next request should not fail because of this one. Why this one
            // failed is of more interest than that the device is gone as well.
            let _ = self.recover(&error).await;

            return Err(error);
        }

        self.read_property(snapshot, object, property_id).await
    }

    /// Call a function property, or with `is_read` read its state. The answer
    /// has the return code of the device in front. It is not kept, as it only
    /// means something together with `data`.
    pub async fn call_function(
        &mut self,
        object: u16,
        property_id: u16,
        data: &[u8],
        is_read: bool,
    ) -> AccessResult<Vec<u8>> {
        let answer = self.device.function_property(ObjectSelector::Index(object), property_id, data, is_read).await;
        if let Err(error) = &answer {
            let _ = self.recover(error).await;
        }

        answer
    }

    // ================================================================================
    // Memory
    // ================================================================================

    /// Read `length` octets of the memory from `address` on.
    ///
    /// A device refuses a request as a whole if it does not give one octet of it,
    /// so a refused one is asked for again in smaller parts. Octets that it does
    /// not give are marked, and the others are read all the same. `follow` is called after each part, as for
    /// [`scan`](Self::scan).
    ///
    /// # Errors
    ///
    /// `service` cannot name all of the addresses. Nothing was asked then.
    pub async fn read_memory(
        &mut self,
        snapshot: &mut Snapshot,
        service: MemoryService,
        address: u32,
        length: usize,
        mut follow: impl FnMut(&Snapshot) -> ControlFlow<()>,
    ) -> AccessResult<ScanEnd> {
        let range = service.range(address, length)?;
        let (space, is_extended) = service.space();
        let mut at = range.start;

        // The couplers on the way are not known here, and one that does not pass
        // on long frames says nothing: the device only seems not to answer. So
        // it is tried, where a few more requests in short ones do not do.
        let is_offered = self.offered > SHORT_FRAME_APDU && length > LONG_READING;
        if is_offered && !self.is_long && snapshot.passes_long_frames != Some(false) {
            self.is_long = true;
            self.reconnect().await?;
        }
        // One service for each part, so that a refusal costs as little as
        // possible.
        let mut longest = self.longest_part(service);
        let mut part = longest;

        while at < range.end {
            let count = part.min(range.end - at);

            match self.device.read_memory(space, at, count, is_extended).await {
                Ok(octets) => {
                    if count > u32::from(FEWEST_OCTETS) {
                        snapshot.passes_long_frames = Some(true);
                    }
                    snapshot.memory.keep(service, at, octets.into_iter().map(Reading::Read));
                    part = (part * 2).min(longest);
                }
                // Something of it may be there. After a single octet that is
                // not, the next is asked for alone too: most gaps are longer,
                // and starting over with a long part costs a few requests for
                // each octet.
                Err(error) if is_refusal(&error) && count > 1 => {
                    part = count / 2;
                    // Some devices announce long frames, and give memory in
                    // short ones only. That is no gap to look for.
                    if count > u32::from(FEWEST_OCTETS) && snapshot.passes_long_frames.is_none() {
                        longest = part.max(u32::from(FEWEST_OCTETS));
                    }

                    if follow(snapshot).is_break() {
                        return Ok(ScanEnd::Stopped);
                    }
                    continue;
                }
                // It may be the long frame that did not get through, or that the
                // device has no answer for although it announces such frames.
                Err(error)
                    if !is_refusal(&error)
                        && count > u32::from(FEWEST_OCTETS)
                        && snapshot.passes_long_frames.is_none() =>
                {
                    snapshot.passes_long_frames = Some(false);
                    self.is_long = false;
                    if let Err(error) = self.reconnect().await {
                        return Ok(ScanEnd::Lost(error));
                    }
                    longest = self.longest_part(service);
                    part = longest;
                    continue;
                }
                // Without an answer it is not asked for in parts. Each of them
                // could take as long to find out.
                Err(error) => {
                    snapshot.memory.keep(service, at, (0..count).map(|_| Reading::from(&error)));

                    if let Err(error) = self.recover(&error).await {
                        return Ok(ScanEnd::Lost(error));
                    }
                }
            }
            at += count;

            if follow(snapshot).is_break() && at < range.end {
                return Ok(ScanEnd::Stopped);
            }
        }

        Ok(ScanEnd::Complete)
    }

    fn longest_part(&self, service: MemoryService) -> u32 {
        let room = self.facts.max_apdu.saturating_sub(MEMORY_HEADER).max(FEWEST_OCTETS);

        u32::from(room).min(service.most_octets())
    }

    /// Read the group tables and what leads to them, as far as `profile`, that of
    /// the mask, says where they are. [`Snapshot::tables`] has them afterwards.
    ///
    /// # Errors
    ///
    /// The device is lost. What was read until then is in the snapshot.
    pub async fn read_tables(
        &mut self,
        snapshot: &mut Snapshot,
        profile: &DeviceProfile,
        mut follow: impl FnMut(&Snapshot) -> ControlFlow<()>,
    ) -> AccessResult<ScanEnd> {
        if let Some((object, property)) = association_table(profile)
            && snapshot.property(object, property).is_none()
            && let Some(described) = self.described(object, property).await?
        {
            snapshot.by_number.push((object, described));
        }

        // Each step leads to the next one. What was asked for before is known
        // by then, or known not to be given.
        let mut asked = Vec::new();
        loop {
            let mut wanted = snapshot.tables(profile).wanted;
            wanted.retain(|range| !asked.contains(range));
            if wanted.is_empty() {
                return Ok(ScanEnd::Complete);
            }

            for range in wanted {
                let location = range.location;

                if location.space().is_property() {
                    self.find_property(snapshot, location.object(), location.property_id()).await?;
                    if follow(snapshot).is_break() {
                        return Ok(ScanEnd::Stopped);
                    }
                } else {
                    let service = MemoryService::for_address(location.start() + range.size);
                    let end =
                        self.read_memory(snapshot, service, location.start(), range.size as usize, &mut follow).await?;
                    if end != ScanEnd::Complete {
                        return Ok(end);
                    }
                }
                asked.push(range);
            }
        }
    }

    /// Write `data` to the memory from `address` on, and read it back.
    ///
    /// # Errors
    ///
    /// The device did not take it, or has something else there afterwards
    /// ([`AccessErrorKind::VerificationMismatch`]). Part of it can have been
    /// written then, so the snapshot has what the device says is there now, as
    /// far as it answers.
    pub async fn write_memory(
        &mut self,
        snapshot: &mut Snapshot,
        service: MemoryService,
        address: u32,
        data: &[u8],
    ) -> AccessResult<()> {
        service.range(address, data.len())?;

        let (space, is_extended) = service.space();
        // It is read back below, for the snapshot as well as to compare it.
        let written = self.device.write_memory(space, address, data, false, is_extended).await;
        if let Err(error) = &written {
            let _ = self.recover(error).await;
        }

        let end = self.read_memory(snapshot, service, address, data.len(), |_| ControlFlow::Continue(())).await?;
        written?;
        if let ScanEnd::Lost(error) = end {
            return Err(error);
        }

        for (at, octet) in (address..).zip(data) {
            match snapshot.memory.octet(service, at) {
                Reading::Read(held) if held == octet => {}
                Reading::Read(held) => {
                    return Err(AccessError::new(
                        AccessErrorKind::VerificationMismatch,
                        format!("the device has {held:02X} at {at:#06X} instead of {octet:02X}"),
                    ));
                }
                other => {
                    let reason = other.reason().unwrap_or("it was not read");

                    return Err(AccessError::new(
                        AccessErrorKind::Failed,
                        format!("what was written at {at:#06X} cannot be read back: {reason}"),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Returns what the connection has, and the longest APDU it could have.
async fn connect<D: DeviceManagement>(
    device: &mut D,
    credential: &Credential,
    is_long: bool,
) -> AccessResult<(ConnectionFacts, u16)> {
    let mut facts = device.connect(false, credential).await?;
    device.synchronize().await?;
    let offered = facts.max_apdu;

    if !is_long {
        facts.max_apdu = device.limit_apdu(SHORT_FRAME_APDU);
    }

    Ok((facts, offered))
}

fn unknown(object: u16, property_id: u16) -> AccessError {
    AccessError::new(
        AccessErrorKind::ResourceNotFound,
        format!("object {object} is not known to have a property {property_id}"),
    )
}
