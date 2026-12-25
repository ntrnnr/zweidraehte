//! Management operations shared by tasks after identifying the device mask.
//!
//! A [`Target`] uses the mask's resources and the current session to read identity,
//! check access levels, and manage programming mode. Callers need no mask-specific
//! resource addresses.

use zweidraehte_ets_files::MasterData;
use zweidraehte_proto::pdt::PropertyDataType;

use super::link::{LONGEST_APDU, STANDARD_APDU};
use super::record::Record;
use super::{DOWNLOAD_LEVEL, LoadCallbacks, LoadError, LoadWarning, NO_KEY};
use crate::access::{AccessErrorKind, AccessResult, DeviceManagement, MemorySpace, ObjectSelector};
use crate::build::OnlineFacts;
use crate::interp::Target;
use crate::location::AddressSpace;
use crate::profile::{DeviceAccess, ResourceFlavour, ResourceName};
use crate::provider::Device;
use crate::quirks::{QuirkCatalog, Subject};

/// The device object's manufacturer identifier and maximum APDU length.
const MANUFACTURER_ID: u16 = 12;
const MAX_APDU_LENGTH: u16 = 56;
/// The router object, and its property of the longest APDU it passes on.
const ROUTER_OBJECT: u16 = 6;
const MAX_ROUTING_APDU_LENGTH: u16 = 58;

/// The shortest frame a function property is asked in by its object's
/// type.
const TYPE_ADDRESSED_FUNCTION_APDU: u16 = 30;

// ================================================================================
// What the device says of itself
// ================================================================================

impl<D: DeviceManagement> Target<'_, D> {
    /// Read a mask resource; `None` when the mask has none, or when the device
    /// does not have it and the resource is `optional`.
    // TODO: resources in other spaces (user memory, relative memory,
    // application properties); the pre-download checks read none there.
    pub(super) async fn named_resource(
        &mut self,
        name: ResourceName,
        optional: bool,
    ) -> Result<Option<Vec<u8>>, LoadError> {
        // Which realization of a resource the device has depends on how it
        // says it is managed, where its mask leaves that to it.
        let style = self.session.management_style();

        let Some(resource) = self.profile.resource(name, DeviceAccess::Remote, style) else { return Ok(None) };
        let Some(location) = resource.location else { return Ok(None) };

        if !matches!(
            location.space(),
            AddressSpace::StandardMemory
                | AddressSpace::SystemProperty
                | AddressSpace::AppProperty
                | AddressSpace::Property
        ) {
            return Ok(None);
        }

        let read = self.read_resource(&location, resource.length).await;

        match read {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error)
                if optional
                    && matches!(
                        error.kind,
                        AccessErrorKind::ResourceUnavailable
                            | AccessErrorKind::ValueVoid
                            | AccessErrorKind::ResourceNotFound
                    ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The state a function property gives when asked with `input`: the octets
    /// behind its return code, `None` where the code refuses it. `index` is
    /// where the object was found.
    pub(super) async fn function_state(
        &mut self,
        object_type: u16,
        occurrence: u16,
        index: u16,
        property: u16,
        input: &[u8],
    ) -> AccessResult<Option<Vec<u8>>> {
        // The object is named by its type where the device knows that
        // service and the frame is long enough for it, else by the index
        // it was found at.
        let by_type =
            self.profile.supports_property_extended_services() && self.max_apdu() >= TYPE_ADDRESSED_FUNCTION_APDU;
        let object =
            if by_type { ObjectSelector::Type { object_type, occurrence } } else { ObjectSelector::Index(index) };

        let reply = self.device.function_property(object, property, input, true).await?;

        Ok(match reply.split_first() {
            Some((0, octets)) => Some(octets.to_vec()),
            _ => None,
        })
    }

    /// Read the device serial number when the mask and applicable quirks permit it.
    ///
    /// Address programming replaces the old record with the identity of the device
    /// now at that address. Clear the recorded number if no unique serial is
    /// available. During application programming, update the record on a reported
    /// number and retain the existing record if the device supplies none.
    pub(super) async fn serial_number(&mut self) -> Result<Option<[u8; 6]>, LoadError> {
        if self.session.quirks().applies(crate::Quirk::NeverReadSerialNumber) {
            return Ok(None);
        }

        Ok(self
            .named_resource(ResourceName::DeviceSerialNumber, true)
            .await?
            .and_then(|bytes| <[u8; 6]>::try_from(bytes).ok()))
    }

    /// The width of one association table entry, for masks whose table may
    /// have two- or four-octet entries (System B): the type of the table
    /// object's table property (`PID_TABLE`), `PDT_GENERIC_02` or
    /// `PDT_GENERIC_04`. Other masks have a fixed row format.
    pub(super) async fn association_entry_size(&mut self) -> Result<Option<u8>, LoadError> {
        const TABLE: u16 = 23;

        if !self.profile.may_have_4_byte_association_entries() {
            return Ok(None);
        }

        let Some(location) =
            self.profile.remote_resource(ResourceName::GroupAssociationTable).and_then(|resource| resource.location)
        else {
            return Ok(None);
        };

        let object = match location.space() {
            AddressSpace::RelativeMemory | AddressSpace::SystemProperty => ObjectSelector::Index(location.object()),
            AddressSpace::RelativeMemoryByObjectType | AddressSpace::Property => {
                ObjectSelector::Type { object_type: location.object(), occurrence: location.occurrence() }
            }
            _ => return Ok(None),
        };

        let pdt = self.property_type(object, TABLE).await?;

        Ok(match PropertyDataType(pdt) {
            PropertyDataType::GENERIC_02 => Some(2),
            PropertyDataType::GENERIC_04 => Some(4),
            _ => None,
        })
    }

    /// The routing APDU length the coupler behind `self` reports.
    ///
    /// A coupler without interface objects has no property to say a length
    /// in. It passes standard frames and is not asked. Any other coupler is
    /// asked for its mask's routing-length resource (the router object's
    /// PID 58). One that does not have it, or whose mask names none and
    /// which is asked `in_any_case`, is asked for the device object's own
    /// APDU length instead; one that has neither passes standard frames. A
    /// length outside 15..=254 is none.
    ///
    /// A coupler that `quirks` knows to pass another length than it
    /// reports is taken at what it passes.
    pub(super) async fn routing_apdu_length(&mut self, quirks: &QuirkCatalog, in_any_case: bool) -> AccessResult<u16> {
        if self.profile.is_coupler() && !self.profile.supports_interface_objects() {
            return Ok(STANDARD_APDU);
        }

        // The routing length, where the mask places it.
        let resource = self.profile.remote_resource(ResourceName::MaxRoutingApduLength);

        let located = resource.and_then(|resource| Some((resource.location?, resource.length)));
        if located.is_none() && !in_any_case {
            return Ok(STANDARD_APDU);
        }

        let mut reported = None;

        if let Some((location, length)) = located {
            match self.read_resource(&location, length).await {
                Ok(bytes) => reported = Some(bytes),
                Err(error) if absent(error.kind) => {}
                Err(error) => return Err(error),
            }
        }

        // Else the device object's own length.
        let mut length = match reported {
            Some(reported) => apdu_length(&reported),
            None => own_apdu_length(self.device).await?,
        };

        // Some couplers are known to report another length than they pass.
        // Which ones is told by their mask and by who made them, so a coupler
        // that such a rule may be about is asked for its manufacturer.
        // TODO: report the quirk as applied. The quirks asked here are the
        // coupler's, which may not be the device the task reports on.
        let coupler = Subject { mask: Some(self.profile.mask_id()), ..Subject::default() };

        if quirks.candidates(&coupler).routing_length_passed(length).is_some() {
            let manufacturer = self.device.read_property(ObjectSelector::Index(0), MANUFACTURER_ID, 1, 1, 2).await;

            if let Ok([high, low]) = manufacturer.as_deref() {
                let coupler = coupler.reporting_manufacturer(u16::from_be_bytes([*high, *low]));

                if let Some(passes) = quirks.select(&coupler).routing_length_passed(length) {
                    length = passes;
                }
            }
        }

        Ok(within_frames(length))
    }

    /// Read how long a frame the device passes on: a coupler is asked what it
    /// will pass on for the devices behind it, and one whose mask places no
    /// routing length is asked for its own length instead. No other device is
    /// asked, whatever its mask names.
    ///
    /// The answer is kept for the tasks that pass this coupler on their way to
    /// another device. Nothing of this load depends on it, so a failed read is
    /// not the load's: it leaves what was known before.
    pub(super) async fn coupler_routing_apdu(&mut self, quirks: &QuirkCatalog) -> Option<u16> {
        if !self.profile.is_coupler() {
            return None;
        }

        self.routing_apdu_length(quirks, true).await.ok()
    }

    /// The pre-download checks' reads, in order: the manufacturer, the current
    /// application identifier for products that patch it, and the hardware
    /// configuration the build compares.
    pub(super) async fn pre_download_checks(
        &mut self,
        configured: &Device,
        master_data: &MasterData,
    ) -> Result<OnlineFacts, LoadError> {
        let mut online = OnlineFacts::default();

        let Some(first) = configured.applications.first() else { return Ok(online) };

        // The device's manufacturer must be the program's, or one Master Data
        // puts into the program's compatibility group. What a device reports
        // may stand for another manufacturer, which is a quirk of such devices
        // and known only now that the device has answered.
        if !first.options.legacy_do_not_check_manufacturer_id().value
            && let Some(reported) = self.named_resource(ResourceName::DeviceManufacturerId, true).await?
            && !reported.is_empty()
        {
            // A one-octet resource (BCU 1) holds the identifier's low octet.
            let id = first.identity.application_id;

            let (device_id, program) = match reported[..] {
                [low] => (u16::from(low), u16::from(id[1])),
                [high, low, ..] => (u16::from_be_bytes([high, low]), u16::from_be_bytes([id[0], id[1]])),
                [] => unreachable!("checked non-empty"),
            };

            let reporting = configured.quirks.select(&configured.quirk_subject().reporting_manufacturer(device_id));
            self.session.adopt_quirks(&reporting);

            let device_id = self.session.quirks().manufacturer_standing_in().unwrap_or(device_id);
            if !master_data.manufacturers_compatible(device_id, program) {
                return Err(LoadError::IncompatibleManufacturer { device: device_id, program });
            }
        }

        // Products that announce the device's manufacturer in their task
        // segment need its current application identifier. Such a program is
        // made for hardware that ships with another manufacturer's application,
        // so the manufacturer of what the device holds says whether it is that
        // hardware: the program's own, the one the program was first made for,
        // or one compatible with either. This check is the option's own and
        // does not ask whether the device's manufacturer is checked otherwise.
        if first.options.legacy_patch_manufacturer_id_in_task_segment().value {
            online.application_id = self.named_resource(ResourceName::ApplicationId, true).await?;

            // An identifier of another width names no manufacturer in full and
            // is not checked.
            if let Some(&[high, low, _, _, _]) = online.application_id.as_deref() {
                let device_id = u16::from_be_bytes([high, low]);
                let id = first.identity.application_id;
                let program = u16::from_be_bytes([id[0], id[1]]);

                let accepted = master_data.manufacturers_compatible(device_id, program)
                    || first
                        .original_manufacturer()
                        .is_some_and(|original| master_data.manufacturers_compatible(device_id, original));
                if !accepted {
                    return Err(LoadError::IncompatibleManufacturer { device: device_id, program });
                }
            }
        }

        for (slot, name) in online.hardware_config.iter_mut().zip([
            ResourceName::HardwareConfig1,
            ResourceName::HardwareConfig2,
            ResourceName::HardwareConfig3,
            ResourceName::HardwareConfig4,
        ]) {
            *slot = self.named_resource(name, true).await?;
        }

        Ok(online)
    }
}

// ================================================================================
// Access
// ================================================================================

/// Access key and its source.
#[derive(Debug, Clone, Copy)]
pub(super) struct Key {
    pub(super) value: u32,
    /// Whether the caller supplied it during this load; such a key also
    /// locks the device.
    pub(super) supplied: bool,
}

/// The access level a download runs at, with the device's access key when
/// one is known; the unprotected key is none.
#[derive(Debug, Clone, Copy)]
pub(super) struct Access {
    pub(super) level: u8,
    pub(super) key: Option<Key>,
}

impl Access {
    pub(super) fn supplied_key(self) -> Option<u32> {
        self.key.filter(|key| key.supplied).map(|key| key.value)
    }
}

impl<D: DeviceManagement> Target<'_, D> {
    /// Masks with access levels need level 2 or better. The connection is
    /// authorized with the project's key as every connection is
    /// ([`crate::interp::authorize_connection`]); a project without one asks
    /// what the unset key grants. Where that does not do, the caller may
    /// supply a key.
    pub(super) async fn authorize_for_download<C: LoadCallbacks>(
        &mut self,
        project_key: Option<u32>,
        callbacks: &mut C,
    ) -> Result<Option<Access>, LoadError> {
        if self.profile.authorize_levels() == 0 {
            return Ok(None);
        }

        let level =
            match crate::interp::authorize_connection(self.device, &self.profile, project_key, self.session.quirks())
                .await?
            {
                // The key reported back is the one a locking download writes:
                // the project's where the device was open, else the one that
                // worked, which may be the project's with its octets reversed.
                Some(granted) if granted.level <= DOWNLOAD_LEVEL => {
                    let value = if granted.key == NO_KEY { project_key.unwrap_or(NO_KEY) } else { granted.key };

                    return Ok(Some(Access { level: granted.level, key: Some(Key { value, supplied: false }) }));
                }
                Some(granted) => granted.level,
                None => {
                    let level = self.device.authorize(NO_KEY).await?;
                    if level <= DOWNLOAD_LEVEL {
                        let key = project_key.map(|value| Key { value, supplied: false });

                        return Ok(Some(Access { level, key }));
                    }

                    level
                }
            };
        if let Some(value) = callbacks.access_key(level).await {
            let level = self.device.authorize(value).await?;
            if level <= DOWNLOAD_LEVEL {
                return Ok(Some(Access { level, key: Some(Key { value, supplied: true }) }));
            }

            return Err(LoadError::AccessDenied { level });
        }

        Err(LoadError::AccessDenied { level })
    }

    /// Set the access key of every level from the granted one to the download
    /// level, so the device is protected after the download. A failed key
    /// write is reported and the download continues.
    pub(super) async fn lock(&mut self, granted: u8, key: u32, record: &mut Record) {
        for level in granted..=DOWNLOAD_LEVEL {
            if self.device.write_key(level, key).await.is_err() {
                record.warn(LoadWarning::LockingFailed { level });
            }
        }
    }

    /// Give every access level from the `granted` one to the mask's last the
    /// unset key, so that the device answers anybody again.
    ///
    /// A connection cannot change the key of a level above the one it was
    /// granted, so the levels above stay as they are. A key write that fails
    /// fails the unload: a device left half unlocked is not what was asked
    /// for, where a load that fails to lock has still loaded.
    pub(super) async fn unlock(&mut self, granted: u8) -> Result<(), LoadError> {
        let levels = self.profile.authorize_levels();

        for level in granted..levels {
            self.device.write_key(level, NO_KEY).await?;
        }

        Ok(())
    }
}

// ================================================================================
// Programming mode and what a load patches in place
// ================================================================================

impl<D: DeviceManagement> Target<'_, D> {
    /// Switch the device's programming mode on or off, in the realisation
    /// its mask names for it (03/05/01 §4.26).
    ///
    /// A memory-mapped mode is bit 0 of an octet the device shares with
    /// other data. Only that bit changes, and bit 7 keeps the octet's even
    /// parity (§4.26.3). A property holds the mode alone (§4.26.2).
    ///
    /// A device whose mask names no realisation has no mode a task could
    /// have switched on, so switching it off does nothing.
    ///
    /// # Errors
    ///
    /// [`LoadError::Unsupported`] for switching the mode on where the mask
    /// names no realisation, and for a realisation at a place that cannot
    /// hold it.
    pub(super) async fn set_programming_mode(&mut self, on: bool) -> Result<(), LoadError> {
        let resource = self.profile.remote_resource(ResourceName::ProgrammingMode);

        let Some((location, flavour)) = resource.and_then(|resource| Some((resource.location?, resource.flavour?)))
        else {
            if !on {
                return Ok(());
            }

            return Err(LoadError::Unsupported("the device's mask names no realisation of programming mode".into()));
        };

        match (flavour, location.space()) {
            (ResourceFlavour::ProgrammingModeBcu1, AddressSpace::StandardMemory) => {
                let status = self.read_memory(MemorySpace::Standard, location.start(), 1).await?;
                let mut value = (status.first().copied().unwrap_or(0) & !(0x80 | 0x01)) | u8::from(on);

                if !value.count_ones().is_multiple_of(2) {
                    value |= 0x80;
                }

                if status.first() != Some(&value) {
                    self.write_memory(MemorySpace::Standard, location.start(), &[value], true).await?;
                }
            }
            (ResourceFlavour::ProgrammingModeProp, space) => {
                let Some(object) = property_selector(space, location.object(), location.occurrence()) else {
                    return Err(LoadError::Unsupported(format!("a programming mode property in {space:?}")));
                };

                self.device.write_property(object, location.property_id(), 1, 1, &[u8::from(on)], true).await?;
            }
            (flavour, space) => {
                return Err(LoadError::Unsupported(format!("programming mode as {flavour:?} in {space:?}")));
            }
        }

        Ok(())
    }

    /// Patch the power-line configuration byte of a BCU1 PL device during the
    /// address session (`build::pl::pl_repeater_patch`); the other bits stay as
    /// the device has them. The byte is written, and verified, even when it
    /// does not change.
    pub(super) async fn load_pl_repeater_configuration(
        &mut self,
        topology: &crate::provider::TopologyConfiguration,
    ) -> Result<(), LoadError> {
        let Some(resource) = self.profile.remote_resource(ResourceName::ReConfig) else { return Ok(()) };
        let Some(location) = resource.location else { return Ok(()) };

        if resource.flavour != Some(ResourceFlavour::ReConfigBcu1Pl) {
            return Ok(());
        }

        let current = self.read_resource(&location, 1).await?;
        let value = crate::build::pl::pl_repeater_patch(current.first().copied().unwrap_or(0), topology);

        match location.space() {
            AddressSpace::StandardMemory => {
                self.write_memory(MemorySpace::Standard, location.start(), &[value], true).await?;
            }
            space => match property_selector(space, location.object(), location.occurrence()) {
                Some(object) => {
                    let start = 1 + u16::try_from(location.start()).expect("a property element index fits 16 bits");
                    self.device.write_property(object, location.property_id(), start, 1, &[value], true).await?;
                }
                None => {
                    return Err(LoadError::Unsupported(format!("writing the power-line configuration in {space:?}")));
                }
            },
        }

        Ok(())
    }
}

/// The routing APDU length of a coupler that withholds its mask: the router
/// object's, else the device object's own, at the places every coupler with
/// Data Secure keeps them.
pub(super) async fn standard_routing_apdu_length<D: DeviceManagement>(device: &mut D) -> AccessResult<u16> {
    let router = ObjectSelector::Type { object_type: ROUTER_OBJECT, occurrence: 0 };

    let length = match device.read_property(router, MAX_ROUTING_APDU_LENGTH, 1, 1, 2).await {
        Ok(bytes) => apdu_length(&bytes),
        Err(error) if absent(error.kind) => own_apdu_length(device).await?,
        Err(error) => return Err(error),
    };

    Ok(within_frames(length))
}

/// The device object's APDU length. A device without one takes standard frames.
async fn own_apdu_length<D: DeviceManagement>(device: &mut D) -> AccessResult<u16> {
    match device.read_property(ObjectSelector::Index(0), MAX_APDU_LENGTH, 1, 1, 2).await {
        Ok(bytes) => Ok(apdu_length(&bytes)),
        Err(error) if absent(error.kind) => Ok(STANDARD_APDU),
        Err(error) => Err(error),
    }
}

/// An APDU length as a property holds it, in one octet or two.
fn apdu_length(bytes: &[u8]) -> u16 {
    match *bytes {
        [single] => u16::from(single),
        [high, low, ..] => u16::from_be_bytes([high, low]),
        [] => STANDARD_APDU,
    }
}

/// A length no frame can have is none, and leaves standard frames.
fn within_frames(length: u16) -> u16 {
    if (STANDARD_APDU..=LONGEST_APDU).contains(&length) { length } else { STANDARD_APDU }
}

/// Whether the error represents an unavailable or denied resource that the caller
/// may skip.
fn absent(kind: AccessErrorKind) -> bool {
    matches!(
        kind,
        AccessErrorKind::ResourceUnavailable
            | AccessErrorKind::ValueVoid
            | AccessErrorKind::WriteProtected
            | AccessErrorKind::ResourceNotFound
    )
}

/// The selector of a property-located resource, `None` for memory.
fn property_selector(space: AddressSpace, object: u16, occurrence: u16) -> Option<ObjectSelector> {
    match space {
        AddressSpace::SystemProperty => Some(ObjectSelector::Index(object)),
        AddressSpace::Property => Some(ObjectSelector::Type { object_type: object, occurrence }),
        _ => None,
    }
}
