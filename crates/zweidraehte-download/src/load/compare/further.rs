//! What a comparison can look at beyond what a partial download writes.
//!
//! ```text
//! security   PID 53, 54 and 61 of the security object, with their counts,
//!            compared by group address, peer and object
//! IP side    the properties of the KNXnet/IP parameter object that a
//!            download sets, and which service families are secured
//! memory     what else a full download writes, if asked for
//! ```
//!
//! All of it is read after the sequence of a plain comparison, which stays as
//! it is.
//!
//! The specification gives a tool with the tool key read access to the three
//! security tables, also while security is off, and to nobody else. The IP
//! settings can be read by anybody. The backbone key, the authentication code
//! and the password hashes can only be written, so nothing is said about them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use super::Difference;
use crate::access::{AccessErrorKind, AccessResult, DeviceManagement, ObjectSelector};
use crate::build::decode::{Source, counts_from_one};
use crate::build::{
    Build, BuildInput, OnlineFacts, PlacedTable, RowContent, SECURITY_TABLES, TableKind, security_tables, transfers,
};
use crate::interp::{OctetDifference, Target, differing_octets, inline};
use crate::load::LoadError;
use crate::load::read::field_length;
use crate::procedure::Procedure;
use crate::profile::DeviceAccess;
use crate::provider::Device;
use crate::{AddressSpace, DownloadOptions, Image, ImageRange, ResourceLocation, Segment};

const SECURITY: u16 = 17;
const IP_PARAMETERS: u16 = 11;
const SECURED_SERVICES: u16 = 94;

/// What the device answered, `None` where it does not have or give it.
fn given<T>(answer: AccessResult<T>) -> AccessResult<Option<T>> {
    match answer {
        Ok(answer) => Ok(Some(answer)),
        Err(error)
            if matches!(
                error.kind,
                AccessErrorKind::ResourceUnavailable | AccessErrorKind::ValueVoid | AccessErrorKind::ResourceNotFound
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

// ================================================================================
// Security
// ================================================================================

/// The security tables of a device, each with all the rows it says it has.
#[derive(Default)]
pub(super) struct HeldSecurity {
    /// The tables the device gave. One of them can be empty, and is then not in
    /// the image.
    pub kinds: Vec<TableKind>,
    pub image: Image,
}

/// Where the security tables lie. Their octets say nothing by themselves: a row
/// has another place as soon as one before it is added, and a device counts the
/// sequence numbers of its peers on.
pub(super) fn security_ranges() -> impl Iterator<Item = ImageRange> {
    SECURITY_TABLES
        .iter()
        .map(|(_, property, _)| ImageRange::new(ResourceLocation::property(SECURITY, 0, *property, 0), u32::MAX))
}

/// Read the tables that `procedure` writes to the security object. They are
/// written, and given, only over a secured connection.
pub(super) async fn read_security<D: DeviceManagement>(
    target: &mut Target<'_, D>,
    procedure: &Procedure,
) -> Result<HeldSecurity, LoadError> {
    let mut held = HeldSecurity::default();
    if !target.session.is_secure() {
        return Ok(held);
    }

    let is_written = |property| {
        procedure.controls().iter().any(|control| {
            matches!(control.as_record(), Some(LoadControl::LdCtrlWriteProp(write))
                if write.obj_type == Some(SECURITY) && write.prop_id == property)
        })
    };
    let object = ObjectSelector::Type { object_type: SECURITY, occurrence: 0 };

    for (kind, property, width) in SECURITY_TABLES {
        if !is_written(property) {
            continue;
        }

        // The device can have more rows than the project, or fewer. Asking for
        // as many as the project has would not show the first, and fail for the
        // second.
        let Some(count) = given(target.read_property_elements(object, property, 0, 1).await)? else { continue };
        let [high, low] = count[..] else { continue };
        let size = u32::from(u16::from_be_bytes([high, low])) * width as u32;

        if size > 0 {
            let location = ResourceLocation::property(SECURITY, 0, property, 0);
            let Some(rows) = given(target.read_resource(&location, size).await)? else { continue };
            held.image.merge(Segment::unmasked(location, rows));
        }

        held.kinds.push(kind);
    }

    Ok(held)
}

/// The security tables of one side, and the group addresses that its key table
/// refers to by their place.
pub(super) struct SecuritySide<'a> {
    image: &'a Image,
    addresses: &'a [u16],
    pub tables: Vec<PlacedTable>,
}

impl<'a> SecuritySide<'a> {
    pub fn new(source: &Source<'a>, addresses: &'a [u16]) -> Self {
        let first_object = u16::from(counts_from_one(source.object_flavour()));

        Self { image: source.image, addresses, tables: security_tables(source, first_object) }
    }

    /// Have an empty table where one of `kinds` has no rows, which is not the
    /// same as a table that was not read.
    pub fn with_empty(mut self, kinds: &[TableKind]) -> Self {
        for (kind, property, _) in SECURITY_TABLES {
            if kinds.contains(&kind) && self.tables.iter().all(|table| table.kind != kind) {
                let range = ImageRange::new(ResourceLocation::property(SECURITY, 0, property, 0), 0);
                self.tables.push(PlacedTable { kind, range, pointers: Vec::new(), rows: Vec::new() });
            }
        }

        self
    }

    fn rows(&self, kind: TableKind) -> impl Iterator<Item = (ResourceLocation, RowContent)> {
        self.tables.iter().filter(move |table| table.kind == kind).flat_map(|table| {
            table.rows.iter().map(|row| (table.range.location.offset(i64::from(row.offset)), row.content))
        })
    }

    /// The key of each secured group address. A row for a place that the address
    /// table does not have secures nothing.
    fn keys(&self) -> BTreeMap<u16, [u8; 16]> {
        self.rows(TableKind::GroupKeys)
            .filter_map(|(start, content)| {
                let RowContent::GroupKey { connection } = content else { return None };
                let address = self.addresses.get(usize::from(connection).checked_sub(1)?)?;
                let key = std::array::from_fn(|index| self.image.byte_at(start.offset(2 + index as i64)));

                Some((*address, key))
            })
            .collect()
    }

    fn peers(&self) -> BTreeSet<[u8; 2]> {
        self.rows(TableKind::SecurityPeers)
            .filter_map(|(_, content)| match content {
                RowContent::Peer { address, .. } => Some(address.0),
                _ => None,
            })
            .collect()
    }

    fn objects(&self) -> BTreeMap<u16, u8> {
        // The other bits are reserved, and a device ignores them.
        const SECURED: u8 = 0b11;

        self.rows(TableKind::ObjectSecurity)
            .filter_map(|(_, content)| match content {
                RowContent::ObjectSecurity { number, flags } => Some((number, flags & SECURED)),
                _ => None,
            })
            .collect()
    }

    /// The sequence number in each row of a peer.
    pub fn sequence_numbers(&self) -> impl Iterator<Item = ImageRange> {
        self.rows(TableKind::SecurityPeers).map(|(start, _)| ImageRange::new(start.offset(2), 6))
    }
}

/// How the tables of the `kinds` that were read differ in what they mean.
pub(super) fn security_differences(
    kinds: &[TableKind],
    project: &SecuritySide<'_>,
    device: &SecuritySide<'_>,
) -> Vec<Difference> {
    let mut differences = Vec::new();

    if kinds.contains(&TableKind::GroupKeys) {
        let (ours, theirs) = (project.keys(), device.keys());
        let group = |address: &u16| GroupAddress(address.to_be_bytes());

        let missing: Vec<_> = ours.keys().filter(|address| !theirs.contains_key(address)).map(group).collect();
        let surplus: Vec<_> = theirs.keys().filter(|address| !ours.contains_key(address)).map(group).collect();
        let has_other_key = |(address, key): &(&u16, &[u8; 16])| theirs.get(address).is_some_and(|other| other != *key);
        let other: Vec<_> = ours.iter().filter(has_other_key).map(|(address, _)| group(address)).collect();

        if !(missing.is_empty() && surplus.is_empty() && other.is_empty()) {
            differences.push(Difference::GroupKeys { missing, other, surplus });
        }
    }

    if kinds.contains(&TableKind::SecurityPeers) {
        let (ours, theirs) = (project.peers(), device.peers());
        let only = |some: &BTreeSet<[u8; 2]>, others| some.difference(others).copied().map(IndividualAddress).collect();
        let (missing, surplus): (Vec<_>, Vec<_>) = (only(&ours, &theirs), only(&theirs, &ours));

        if !(missing.is_empty() && surplus.is_empty()) {
            differences.push(Difference::SecurityPeers { missing, surplus });
        }
    }

    if kinds.contains(&TableKind::ObjectSecurity) {
        let theirs = device.objects();

        // Like the group objects, those that only the device has do not matter.
        // One that the device has no row for is not secured there.
        for (object, configured) in project.objects() {
            let device = theirs.get(&object).copied().unwrap_or(0);
            if configured != device {
                differences.push(Difference::ObjectSecurity { object, configured, device });
            }
        }
    }

    differences
}

// ================================================================================
// The IP side
// ================================================================================

/// A setting of the KNXnet/IP side that a download makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IpSetting {
    InstallationId,
    RoutingMulticastAddress,
    TimeToLive,
    FriendlyName,
    /// One bit for each way to get an address: 1 fixed, 2 BootP, 4 DHCP,
    /// 8 AutoIP.
    AddressAssignment,
    IpAddress,
    SubnetMask,
    DefaultGateway,
    /// The addresses of the tunnels.
    AdditionalAddresses,
    LatencyTolerance,
    SyncLatency,
    SecureManagement,
    SecureTunnelling,
    SecureRouting,
}

impl IpSetting {
    /// `None` for the keys, which cannot be read.
    fn of_property(property: u16) -> Option<Self> {
        Some(match property {
            51 => Self::InstallationId,
            53 => Self::AdditionalAddresses,
            55 => Self::AddressAssignment,
            60 => Self::IpAddress,
            61 => Self::SubnetMask,
            62 => Self::DefaultGateway,
            66 => Self::RoutingMulticastAddress,
            67 => Self::TimeToLive,
            76 => Self::FriendlyName,
            95 => Self::LatencyTolerance,
            96 => Self::SyncLatency,
            _ => return None,
        })
    }

    fn of_family(family: u8) -> Option<Self> {
        Some(match family {
            3 => Self::SecureManagement,
            4 => Self::SecureTunnelling,
            5 => Self::SecureRouting,
            _ => return None,
        })
    }

    /// Whether the setting is a service family that is secured (1) or not (0).
    pub const fn is_service(self) -> bool {
        matches!(self, Self::SecureManagement | Self::SecureTunnelling | Self::SecureRouting)
    }

    /// `octets` without those that only fill the property.
    fn without_fill(self, octets: &[u8]) -> Vec<u8> {
        match self {
            Self::FriendlyName => octets.iter().copied().take_while(|octet| *octet != 0).collect(),
            Self::AdditionalAddresses => {
                octets.chunks_exact(2).filter(|address| *address != [0xFF; 2]).flatten().copied().collect()
            }
            _ => octets.to_vec(),
        }
    }

    /// The value in `octets` as text, in no particular language.
    pub fn value_text(self, octets: &[u8]) -> String {
        match (self, octets) {
            (Self::FriendlyName, name) => name.iter().map(|octet| char::from(*octet)).collect(),
            (Self::AdditionalAddresses, addresses) => {
                let addresses = addresses.chunks_exact(2).map(|address| IndividualAddress([address[0], address[1]]));

                addresses.map(|address| address.to_string()).collect::<Vec<_>>().join(", ")
            }
            (_, [a, b, c, d]) => format!("{a}.{b}.{c}.{d}"),
            (_, [high, low]) => u16::from_be_bytes([*high, *low]).to_string(),
            (Self::AddressAssignment, [methods]) => {
                let names = [(1, "fixed"), (2, "BootP"), (4, "DHCP"), (8, "AutoIP")];
                let chosen: Vec<_> =
                    names.iter().filter(|(bit, _)| methods & bit != 0).map(|(_, name)| *name).collect();

                chosen.join(", ")
            }
            (_, [value]) => value.to_string(),
            (_, octets) => octets.iter().map(|octet| format!("{octet:02X}")).collect(),
        }
    }
}

impl fmt::Display for IpSetting {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InstallationId => "project installation number",
            Self::RoutingMulticastAddress => "routing multicast address",
            Self::TimeToLive => "multicast time to live",
            Self::FriendlyName => "name",
            Self::AddressAssignment => "IP address assignment",
            Self::IpAddress => "IP address",
            Self::SubnetMask => "subnet mask",
            Self::DefaultGateway => "default gateway",
            Self::AdditionalAddresses => "additional individual addresses",
            Self::LatencyTolerance => "multicast latency tolerance",
            Self::SyncLatency => "sync latency fraction",
            Self::SecureManagement => "secure device management",
            Self::SecureTunnelling => "secure tunnelling",
            Self::SecureRouting => "secure routing",
        })
    }
}

/// Compare the IP settings that a download writes. Returns the differences, and
/// the properties as they were read; `None` where the device gave none.
pub(super) async fn ip_side<D: DeviceManagement>(
    target: &mut Target<'_, D>,
    configured: &Device,
    online: &OnlineFacts,
) -> Result<Option<(Vec<Difference>, Image)>, LoadError> {
    if !configured.has_tool_managed_ip_configuration() {
        return Ok(None);
    }

    // A build of the IP configuration alone has no procedure, which would tell
    // what is written over a secured connection only.
    let built = build(target, configured, online, DownloadOptions::IP_CONFIGURATION | DownloadOptions::PARAMETERS)?;
    let (Some(image), Some(procedure)) = (&built.image, &built.procedure) else { return Ok(None) };

    let is_secure = target.session.is_secure();
    let mut read = Image::new();
    let mut settings = Vec::new();

    for control in procedure.controls() {
        // A download over this connection would not write it either.
        if control.secure_only() && !is_secure {
            continue;
        }

        match control.as_record() {
            Some(LoadControl::LdCtrlWriteProp(write)) if write.obj_type == Some(IP_PARAMETERS) => {
                let location = ResourceLocation::property(IP_PARAMETERS, 0, write.prop_id, 0);
                let Some(setting) = IpSetting::of_property(write.prop_id) else { continue };
                let Some(segment) = image.covering(location, 1) else { continue };

                if let Some(octets) = given(target.read_resource(&location, segment.size()).await)? {
                    settings.push((setting, segment.data().to_vec(), octets.clone()));
                    read.merge(Segment::unmasked(location, octets));
                }
            }
            Some(LoadControl::LdCtrlInvokeFunctionProp(invoke))
                if invoke.obj_type == Some(IP_PARAMETERS) && invoke.prop_id == SECURED_SERVICES =>
            {
                let input = invoke.inline_data.as_deref().and_then(|digits| inline(digits).ok()).unwrap_or_default();
                let [_, _, family, version] = input[..] else { continue };
                let Some(setting) = IpSetting::of_family(family) else { continue };
                let Some(index) = given(target.locate_object(IP_PARAMETERS, 0).await)? else { continue };

                let state = target.function_state(IP_PARAMETERS, 0, index, SECURED_SERVICES, &[0, 0, family]).await;
                if let Some([_, _, held]) = given(state)?.flatten().as_deref() {
                    settings.push((setting, vec![version], vec![*held]));
                }
            }
            _ => {}
        }
    }

    if settings.is_empty() {
        return Ok(None);
    }

    let differences = settings.into_iter().filter_map(|(setting, configured, device)| {
        let (configured, device) = (setting.without_fill(&configured), setting.without_fill(&device));

        (configured != device).then_some(Difference::IpSetting { setting, configured, device })
    });

    Ok(Some((differences.collect(), read)))
}

// ================================================================================
// The program's own memory
// ================================================================================

/// Compare what a full download writes to memory besides the configuration.
/// `configuration` is the image of that, and `left_out` what is not compared in
/// any case. Returns the differences, and the memory as it was read.
pub(super) async fn program_memory<D: DeviceManagement>(
    target: &mut Target<'_, D>,
    configured: &Device,
    online: &OnlineFacts,
    configuration: &Image,
    left_out: &[ImageRange],
) -> Result<(Vec<OctetDifference>, Image), LoadError> {
    let options = DownloadOptions::APPLICATION.without(DownloadOptions::IP_CONFIGURATION);
    let mut built = build(target, configured, online, options)?;
    let written = transfers(&built, &target.profile);
    let Some(mut nominal) = built.image.take() else { return Ok(Default::default()) };

    // What the user may set on the device is the user's, and a download of the
    // program leaves the individual address alone.
    let adjustable = configured
        .applications
        .iter()
        .flat_map(|application| &application.parameters)
        .filter(|parameter| parameter.customer_adjustable)
        .map(|parameter| ImageRange::new(parameter.location, field_length(parameter)));
    let address = target.profile.individual_address_in_image();
    let address = address.map(|address| ImageRange::new(ResourceLocation::standard_memory(address), 2));
    let left_out: Vec<_> = left_out.iter().copied().chain(adjustable).chain(address).collect();

    // Only the octets to compare stay valid.
    for segment in nominal.iter_mut() {
        let start = *segment.location();
        let mask = (0..segment.size()).map(|index| {
            let octet = ImageRange::new(start.offset(i64::from(index)), 1);
            let is_known = configuration.mask_at(octet.location) != 0;

            if is_known || left_out.iter().any(|range| range.overlaps(&octet)) {
                0
            } else {
                segment.mask().map_or(0xFF, |mask| mask[index as usize])
            }
        });
        let mask = mask.collect();
        segment.set_mask(Some(mask)).expect("the mask has one octet for each of the segment");
    }

    // Not all that an image holds is written: memory that loses its contents
    // only has a place there. A coupler gives its filter and slave memory in
    // other ways.
    let is_memory = |range: &ImageRange| {
        let space = range.location.space();

        !space.is_property() && !matches!(space, AddressSpace::LcFilterMemory | AddressSpace::LcSlaveMemory)
    };
    let mut wanted = nominal.clone();
    let mut read = Image::new();
    for range in written.into_iter().flatten().filter(is_memory) {
        read.merge(target.read_held(range, &wanted).await?);

        // More than one control can write the same octets.
        if let Some(segment) = wanted.covering_mut(range.location, range.size) {
            segment.invalidate(range.location.start(), range.size).expect("the segment covers the range");
        }
    }

    let first_app_object = u16::from(target.profile.first_app_object_index());

    Ok((differing_octets(&nominal, &read, &[], first_app_object), read))
}

fn build<D: DeviceManagement>(
    target: &Target<'_, D>,
    configured: &Device,
    online: &OnlineFacts,
    options: DownloadOptions,
) -> Result<Build, LoadError> {
    let input =
        BuildInput { device: configured, profile: &target.profile, options, access: DeviceAccess::Remote, online };

    Ok(crate::build(&input)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::PlacedRow;

    /// A side with a key for each `(place of the address, key)`, and objects
    /// from number 1 on with their flags.
    fn side<'a>(image: &'a mut Image, addresses: &'a [u16], keys: &[(u16, u8)], objects: &[u8]) -> SecuritySide<'a> {
        let at = |property| ResourceLocation::property(SECURITY, 0, property, 0);
        let row = |index: usize, length: u32, content| PlacedRow { offset: index as u32 * length, length, content };

        let octets: Vec<u8> =
            keys.iter().flat_map(|(place, key)| place.to_be_bytes().into_iter().chain([*key; 16])).collect();
        image.merge(Segment::unmasked(at(53), octets));

        let keys = keys.iter().enumerate();
        let objects = objects.iter().enumerate();
        let table = |kind, property, rows: Vec<PlacedRow>| {
            let size = rows.iter().map(|row| row.length).sum();

            PlacedTable { kind, range: ImageRange::new(at(property), size), pointers: Vec::new(), rows }
        };
        let tables = vec![
            table(
                TableKind::GroupKeys,
                53,
                keys.map(|(index, (place, _))| row(index, 18, RowContent::GroupKey { connection: *place })).collect(),
            ),
            table(
                TableKind::ObjectSecurity,
                61,
                objects
                    .map(|(index, flags)| {
                        row(index, 1, RowContent::ObjectSecurity { number: index as u16 + 1, flags: *flags })
                    })
                    .collect(),
            ),
        ];

        SecuritySide { image, addresses, tables }
    }

    #[test]
    fn keys_are_compared_by_their_group_address_and_not_by_their_place() {
        const BOTH: [TableKind; 2] = [TableKind::GroupKeys, TableKind::ObjectSecurity];
        let (mut ours, mut theirs) = (Image::new(), Image::new());
        let project = side(&mut ours, &[0x0801, 0x0802, 0x0803], &[(1, 0xAA), (2, 0xBB)], &[3, 3, 0]);

        // The device has one more address in front, and an object more.
        let same = side(&mut theirs, &[0x0001, 0x0801, 0x0802], &[(2, 0xAA), (3, 0xBB)], &[3, 3, 0, 3]);
        assert_eq!(security_differences(&BOTH, &project, &same), []);

        let mut theirs = Image::new();
        let other = side(&mut theirs, &[0x0801, 0x0803], &[(1, 0xAB), (2, 0xCC), (9, 0xDD)], &[3]);
        let found = security_differences(&BOTH, &project, &other);
        let group = |raw: u16| vec![GroupAddress(raw.to_be_bytes())];
        assert_eq!(found, [
            Difference::GroupKeys { missing: group(0x0802), other: group(0x0801), surplus: group(0x0803) },
            Difference::ObjectSecurity { object: 2, configured: 3, device: 0 },
        ]);
        assert_eq!(
            found[0].to_string(),
            "the group keys differ; missing in the device: 1/0/2; another key: 1/0/1; only in the device: 1/0/3"
        );

        // A table that was not read is not compared.
        assert_eq!(security_differences(&[], &project, &other), []);
    }

    #[test]
    fn what_only_fills_a_property_is_no_value() {
        assert_eq!(IpSetting::FriendlyName.without_fill(b"Router\0\0"), b"Router");
        assert_eq!(IpSetting::AdditionalAddresses.without_fill(&[0x11, 1, 0xFF, 0xFF]), [0x11, 1]);

        assert_eq!(IpSetting::AdditionalAddresses.value_text(&[0x11, 1, 0x11, 2]), "1.1.1, 1.1.2");
        assert_eq!(IpSetting::IpAddress.value_text(&[192, 0, 2, 1]), "192.0.2.1");
        assert_eq!(IpSetting::AddressAssignment.value_text(&[5]), "fixed, DHCP");
    }
}
