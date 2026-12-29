//! Find the group tables in a device that no project describes.
//!
//! A build knows where it puts its tables. Here there is only the mask, which
//! says where to look: at a fixed address, or where a pointer in the memory or
//! a property leads to. How long a table is, it says itself. So it takes
//! several steps to get to one, and each needs what the step before has read:
//!
//! ```text
//! pointer -> count -> rows
//! ```
//!
//! [`find_tables`] takes what is known so far and says what to read next.

use super::decode::Source;
use super::placed::{PlacedTable, TableKind, group_tables};
use crate::image::{Image, Segment};
use crate::location::{AddressSpace, ImageRange, ResourceLocation};
use crate::profile::{DeviceAccess, DeviceProfile, ManagementStyle, ResourceFlavour, ResourceName};

const TABLES: [(TableKind, ResourceName, ResourceName); 3] = [
    (TableKind::GroupAddresses, ResourceName::GroupAddressTable, ResourceName::GroupAddressTablePtr),
    (TableKind::Associations, ResourceName::GroupAssociationTable, ResourceName::GroupAssociationTablePtr),
    (TableKind::GroupObjects, ResourceName::GroupObjectTable, ResourceName::GroupObjectTablePtr),
];

/// No table is longer than the memory that the older masks can address. A count
/// that says so was never written.
const LONGEST: usize = 0x1_0000;

/// What [`find_tables`] made of the octets that are known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FoundTables {
    /// The tables that are complete, each at its address in the memory of the
    /// device.
    pub tables: Vec<PlacedTable>,
    /// What has to be known to find more: standard memory, and properties by
    /// the index of their object.
    pub wanted: Vec<ImageRange>,
}

/// Find the tables of a device with the mask of `profile` in `held`, which has
/// what was read of its standard memory and of its
/// [system properties](ResourceLocation::system_property).
///
/// `unavailable` is what the device does not give, and is not asked for again.
/// `association_entry_size` is the width of an association in octets, for a
/// mask that leaves it to the device.
///
/// Left out are tables that only a product places, as the group objects of a
/// System 7 device, and the filter tables of couplers.
///
/// TODO: Filter tables. They are 8 KiB long and mostly take services of their
/// own.
pub fn find_tables(
    profile: &DeviceProfile,
    held: &Image,
    association_entry_size: Option<u8>,
    unavailable: &[ImageRange],
) -> FoundTables {
    if !profile.has_group_communication() {
        return FoundTables::default();
    }

    let mut search = Search {
        profile,
        held,
        association_entry_size,
        unavailable,
        // Some masks can be loaded in two ways, each with other pointers. The
        // newer way leaves a reference in a property, and the older one does not.
        style: Some(ManagementStyle::LoadStateMachine),
        image: held.clone(),
        moved: Vec::new(),
        wanted: Vec::new(),
    };
    let mut complete: Vec<_> = TABLES.into_iter().filter(|table| search.lay_out(table).is_some()).collect();
    if complete.is_empty() && search.wanted.is_empty() {
        search.style = Some(ManagementStyle::Simple);
        complete = TABLES.into_iter().filter(|table| search.lay_out(table).is_some()).collect();
    }

    let mut tables = Vec::new();
    group_tables(&search.source(), &mut tables);
    // One that is not known to its end would pass for a shorter one.
    tables.retain(|table| complete.iter().any(|(kind, ..)| *kind == table.kind));
    for table in &mut tables {
        table.range.location = search.in_device(table.range.location);
    }

    FoundTables { tables, wanted: search.wanted }
}

struct Search<'a> {
    profile: &'a DeviceProfile,
    held: &'a Image,
    association_entry_size: Option<u8>,
    unavailable: &'a [ImageRange],
    style: Option<ManagementStyle>,
    /// What is held, by the locations that the mask has for it as well.
    image: Image,
    /// Relative memory, and the address that it begins at.
    moved: Vec<(ResourceLocation, u32)>,
    wanted: Vec<ImageRange>,
}

impl Search<'_> {
    fn source(&self) -> Source<'_> {
        Source {
            image: &self.image,
            procedure: None,
            device: None,
            profile: self.profile,
            style: self.style,
            association_entry_size: self.association_entry_size,
        }
    }

    /// Bring one table to where the decoder looks for it. `None` if it is not
    /// there, or not known to its end. What is missing is then wanted.
    fn lay_out(&mut self, (_, table, pointer): &(TableKind, ResourceName, ResourceName)) -> Option<()> {
        let resource = self.profile.resource(*table, DeviceAccess::Remote, self.style)?;
        let location = resource.location?;
        let base = match location.space() {
            AddressSpace::StandardMemory => location.start(),
            AddressSpace::Pointer | AddressSpace::RelativeMemory | AddressSpace::RelativeMemoryByObjectType => {
                self.pointed(*pointer)?
            }
            _ => return None,
        };

        let (count_width, header, width) = self.source().layout(resource.flavour?)?;
        let at = ResourceLocation::standard_memory(base);
        let count = self.octets(ImageRange::new(at, count_width as u32))?;
        // Memory that was erased has no table, and would count as the longest.
        if count.iter().all(|octet| *octet == 0xFF) {
            return None;
        }
        let count = count.iter().fold(0, |count, octet| count << 8 | usize::from(*octet));
        let length = count_width + header + count * width;
        if length > LONGEST {
            return None;
        }
        let octets = self.octets(ImageRange::new(at, length as u32))?;

        if location.space() != AddressSpace::StandardMemory && location.space() != AddressSpace::Pointer {
            self.image.merge(Segment::unmasked(location, octets));
            self.moved.push((location, base));
        }

        Some(())
    }

    /// The address in `pointer`.
    fn pointed(&mut self, pointer: ResourceName) -> Option<u32> {
        let resource = self.profile.resource(pointer, DeviceAccess::Remote, self.style)?;
        let location = resource.location?;

        // The mask has the address itself. The decoder reads it like any other.
        if location.space() == AddressSpace::Constant {
            let address = location.start().to_be_bytes();
            let octets = address.get(address.len().checked_sub(resource.length as usize)?..)?;
            self.image.merge(Segment::unmasked(location, octets.to_vec()));

            return Some(location.start());
        }

        let octets = self.octets(ImageRange::new(location, resource.length))?;
        let address = octets.iter().fold(0, |address, octet| address << 8 | u32::from(*octet));
        // What was never loaded has no place.
        let is_set = octets.iter().any(|octet| *octet != 0) && octets.iter().any(|octet| *octet != 0xFF);

        match resource.flavour? {
            ResourceFlavour::PtrStandardMemory => Some(address),
            ResourceFlavour::PtrStandardMemory100 => Some(0x100 + address),
            _ => None,
        }
        .filter(|_| is_set)
    }

    /// The octets of `range`, if all of them are known. If not, they are wanted.
    fn octets(&mut self, range: ImageRange) -> Option<Vec<u8>> {
        let known = self.held.covering(range.location, range.size).and_then(|segment| {
            let start = (range.location.start() - segment.location().start()) as usize;
            let octets = start..start + range.size as usize;
            let is_known = segment.mask().is_none_or(|mask| mask[octets.clone()].iter().all(|bits| *bits == 0xFF));

            is_known.then(|| segment.data()[octets].to_vec())
        });

        if known.is_none() && !self.unavailable.iter().any(|gap| gap.overlaps(&range)) && !self.wanted.contains(&range)
        {
            self.wanted.push(range);
        }

        known
    }

    /// Where the device has what the mask has at `location`.
    fn in_device(&self, location: ResourceLocation) -> ResourceLocation {
        let moved = self.moved.iter().find(|(from, _)| from.with_start(location.start()) == location);

        moved.map_or(location, |(from, base)| ResourceLocation::standard_memory(base + location.start() - from.start()))
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::MasterData;
    use zweidraehte_proto::address::GroupAddress;

    use super::*;
    use crate::build::RowContent;

    const MASKS: &str = r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Id="MD-1" Version="1"><MaskVersions>
      <MaskVersion Id="MV-0012" MaskVersion="18" Name="BCU 1" ManagementModel="Bcu1"><HawkConfigurationData><Resources>
        <Resource Name="GroupAddressTable" Access="remote">
          <Location AddressSpace="StandardMemory" StartAddress="278" />
          <ResourceType Length="1" Flavour="AddressTable_Bcu1" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
        <Resource Name="GroupAssociationTablePtr" Access="remote">
          <Location AddressSpace="StandardMemory" StartAddress="273" />
          <ResourceType Length="1" Flavour="Ptr_StandardMemory100" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
        <Resource Name="GroupAssociationTable" Access="remote">
          <Location AddressSpace="Pointer" PtrResource="GroupAssociationTablePtr" />
          <ResourceType Length="1" Flavour="AssociationTable_Bcu1" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
      </Resources></HawkConfigurationData></MaskVersion>
      <MaskVersion Id="MV-07B0" MaskVersion="1968" Name="System B" ManagementModel="SystemB"><HawkConfigurationData><Resources>
        <Resource Name="GroupAddressTablePtr" Access="remote">
          <Location AddressSpace="SystemProperty" InterfaceObjectRef="1" PropertyID="7" StartAddress="0" />
          <ResourceType Length="4" Flavour="Ptr_StandardMemory" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
        <Resource Name="GroupAddressTable" Access="remote">
          <Location AddressSpace="RelativeMemory" InterfaceObjectRef="1" PropertyID="7" StartAddress="0" />
          <ResourceType Length="2" Flavour="AddressTable_SystemB" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
        <Resource Name="GroupAssociationTablePtr" Access="remote">
          <Location AddressSpace="SystemProperty" InterfaceObjectRef="2" PropertyID="7" StartAddress="0" />
          <ResourceType Length="4" Flavour="Ptr_StandardMemory" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
        <Resource Name="GroupAssociationTable" Access="remote">
          <Location AddressSpace="RelativeMemory" InterfaceObjectRef="2" PropertyID="7" StartAddress="0" />
          <ResourceType Length="2" Flavour="AssociationTable_SystemB" />
          <AccessRights Read="Configuration" Write="Configuration" />
        </Resource>
      </Resources></HawkConfigurationData></MaskVersion>
    </MaskVersions></MasterData></KNX>"#;

    fn profile(mask: &str) -> DeviceProfile {
        let master: MasterData = MASKS.parse().expect("literal is Master Data");

        DeviceProfile::from_master_data(&master, mask, 0, Vec::new()).expect("the mask is in it")
    }

    /// Read from `device` what is wanted, until there is nothing more. Also
    /// returns how many steps it took.
    fn explore(mask: &str, device: &[(ResourceLocation, &[u8])]) -> (Vec<PlacedTable>, usize) {
        let profile = profile(mask);
        let mut all = Image::new();
        for (location, octets) in device {
            all.merge(Segment::unmasked(*location, octets.to_vec()));
        }
        let (mut held, mut gaps) = (Image::new(), Vec::new());

        for step in 0.. {
            let found = find_tables(&profile, &held, None, &gaps);
            if found.wanted.is_empty() {
                return (found.tables, step);
            }

            for range in found.wanted {
                match all.covering(range.location, range.size) {
                    Some(segment) => {
                        let start = (range.location.start() - segment.location().start()) as usize;
                        let octets = segment.data()[start..start + range.size as usize].to_vec();
                        held.merge(Segment::unmasked(range.location, octets));
                    }
                    None => gaps.push(range),
                }
            }
        }

        unreachable!("the steps do not end")
    }

    fn property(object: u16) -> ResourceLocation {
        ResourceLocation::system_property(object, 7, 0)
    }

    fn contents(table: &PlacedTable) -> Vec<RowContent> {
        table.rows.iter().map(|row| row.content).collect()
    }

    #[test]
    fn tables_that_the_device_placed_are_found_by_its_references() {
        let (tables, steps) = explore("MV-07B0", &[
            (property(1), &[0, 0, 0x40, 0x10]),
            (property(2), &[0, 0, 0x41, 0x00]),
            (ResourceLocation::standard_memory(0x4010), &[0, 2, 0x08, 0x01, 0x08, 0x02]),
            (ResourceLocation::standard_memory(0x4100), &[0, 1, 0x02, 0x05]),
        ]);

        let [addresses, associations] = &tables[..] else { panic!("{tables:?}") };
        assert_eq!(addresses.range, ImageRange::new(ResourceLocation::standard_memory(0x4010), 6));
        assert_eq!(addresses.pointers, [ImageRange::new(property(1), 4)]);
        assert_eq!(
            contents(addresses),
            [[0x08, 0x01], [0x08, 0x02]].map(|it| RowContent::GroupAddress(GroupAddress(it)))
        );
        assert_eq!(associations.range.location, ResourceLocation::standard_memory(0x4100));
        assert!(matches!(contents(associations)[..], [RowContent::Association { connection: 2, object: 5, .. }]));
        assert_eq!(steps, 3, "the references, the counts and the rows");
    }

    #[test]
    fn tables_in_the_page_of_a_bcu_1_are_found_by_an_offset() {
        let mut page = [0u8; 0x20];
        page[0x01] = 0x1C;
        // Its own address and one group address, then one association.
        page[0x06..0x0B].copy_from_slice(&[2, 0x11, 0x05, 0x08, 0x01]);
        page[0x0C..0x0F].copy_from_slice(&[1, 1, 0]);
        let (tables, _) = explore("MV-0012", &[(ResourceLocation::standard_memory(0x110), &page)]);

        let [addresses, associations] = &tables[..] else { panic!("{tables:?}") };
        assert_eq!(addresses.range, ImageRange::new(ResourceLocation::standard_memory(0x116), 5));
        assert!(matches!(contents(addresses)[..], [RowContent::OwnAddress(_), RowContent::GroupAddress(_)]));
        assert_eq!(associations.range, ImageRange::new(ResourceLocation::standard_memory(0x11C), 3));
    }

    #[test]
    fn what_was_never_loaded_or_is_not_given_is_no_table() {
        // No reference, and one to memory that was erased.
        let erased = ResourceLocation::standard_memory(0x4100);
        let (tables, _) =
            explore("MV-07B0", &[(property(1), &[0; 4]), (property(2), &[0, 0, 0x41, 0]), (erased, &[0xFF; 16])]);
        assert_eq!(tables, []);

        // The rows are refused, or all of it is.
        let cut = ResourceLocation::standard_memory(0x4010);
        let (tables, _) = explore("MV-07B0", &[(property(1), &[0, 0, 0x40, 0x10]), (cut, &[0, 9, 0x08, 0x01])]);
        assert_eq!(tables, []);
        assert_eq!(explore("MV-07B0", &[]).0, []);
    }
}
