//! The group tables in what was read from a device.

use zweidraehte_download::build::{FoundTables, find_tables};
use zweidraehte_download::profile::{DeviceProfile, ResourceName};
use zweidraehte_download::{Image, ImageRange, PropertyDataType, ResourceLocation, Segment};
use zweidraehte_proto::pid;

use crate::{MemoryService, Reading, Snapshot};

impl Snapshot {
    /// All octets that were read, by their place in the device: standard memory,
    /// and the properties by the index of their object.
    ///
    /// The extended service names the same memory as the plain one, so both are
    /// taken. What the user service leads to is up to the device, and is left out.
    pub fn image(&self) -> Image {
        let mut image = Image::new();

        for service in [MemoryService::MemoryExtended, MemoryService::Memory] {
            let mut run: Option<(u32, Vec<u8>)> = None;
            let read = self.memory.octets(service).filter_map(|(at, octet)| Some((at, *octet.value()?)));

            for (at, octet) in read {
                match &mut run {
                    Some((start, octets)) if *start + octets.len() as u32 == at => octets.push(octet),
                    _ => {
                        if let Some(done) = run.replace((at, vec![octet])) {
                            image.merge(in_memory(done));
                        }
                    }
                }
            }
            if let Some(done) = run {
                image.merge(in_memory(done));
            }
        }
        // The runs of the one service may touch those of the other.
        image.combine_adjacent();

        for (object, property) in self.properties() {
            if let Reading::Read(value) = &property.value {
                let location = ResourceLocation::system_property(object, property.id(), 0);
                image.merge(Segment::unmasked(location, value.octets.clone()));
            }
        }

        image
    }

    /// The group tables that `profile`, that of the mask, finds in what was read.
    /// [`Inspector::read_tables`](crate::Inspector::read_tables) reads what they
    /// take.
    pub fn tables(&self, profile: &DeviceProfile) -> FoundTables {
        find_tables(profile, &self.image(), self.association_size(profile), &self.gaps())
    }

    /// How many octets an association has, where the mask leaves that to the
    /// device. It then says so by the type of the table's property.
    fn association_size(&self, profile: &DeviceProfile) -> Option<u8> {
        let (object, property) = association_table(profile)?;

        match self.property(object, property)?.data_type() {
            PropertyDataType::GENERIC_02 => Some(2),
            PropertyDataType::GENERIC_04 => Some(4),
            _ => None,
        }
    }

    /// What the device did not give when it was asked.
    fn gaps(&self) -> Vec<ImageRange> {
        let services = [MemoryService::Memory, MemoryService::MemoryExtended].into_iter();
        let octets = services.flat_map(|service| self.memory.octets(service));
        let octets = octets.filter(|(_, octet)| octet.reason().is_some());
        let octets = octets.map(|(at, _)| ImageRange::new(ResourceLocation::standard_memory(at), 1));

        let properties = self.properties().filter(|(_, property)| {
            !property.is_described || !matches!(property.value, Reading::Read(_) | Reading::NotRead)
        });
        // As long as any reference can be.
        let properties = properties
            .map(|(object, property)| ImageRange::new(ResourceLocation::system_property(object, property.id(), 0), 4));

        octets.chain(properties).collect()
    }

    fn properties(&self) -> impl Iterator<Item = (u16, &crate::Property)> {
        let listed = self.objects.iter().flat_map(|object| object.properties.iter().map(|it| (object.index, it)));

        listed.chain(self.unlisted())
    }
}

/// The property with the associations, for a mask that has them in two widths.
pub(crate) fn association_table(profile: &DeviceProfile) -> Option<(u16, u16)> {
    if !profile.may_have_4_byte_association_entries() {
        return None;
    }
    let location = profile.remote_resource(ResourceName::GroupAssociationTable)?.location?;

    Some((location.object(), pid::TABLE))
}

fn in_memory((start, octets): (u32, Vec<u8>)) -> Segment {
    Segment::unmasked(ResourceLocation::standard_memory(start), octets)
}
