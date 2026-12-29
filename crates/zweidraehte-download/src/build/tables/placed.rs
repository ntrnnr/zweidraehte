//! Say what a finished build has where, for whoever looks into it.
//!
//! A build merges everything it writes into one image, which does not tell
//! what an octet is for. This finds the tables in it again, by the decoder a
//! comparison uses, and gives the meaning of each row.

use std::iter::once;
use std::ops::Range;

use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use super::decode::{self, Rows, Source, Window};
use crate::build::{Build, BuildInput};
use crate::image::Image;
use crate::interp::Variables;
use crate::location::{AddressSpace, ImageRange, ResourceLocation};
use crate::procedure::{Control, Procedure};
use crate::profile::{DeviceProfile, ResourceName};

const IP_PARAMETERS: u16 = 11;
const SECURITY: u16 = 17;

/// What a table is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TableKind {
    GroupAddresses,
    Associations,
    GroupObjects,
    /// The addresses a coupler passes on.
    Filter,
    GroupKeys,
    /// The devices that may send secured telegrams, with the last sequence
    /// number taken from each.
    SecurityPeers,
    ObjectSecurity,
}

/// The meaning of one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RowContent {
    /// The first row of an address table that counts in one octet.
    OwnAddress(IndividualAddress),
    GroupAddress(GroupAddress),
    Association {
        /// The position of the group address in the address table, counted
        /// from one.
        connection: u16,
        object: u16,
        /// Whether the object sends on this address.
        sending: bool,
        /// A row that is only there because every object needs one.
        unused: bool,
    },
    Object {
        number: u16,
        /// Priority in bits 0 and 1, then communication, read, write, read
        /// on init, transmit and update.
        flags: u8,
        /// The width of the value in bits, where the row says it.
        size: Option<u16>,
    },
    /// The key itself is not repeated here.
    GroupKey {
        connection: u16,
    },
    Peer {
        address: IndividualAddress,
        sequence: u64,
    },
    ObjectSecurity {
        number: u16,
        flags: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedRow {
    /// How far into the table the row starts.
    pub offset: u32,
    pub length: u32,
    pub content: RowContent,
}

/// A table with its place in the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedTable {
    pub kind: TableKind,
    /// The table with its count, by the location the image has it under.
    pub range: ImageRange,
    /// Where the image says where the table is.
    pub pointers: Vec<ImageRange>,
    pub rows: Vec<PlacedRow>,
}

/// The tables in the image of `build`, which was made from `input`. A table
/// the build does not write, or of a layout not known here, is left out.
pub fn placed_tables(input: &BuildInput<'_>, build: &Build) -> Vec<PlacedTable> {
    let (Some(image), Some(first)) = (&build.image, input.device.applications.first()) else { return Vec::new() };

    let source = Source {
        image,
        procedure: build.procedure.as_ref(),
        device: Some(input.device),
        profile: input.profile,
        style: Some(input.profile.build_management_style(input.access, first.load_style)),
        association_entry_size: input.online.association_entry_size,
    };
    let mut tables = group_and_filter_tables(&source);

    let first_object = u16::from(decode::counts_from_one(source.object_flavour()));
    tables.extend(security_tables(&source, first_object));

    tables
}

/// The tables of `source` that say how the device communicates in groups. This
/// also works on an image that was read from a device, of which parts may be
/// missing.
pub(crate) fn group_and_filter_tables(source: &Source<'_>) -> Vec<PlacedTable> {
    let mut tables = Vec::new();

    if source.profile.has_group_communication() {
        group_tables(source, &mut tables);
    }

    if source.profile.has_filter_table() {
        tables.extend(filter_table(source));
    }

    tables
}

pub(super) fn group_tables(source: &Source<'_>, tables: &mut Vec<PlacedTable>) {
    let flavour = source.object_flavour();
    let found = |table, pointer| {
        let mut ranges = Vec::new();
        let rows = source.rows(table, pointer, &mut ranges).filter(|rows| rows.is_defined)?;

        // The table itself comes first, unless it is a property, which
        // nothing points to.
        let pointers = ranges.into_iter().skip(1).filter(|range| source.image.covering(range.location, 1).is_some());

        Some((rows, pointers.collect::<Vec<_>>()))
    };

    let addresses = found(ResourceName::GroupAddressTable, ResourceName::GroupAddressTablePtr);
    let associations = found(ResourceName::GroupAssociationTable, ResourceName::GroupAssociationTablePtr);
    let objects = found(ResourceName::GroupObjectTable, ResourceName::GroupObjectTablePtr);
    let mut address_count = 0;

    if let Some((rows, pointers)) = addresses {
        let decoded = decode::decode_addresses(&rows, flavour);
        address_count = decoded.len();

        let own = rows.iter().take(usize::from(rows.short_count));
        let own = own.map(|row| RowContent::OwnAddress(IndividualAddress([row[0], row[1]])));
        let groups = decoded.into_iter().map(|address| RowContent::GroupAddress(GroupAddress(address.to_be_bytes())));
        tables.push(placed(TableKind::GroupAddresses, &rows, pointers, own.chain(groups)));
    }

    if let Some((rows, pointers)) = associations {
        let flavour = source.profile.association_table_flavour();
        let contents =
            decode::decode_associations(&rows, flavour, address_count).into_iter().map(|row| RowContent::Association {
                connection: row.connection,
                object: row.object,
                sending: row.sending,
                unused: row.unused,
            });
        tables.push(placed(TableKind::Associations, &rows, pointers, contents));
    }

    if let Some((rows, pointers)) = objects {
        // Tables that count from one are decoded with an object zero, which
        // has no row.
        let skipped = usize::from(decode::counts_from_one(flavour));
        let contents =
            decode::decode_objects(&rows, flavour).into_iter().enumerate().skip(skipped).map(|(number, object)| {
                RowContent::Object { number: number as u16, flags: object.flags, size: object.size }
            });
        tables.push(placed(TableKind::GroupObjects, &rows, pointers, contents));
    }
}

fn placed(
    kind: TableKind,
    rows: &Rows<'_>,
    pointers: Vec<ImageRange>,
    contents: impl Iterator<Item = RowContent>,
) -> PlacedTable {
    let (location, start, width) = (rows.location, rows.start as u32, rows.width as u32);
    let length = start + rows.iter().count() as u32 * width;
    let rows = contents
        .enumerate()
        .map(|(index, content)| PlacedRow { offset: start + index as u32 * width, length: width, content })
        .collect();

    PlacedTable { kind, range: ImageRange::new(location, length), pointers, rows }
}

/// A coupler has one bit for each group address. The rows are the addresses
/// whose bit is set.
fn filter_table(source: &Source<'_>) -> Option<PlacedTable> {
    let location = source.locate(ResourceName::GroupFilterTable, ResourceName::GroupFilterTablePtr)?;
    let length = source.resource(ResourceName::GroupFilterTable)?.length;
    let Window { location, data, mask } = source.window(location)?;
    let bits = data.get(..length as usize)?;
    if mask.is_some_and(|mask| mask.iter().take(bits.len()).all(|octet| *octet == 0)) {
        return None;
    }

    let rows = (0..length * 8)
        .filter(|address| bits[(address / 8) as usize] & (1 << (address % 8)) != 0)
        .map(|address| PlacedRow {
            offset: address / 8,
            length: 1,
            content: RowContent::GroupAddress(GroupAddress((address as u16).to_be_bytes())),
        })
        .collect();

    Some(PlacedTable { kind: TableKind::Filter, range: ImageRange::new(location, length), pointers: Vec::new(), rows })
}

/// The tables of the security object, each with its property and the width of a
/// row in octets.
pub(crate) const SECURITY_TABLES: [(TableKind, u16, usize); 3] =
    [(TableKind::GroupKeys, 53, 18), (TableKind::SecurityPeers, 54, 8), (TableKind::ObjectSecurity, 61, 1)];

/// The tables of the security object, which are the same in every family but
/// for the number their objects start from.
pub(crate) fn security_tables(source: &Source<'_>, first_object: u16) -> Vec<PlacedTable> {
    let word = |row: &[u8]| u16::from_be_bytes([row[0], row[1]]);
    let content = |kind, index: usize, row: &[u8]| match kind {
        TableKind::GroupKeys => RowContent::GroupKey { connection: word(row) },
        TableKind::SecurityPeers => RowContent::Peer {
            address: IndividualAddress([row[0], row[1]]),
            sequence: row[2..].iter().fold(0, |sequence, octet| (sequence << 8) | u64::from(*octet)),
        },
        _ => RowContent::ObjectSecurity { number: first_object + index as u16, flags: row[0] },
    };

    SECURITY_TABLES
        .into_iter()
        .filter_map(|(kind, property, width)| {
            let Window { location, data, .. } = source.window(ResourceLocation::property(SECURITY, 0, property, 0))?;
            let rows = data.chunks_exact(width).enumerate().map(|(index, row)| PlacedRow {
                offset: (index * width) as u32,
                length: width as u32,
                content: content(kind, index, row),
            });

            Some(PlacedTable {
                kind,
                range: ImageRange::new(location, data.len() as u32),
                pointers: Vec::new(),
                rows: rows.collect(),
            })
        })
        .collect()
}

/// Which of the `size` octets at `location` are keys, or what a key can be
/// had from, as offsets from `location`. They are for nobody who only wants
/// to see how an image is laid out.
pub fn key_octets(location: &ResourceLocation, size: u32) -> Vec<Range<u32>> {
    if location.space() != AddressSpace::Property {
        return Vec::new();
    }

    match (location.object(), location.property_id()) {
        // Each key follows the number of its group address.
        (SECURITY, 53) => {
            let start = location.start();
            let rows = start / 18..(start + size).div_ceil(18);

            rows.map(|row| (row * 18 + 2).max(start)..((row + 1) * 18).min(start + size))
                .filter(|octets| octets.start < octets.end)
                .map(|octets| octets.start - start..octets.end - start)
                .collect()
        }
        // The key tables for single devices, the tool key and, of an IP
        // device, the backbone key and what its passwords are checked by.
        (SECURITY, 52 | 55..=57) | (IP_PARAMETERS, 91..=93) => once(0..size).collect(),
        _ => Vec::new(),
    }
}

/// For each control of the procedure in `build`, the octets of the image it
/// writes to the device. `None` for a control that writes none, or brings
/// them along itself.
///
/// What a device already holds is left out while the procedure runs, so this
/// is the most that is sent.
pub fn transfers(build: &Build, profile: &DeviceProfile) -> Vec<Option<ImageRange>> {
    let controls = build.procedure.iter().flat_map(Procedure::controls);
    let Some(image) = &build.image else { return controls.map(|_| None).collect() };

    // The controls before an allocation say whether the segment is written
    // at once.
    let mut writes_segments = Variables::default().segment_write;

    controls
        .map(|control| {
            if let Some(LoadControl::LdCtrlSetControlVariable(variable)) = control.as_record()
                && variable.name == "EnableSegmentWrite"
            {
                writes_segments = variable.value;
            }

            transferred(control, image, profile, writes_segments)
        })
        .collect()
}

fn transferred(control: &Control, image: &Image, profile: &DeviceProfile, writes_segments: bool) -> Option<ImageRange> {
    let has_all =
        |inline: &Option<String>, size: u32| inline.as_ref().is_some_and(|data| data.len() / 2 >= size as usize);

    let (location, size) = match control.as_record()? {
        // Only memory that keeps its contents is written there.
        LoadControl::LdCtrlAbsSegment(segment) if writes_segments && segment.mem_type & 3 == 3 => {
            (ResourceLocation::standard_memory(u32::from(segment.address)), u32::from(segment.size))
        }
        LoadControl::LdCtrlWriteMem(write) if !has_all(&write.inline_data, write.size) => {
            let space = match write.address_space.as_deref().unwrap_or("Standard") {
                "Standard" => AddressSpace::StandardMemory,
                "User" => AddressSpace::UserMemory,
                "LcSlave" => AddressSpace::LcSlaveMemory,
                "LcFilter" => AddressSpace::LcFilterMemory,
                _ => return None,
            };

            (ResourceLocation::memory(space, write.address), write.size)
        }
        LoadControl::LdCtrlWriteRelMem(write) if !has_all(&write.inline_data, write.size) => {
            let location = match write.obj_type {
                Some(object_type) => ResourceLocation::relative_memory_by_object_type(
                    object_type,
                    write.occurrence.unwrap_or(0),
                    write.offset,
                ),
                None => ResourceLocation::relative_memory(u16::from(write.obj_idx?), write.offset),
            };

            (location, write.size)
        }
        LoadControl::LdCtrlWriteProp(write) if write.inline_data.is_none() => {
            // Element zero is the number of elements.
            let start = u32::from(write.start_element.unwrap_or(1)).checked_sub(1)?;
            let at = |offset| match write.obj_type {
                Some(object_type) => {
                    ResourceLocation::property(object_type, write.occurrence.unwrap_or(0), write.prop_id, offset)
                }
                None => ResourceLocation::system_property(u16::from(write.obj_idx.unwrap_or(0)), write.prop_id, offset),
            };
            let width = u32::from(profile.property_element_size(&at(0)));

            // A count that is not given, or a width only the device knows,
            // is as much as there is.
            let size = write.count.map(|count| u32::from(count) * width).filter(|size| *size > 0);

            (at(start * width), size.unwrap_or(u32::MAX))
        }
        _ => return None,
    };

    let (index, view) = image.find_either_view(&location, u16::from(profile.first_app_object_index()))?;
    let segment = image.get(index)?;
    let end = segment.location().start() + segment.size();
    let size = size.min(end.checked_sub(view.start())?);

    (size > 0).then(|| ImageRange::new(view, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_keys_of_a_key_table_are_keys() {
        let keys = |start, size| key_octets(&ResourceLocation::property(SECURITY, 0, 53, start), size);

        assert_eq!(keys(0, 36), [2..18, 20..36]);
        // From the middle of the first key to the number of the third row.
        assert_eq!(keys(10, 28), [0..8, 10..26]);

        assert_eq!(
            key_octets(&ResourceLocation::property(IP_PARAMETERS, 0, 91, 0), 16),
            once(0..16).collect::<Vec<_>>()
        );
        assert!(key_octets(&ResourceLocation::property(SECURITY, 0, 54, 0), 16).is_empty());
        assert!(key_octets(&ResourceLocation::standard_memory(53), 16).is_empty());
    }
}
