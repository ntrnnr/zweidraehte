//! Decode group communication tables from a built or observed device image.
//!
//! Decode group objects, group addresses and associations using the device family's
//! table layout. Comparison uses the decoded entries because equivalent links can
//! occupy different addresses or table lengths.
//!
//! Decoding proceeds in three steps.
//!
//! 1. Locate the table using the mask resource, an image pointer, the resource's
//!    image location, a load-procedure allocation, or the product's placement, in
//!    that order.
//! 2. Determine its length from the table header and resource layout. For tables
//!    stored in properties, use the property length.
//! 3. Decode the rows using the object-table and association-table formats specified
//!    by the mask.
//!
//! Treat a missing table, an invalid length, or an unsupported table layout as an
//! empty table.

use crate::image::Image;
use crate::location::{AddressSpace, ImageRange, ResourceLocation};
use crate::procedure::Procedure;
use crate::profile::{DeviceAccess, DeviceProfile, ManagementStyle, ResourceFlavour, TableFormat};
use crate::profile::{ResourceInfo, ResourceName};
use crate::provider::Device;
use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_proto::com_object::ComObjectType;

/// One group object as its table describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DecodedObject {
    /// The packed flags (priority in bits 0–1, then communication, read,
    /// write, read-on-init, transmit, update), without the bits the family
    /// keeps for the device's own use.
    pub flags: u8,
    /// Group-object value width in bits, when the table format specifies it.
    pub size: Option<u16>,
}

/// One row of an association table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DecodedAssociation {
    /// The connection number: the position of the group address in the
    /// address table, counted from one.
    pub connection: u16,
    pub object: u16,
    /// Whether this is the link the object sends on.
    pub sending: bool,
    /// A row a family reserves for an object that sends on no address.
    pub unused: bool,
}

/// Group communication configuration decoded from an image.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct DecodedTables {
    /// The objects, by the number a link names them with.
    pub objects: Vec<DecodedObject>,
    /// The group addresses, in table order.
    pub addresses: Vec<u16>,
    pub associations: Vec<DecodedAssociation>,
    /// A coupler's filter table: one bit for each group address, set where
    /// the coupler passes the address on.
    pub filter: Option<Vec<u8>>,
    /// Image ranges occupied by tables and their pointers. A comparison that checks
    /// decoded rows skips these ranges during raw-byte comparison.
    pub ranges: Vec<ImageRange>,
}

impl DecodedTables {
    /// The group addresses `object` is linked to: the one it sends on
    /// first, then the others in the order of the address table. An
    /// address linked twice is there twice.
    pub(crate) fn addresses_of(&self, object: u16) -> Vec<u16> {
        let mut links: Vec<_> = self
            .associations
            .iter()
            .filter(|link| !link.unused && link.object == object)
            .filter(|link| (1..=self.addresses.len()).contains(&usize::from(link.connection)))
            .collect();

        // Stable, so that links of one address keep their table order.
        links.sort_by_key(|link| if link.sending { 0 } else { u32::from(link.connection) });
        links.iter().map(|link| self.addresses[usize::from(link.connection) - 1]).collect()
    }

    /// Whether any row links `object` to a connection the address table
    /// reaches. The reserved row of an object without a sending address
    /// names a connection beyond it. Connection zero counts: it names no
    /// address, and still is a row the device acts on.
    pub(crate) fn links(&self, object: u16) -> bool {
        self.associations
            .iter()
            .any(|link| link.object == object && usize::from(link.connection) <= self.addresses.len())
    }
}

/// Image and device metadata used to locate and decode its group communication
/// tables.
#[derive(Clone, Copy)]
pub(crate) struct Source<'a> {
    pub image: &'a Image,
    /// The procedure that loads the image, where the image is a built one.
    /// An image read from a device has none: its tables lie where the
    /// device says, not where a procedure would put them.
    pub procedure: Option<&'a Procedure>,
    /// `None` where no project says what device it is. Tables that only its
    /// product places are then not found.
    pub device: Option<&'a Device>,
    pub profile: &'a DeviceProfile,
    pub style: Option<ManagementStyle>,
    /// The width of an association row where the mask leaves it open.
    pub association_entry_size: Option<u8>,
}

/// What an image has from a location on.
pub(super) struct Window<'a> {
    pub(super) location: ResourceLocation,
    pub(super) data: &'a [u8],
    /// Which bits of `data` are valid; all of them without a mask.
    pub(super) mask: Option<&'a [u8]>,
}

/// The rows of one table.
pub(super) struct Rows<'a> {
    /// Where the image has the table, which starts with its count unless it
    /// is a property.
    pub(super) location: ResourceLocation,
    /// How far into the table the first row is.
    pub(super) start: usize,
    /// The octets of the rows, a whole number of them.
    octets: &'a [u8],
    pub(super) width: usize,
    /// Whether the table counts itself in one octet. Such an address
    /// table has the device's own address as its first row.
    pub(super) short_count: bool,
    /// Whether the image says how many rows there are. A partial download
    /// has the room for a table it does not write, and no count in it.
    pub(super) is_defined: bool,
}

impl<'a> Rows<'a> {
    pub(super) fn iter(&self) -> impl Iterator<Item = &'a [u8]> {
        self.octets.chunks_exact(self.width)
    }
}

impl<'a> Source<'a> {
    /// The tables `self.image` holds: the group tables of a mask with
    /// group communication, the filter table of a coupler's.
    pub(crate) fn decode(&self) -> DecodedTables {
        let mut tables = DecodedTables::default();

        if self.profile.has_group_communication() {
            self.decode_group_tables(&mut tables);
        }

        // A filter table is as long as its resource says, whatever the
        // image holds of it as valid: a table that was not read is one
        // that passes nothing.
        if self.profile.has_filter_table()
            && let Some(location) = self.locate(ResourceName::GroupFilterTable, ResourceName::GroupFilterTablePtr)
            && let Some(resource) = self.resource(ResourceName::GroupFilterTable)
            && let Some(Window { data, .. }) = self.window(location)
            && let Some(filter) = data.get(..resource.length as usize)
        {
            tables.filter = Some(filter.to_vec());
            tables.ranges.push(ImageRange::new(location, resource.length));
        }

        tables
    }

    fn decode_group_tables(&self, tables: &mut DecodedTables) {
        let mut ranges = Vec::new();
        let addresses = self.rows(ResourceName::GroupAddressTable, ResourceName::GroupAddressTablePtr, &mut ranges);
        let associations =
            self.rows(ResourceName::GroupAssociationTable, ResourceName::GroupAssociationTablePtr, &mut ranges);
        let objects = self.rows(ResourceName::GroupObjectTable, ResourceName::GroupObjectTablePtr, &mut ranges);
        tables.objects = objects.map_or_else(Vec::new, |rows| decode_objects(&rows, self.object_flavour()));
        tables.addresses = addresses.map_or_else(Vec::new, |rows| decode_addresses(&rows, self.object_flavour()));
        tables.associations = associations.map_or_else(Vec::new, |rows| {
            decode_associations(&rows, self.profile.association_table_flavour(), tables.addresses.len())
        });
        tables.ranges = ranges;
    }

    pub(crate) fn object_flavour(&self) -> i32 {
        self.profile.group_object_table_flavour()
    }

    pub(super) fn resource(&self, name: ResourceName) -> Option<ResourceInfo> {
        self.profile.resource(name, DeviceAccess::Remote, self.style)
    }

    /// The octets the image holds from `location` on, to the end of the
    /// segment that has them, and which of them are valid (all, without a
    /// mask). A property is found under either of the names an image may
    /// hold it by, and the name it was found by comes first.
    pub(super) fn window(&self, location: ResourceLocation) -> Option<Window<'a>> {
        let first = u16::from(self.profile.first_app_object_index());
        [location, location.to_app_property(first), location.to_system_property(first)].into_iter().find_map(|view| {
            let segment = self.image.covering(view, 1)?;
            let at = view.start().checked_sub(segment.location().start())? as usize;

            Some(Window {
                location: view,
                data: segment.data().get(at..)?,
                mask: segment.mask().and_then(|mask| mask.get(at..)),
            })
        })
    }

    // ============================================================================
    // Where a table lies
    // ============================================================================

    pub(super) fn locate(&self, table: ResourceName, pointer: ResourceName) -> Option<ResourceLocation> {
        // A location that names another resource, or none, is no place.
        let place = |location: Option<ResourceLocation>| {
            location.filter(|location| !matches!(location.space(), AddressSpace::None | AddressSpace::Pointer))
        };

        let resource = self.resource(table);
        if let Some(location) = place(resource.and_then(|resource| resource.location)) {
            return Some(location);
        }

        if let Some(location) = self.pointed(pointer) {
            return Some(location);
        }

        if let Some(location) = place(resource.and_then(|resource| resource.image_location)) {
            return Some(location);
        }

        if let Some(procedure) = self.procedure
            && let Some(address) = allocated(procedure, table)
        {
            return Some(ResourceLocation::standard_memory(address));
        }

        // What the product says of its tables holds for the device too,
        // unless the device places the table itself.
        let device = self.device?;
        let first = device.applications.first()?;
        let dynamic = first.options.dynamic_table_management()
            && !device.quirks_of(first).has(crate::Quirk::StaticGroupCommunicationTables);

        let placed = match table {
            ResourceName::GroupAssociationTable if !dynamic => first.tables.associations.as_ref(),
            ResourceName::GroupObjectTable => first.tables.objects.as_ref(),
            _ => None,
        };

        placed.map(|table| table.location).filter(|location| location.start() != 0)
    }

    /// Resolve the table address from its stored pointer. An invalid or undefined
    /// pointer supplies no address.
    fn pointed(&self, pointer: ResourceName) -> Option<ResourceLocation> {
        let resource = self.resource(pointer)?;
        let Window { data, mask, .. } = self.window(resource.location?)?;

        let held = |length: usize| mask.is_none_or(|mask| mask.iter().take(length).any(|octet| *octet != 0));

        let address = match (resource.flavour?, resource.length) {
            (ResourceFlavour::PtrStandardMemory, length @ (2 | 4)) => {
                let length = length as usize;
                let octets = data.get(..length).filter(|_| held(length))?;
                octets.iter().fold(0u32, |address, octet| (address << 8) | u32::from(*octet))
            }
            // One octet, an offset into the page at 0100h.
            (ResourceFlavour::PtrStandardMemory100, _) => 0x100 + u32::from(*data.first().filter(|_| held(1))?),
            _ => return None,
        };

        Some(ResourceLocation::standard_memory(address))
    }

    // ============================================================================
    // How long it is
    // ============================================================================

    /// Decode the rows of `table` and add the image ranges occupied by the table and
    /// its pointer to `ranges`.
    pub(super) fn rows(
        &self,
        table: ResourceName,
        pointer: ResourceName,
        ranges: &mut Vec<ImageRange>,
    ) -> Option<Rows<'a>> {
        let location = self.locate(table, pointer)?;
        let (count_width, header, width) = self.layout(self.resource(table)?.flavour?)?;
        let Window { location: found, data, mask } = self.window(location)?;

        // A table in a property is the property's elements and nothing
        // else. Its octets stay in a comparison by octets: a property's
        // rows hold more than the links (see `system300`).
        if location.space().is_property() {
            let length = data.len() / width * width;

            return Some(Rows {
                location: found,
                start: 0,
                octets: &data[..length],
                width,
                short_count: false,
                is_defined: true,
            });
        }

        // A count the image does not hold as valid is no count.
        let valid = mask.is_none_or(|mask| mask.len() >= count_width && mask[..count_width].iter().all(|o| *o != 0));

        let declared = match data.get(..count_width) {
            Some(count) if valid => count.iter().fold(0usize, |count, octet| (count << 8) | usize::from(*octet)),
            _ => 0,
        };

        // TODO: a count that runs past what the image holds is cut to
        // what is there. It should fail the comparison as "unknown": the
        // device's table is then not the one that was read.
        let start = count_width + header;
        let count = declared.min(data.len().saturating_sub(start) / width);
        let end = start + count * width;
        let octets = data.get(start..end)?;

        ranges.push(ImageRange::new(location, end as u32));

        if let Some(resource) = self.resource(pointer) {
            for location in [resource.location, resource.image_location].into_iter().flatten() {
                ranges.push(ImageRange::new(location, resource.length));
            }

            // A BCU 2 keeps its association pointer at 0111h whatever
            // else names the table (`bcu::format`).
            if pointer == ResourceName::GroupAssociationTablePtr
                && self.profile.table_format() == Some(TableFormat::Bcu2)
            {
                let kept = ResourceLocation::standard_memory(super::bcu::ASSOCIATION_POINTER);
                ranges.push(ImageRange::new(kept, resource.length));
            }
        }

        Some(Rows { location: found, start, octets, width, short_count: count_width == 1, is_defined: valid })
    }

    /// The octets of a table's count, the octets between the count and
    /// the first row, and the octets of a row.
    pub(super) fn layout(&self, flavour: ResourceFlavour) -> Option<(usize, usize, usize)> {
        use ResourceFlavour as F;
        Some(match flavour {
            F::AddressTableBcu1 | F::AddressTableBcu1Pl => (1, 0, 2),
            F::AddressTableSystemB => (2, 0, 2),
            F::AssociationTableBcu1 | F::AssociationTableBcu2 | F::AssociationTableM112 => (1, 0, 2),
            F::AssociationTableSystemB | F::AssociationTableSystemBSmall => {
                (2, 0, if self.association_entry_size == Some(4) { 4 } else { 2 })
            }
            F::AssociationTableSystemBBig => (2, 0, if self.association_entry_size == Some(2) { 2 } else { 4 }),
            // One octet points at the objects' flags in RAM, or two do.
            F::GroupObjectTableBcu10
            | F::GroupObjectTableBcu11
            | F::GroupObjectTableBcu1Pl
            | F::GroupObjectTableBcu2 => (1, 1, 3),
            F::GroupObjectTableM112 => (1, 2, 4),
            F::GroupObjectTableSystemB => (2, 0, 2),
            F::GroupObjectTableSystem300 => (2, 0, 6),
            _ => return None,
        })
    }
}

/// The address the first absolute segment of `procedure` allocates for
/// `table`: the table's load state machine by its index, or by its object
/// type where the control names one.
fn allocated(procedure: &Procedure, table: ResourceName) -> Option<u32> {
    procedure.controls().iter().filter_map(|control| control.as_record()).find_map(|record| {
        let LoadControl::LdCtrlAbsSegment(segment) = record else { return None };

        let of = |number: u16| match segment.obj_type {
            Some(object_type) => object_type == number,
            None => segment.lsm_idx.map(u16::from) == Some(number),
        };

        let found = match table {
            ResourceName::GroupAddressTable => of(1),
            ResourceName::GroupAssociationTable => of(2),
            ResourceName::GroupObjectTable => segment.obj_type == Some(9),
            _ => false,
        };

        found.then(|| u32::from(segment.address))
    })
}

// ================================================================================
// A coupler's filter table
// ================================================================================

/// Whether the coupler whose configuration `image` holds filters group
/// telegrams by its table at all.
///
/// A coupler routes each direction by a setting of its own: block
/// everything, pass everything, or pass what the table names. A table no
/// direction looks at may hold anything. Where the image does not say, or
/// the mask keeps no such setting, the table counts as in use.
pub(crate) fn filter_table_in_use(image: &Image, profile: &DeviceProfile, style: Option<ManagementStyle>) -> bool {
    // The octet of a setting, where the image holds any of its `bits` as
    // valid.
    let setting = |name: ResourceName, bits: u8| -> Option<(Option<ResourceFlavour>, Option<u8>)> {
        let resource = profile.resource(name, DeviceAccess::Remote, style)?;
        let location = resource.location.filter(|location| location.space() != AddressSpace::None)?;
        let octet = image.covering(location, 1).and_then(|segment| {
            let at = (location.start() - segment.location().start()) as usize;
            segment.mask().is_none_or(|mask| mask[at] & bits != 0).then(|| segment.data()[at])
        });

        Some((resource.flavour, octet))
    };

    // A direction filters by the table where both bits of its field are
    // set.
    let by_table = |field: u8| field & 0x03 == 0x03;

    // One octet for both directions: the main line's in bits 0 and 1,
    // the sub line's in bits 4 and 5.
    if let Some((flavour, octet)) = setting(ResourceName::LcGrpConfig, 0x33) {
        return match (flavour, octet) {
            (Some(ResourceFlavour::Lc10 | ResourceFlavour::Lc11), Some(octet)) => {
                by_table(octet) || by_table(octet >> 4)
            }
            _ => true,
        };
    }

    // Or an octet for each direction.
    let (Some((flavour, main)), Some((_, sub))) =
        (setting(ResourceName::MainLcGrpConfig, 0xFF), setting(ResourceName::SubLcGrpConfig, 0xFF))
    else {
        return true;
    };

    match (flavour, main, sub) {
        (Some(ResourceFlavour::Lc12), Some(main), Some(sub)) => by_table(main) || by_table(sub),
        // A media coupler to power line filters a direction whose
        // setting is zero.
        (Some(ResourceFlavour::PlMc), Some(main), Some(sub)) => main == 0 || sub == 0,
        _ => true,
    }
}

// ================================================================================
// What the rows mean
// ================================================================================

/// The object table flavours whose tables count from object one, with no
/// row for object zero (System B, and tables in properties).
pub(crate) fn counts_from_one(object_flavour: i32) -> bool {
    matches!(object_flavour, 6 | 7)
}

pub(super) fn decode_objects(rows: &Rows<'_>, flavour: i32) -> Vec<DecodedObject> {
    // Where a row has its flags and its type, and the flag bits that are
    // the device's own in this family: they say where the value lies, or
    // how the device was told to start, and no project sets them.
    let (flags_at, type_at, type_mask, own) = match flavour {
        3 => (1, Some(2), 0x3F, 0xA0),
        5 => (2, Some(3), 0x3F, 0xA0),
        6 => (0, Some(1), 0xFF, 0x00),
        // A row of six octets: its type is a datapoint type.
        // TODO: the size of an object from its datapoint type.
        7 => (1, None, 0x00, 0x20),
        _ => (1, Some(2), 0x3F, 0x20),
    };

    let mut objects = Vec::new();

    if counts_from_one(flavour) {
        objects.push(DecodedObject::default());
    }

    objects.extend(rows.iter().map(|row| DecodedObject {
        flags: row[flags_at] & !own,
        size: type_at.map(|at| size_in_bits(row[at] & type_mask)),
    }));

    objects
}

/// The largest type a row of these tables describes: 50 octets.
const LARGEST_TYPE: u8 = 56;

/// The size of a value of the type `code` names.
///
/// A code beyond the largest type is no size a device of these families
/// has. It is what the row of an object nobody uses may hold, and is read
/// as the smallest size, one bit, as other tools read it: a comparison
/// that made 57 octets of it would report rows no load ever writes.
fn size_in_bits(code: u8) -> u16 {
    match code {
        0..=6 => u16::from(code) + 1,
        7..=LARGEST_TYPE => ComObjectType::from(code).size_in_bytes().0 as u16 * 8,
        _ => 1,
    }
}

pub(super) fn decode_addresses(rows: &Rows<'_>, object_flavour: i32) -> Vec<u16> {
    rows.iter()
        // The device's own address leads a table that counts in one octet.
        .skip(usize::from(rows.short_count))
        .map(|row| u16::from_be_bytes([row[0], row[1]]))
        // On power line the highest bit says whether the device repeats
        // on the address.
        .map(|address| if object_flavour == 3 { address & 0x7FFF } else { address })
        .collect()
}

pub(super) fn decode_associations(rows: &Rows<'_>, flavour: i32, addresses: usize) -> Vec<DecodedAssociation> {
    let mut associations: Vec<DecodedAssociation> = Vec::new();

    for (position, row) in rows.iter().enumerate() {
        let (connection, object) = match *row {
            [connection, object] => (u16::from(connection), u16::from(object)),
            [c1, c0, o1, o0] => (u16::from_be_bytes([c1, c0]), u16::from_be_bytes([o1, o0])),
            _ => continue,
        };

        let (sending, unused) = match flavour {
            // A BCU has one row for each object at the object's own
            // position, for the address it sends on. An object that sends
            // on none has a connection beyond the address table there.
            1 | 2 => (usize::from(object) == position, usize::from(connection) > addresses + 1),
            // Elsewhere an object sends on its first link.
            _ => (!associations.iter().any(|earlier| earlier.object == object), false),
        };

        associations.push(DecodedAssociation { connection, object, sending, unused });
    }

    associations
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(octets: &[u8], width: usize, short_count: bool) -> Rows<'_> {
        Rows { location: ResourceLocation::standard_memory(0), start: 0, octets, width, short_count, is_defined: true }
    }

    #[test]
    fn an_object_row_gives_its_flags_and_its_size_by_the_tables_flavour() {
        // BCU: value pointer, flags, type. The read-on-init bit is the
        // device's own; on power line the update bit is too.
        let bcu = [0x40, 0xFF, 0x07, 0x41, 0x1F, 0x4E];
        let found = decode_objects(&rows(&bcu, 3, true), 2);
        assert_eq!(found, [DecodedObject { flags: 0xDF, size: Some(8) }, DecodedObject {
            flags: 0x1F,
            size: Some(112)
        }]);
        assert_eq!(decode_objects(&rows(&bcu, 3, true), 3)[0].flags, 0x5F);

        // Two octets of pointer.
        let system7 = [0x40, 0x00, 0xDF, 0x00];
        assert_eq!(decode_objects(&rows(&system7, 4, true), 5), [DecodedObject { flags: 0x5F, size: Some(1) }]);

        // System B: flags and type, every bit the project's. Object zero
        // has no row.
        let system_b = [0xFF, 0x0A];
        assert_eq!(decode_objects(&rows(&system_b, 2, false), 6), [DecodedObject::default(), DecodedObject {
            flags: 0xFF,
            size: Some(32)
        }]);

        // A table in a property tells no size.
        let property = [0x00, 0xFF, 0x00, 0x01, 0x00, 0x01];
        assert_eq!(decode_objects(&rows(&property, 6, false), 7)[1], DecodedObject { flags: 0xDF, size: None });
    }

    #[test]
    fn a_type_code_names_bits_up_to_seven_and_octets_from_there() {
        assert_eq!([0, 6, 7, 8, 11, 14, 15, 20].map(size_in_bits), [1, 7, 8, 16, 48, 112, 40, 104]);

        // 50 octets are the largest; a code beyond is the smallest.
        assert_eq!([56, 57, 63, 255].map(size_in_bits), [400, 1, 1, 1]);
    }

    #[test]
    fn the_devices_own_address_is_no_group_address() {
        let table = [0x11, 0x17, 0x08, 0x01, 0x88, 0x02];

        assert_eq!(decode_addresses(&rows(&table, 2, true), 2), [0x0801, 0x8802]);

        // Power line: the repeat bit is not part of the address.
        assert_eq!(decode_addresses(&rows(&table, 2, true), 3), [0x0801, 0x0802]);
        assert_eq!(decode_addresses(&rows(&table, 2, false), 6), [0x1117, 0x0801, 0x8802]);
    }

    #[test]
    fn a_bcu_sends_on_the_row_at_the_objects_position_and_others_on_the_first() {
        // Object 0 sends on connection 2; object 1 on none (its row is
        // reserved); object 0 also listens on connection 1.
        let table = [2, 0, 0xFE, 1, 1, 0];
        let found = decode_associations(&rows(&table, 2, true), 1, 2);
        assert_eq!(found.iter().map(|row| (row.sending, row.unused)).collect::<Vec<_>>(), [
            (true, false),
            (true, true),
            (false, false)
        ]);

        let found = decode_associations(&rows(&table, 2, true), 3, 2);
        assert_eq!(found.iter().map(|row| (row.sending, row.unused)).collect::<Vec<_>>(), [
            (true, false),
            (true, false),
            (false, false)
        ]);

        // Rows of four octets.
        let wide = [0x01, 0x23, 0x00, 0x05];
        assert_eq!(decode_associations(&rows(&wide, 4, false), 6, 0x200), [DecodedAssociation {
            connection: 0x123,
            object: 5,
            sending: true,
            unused: false
        }]);
    }

    #[test]
    fn an_objects_addresses_are_the_sending_one_then_the_others_in_table_order() {
        let link = |connection, object, sending| DecodedAssociation { connection, object, sending, unused: false };
        let tables = DecodedTables {
            addresses: vec![0x0801, 0x0802, 0x0803],
            associations: vec![
                link(1, 4, false),
                link(3, 4, true),
                link(2, 4, false),
                link(2, 5, true),
                // Beyond the table, and connection zero: no address.
                link(4, 4, false),
                link(0, 6, true),
                DecodedAssociation { connection: 0xFE, object: 7, sending: true, unused: true },
            ],
            ..Default::default()
        };

        assert_eq!(tables.addresses_of(4), [0x0803, 0x0801, 0x0802]);
        assert_eq!(tables.addresses_of(5), [0x0802]);
        assert!(tables.addresses_of(6).is_empty());
        assert!(tables.addresses_of(7).is_empty());

        assert!(tables.links(4));

        // A row with connection zero is a link without an address.
        assert!(tables.links(6));
        assert!(!tables.links(7));
        assert!(!tables.links(8));
    }
}
