//! System 7 (BIM M112) tables in absolute memory.
//!
//! ```text
//! addresses     A+1:u8, IA:u16 (left alone), A × address:u16
//! associations  R:u8, R × (address index + 1:u8, object:u8)
//! objects       N:u8, two header bytes, N × (pointer:u16, flags:u8, size:u8)
//! ```
//!
//! With dynamic table management the association table moves directly
//! behind the address table, and the allocations of state machines 1 and 2
//! follow it.

use zweidraehte_ets_files::schema::LoadControl;

use super::{COMMUNICATION, READ_ON_INIT, Tables, overflow};
use crate::build::{BuildError, Builder};
use crate::image::Segment;
use crate::location::{ImageRange, ResourceLocation};

impl Builder<'_> {
    pub(super) fn format_system7_tables(&mut self, tables: &Tables) -> Result<(), BuildError> {
        let first = self.first();
        let addresses_table = first.tables.addresses.clone();
        let address_capacity = addresses_table.as_ref().and_then(|table| table.max_entries);
        let associations_table = first.tables.associations.clone();
        let objects_table = first.tables.objects.clone();
        let dynamic = first.options.dynamic_table_management()
            && !self.input.device.quirks_of(first).has(crate::Quirk::StaticGroupCommunicationTables);

        let count_a = tables.addresses.len();
        let count_r = tables.associations.len();

        if count_a > 254 {
            return Err(overflow("group address"));
        }

        if count_r > 255 {
            return Err(overflow("association"));
        }

        let address_base = addresses_table
            .as_ref()
            .map(|table| table.location)
            .ok_or_else(|| BuildError::ProductData("the program has no address table".into()))?;
        let association_table = associations_table
            .as_ref()
            .ok_or_else(|| BuildError::ProductData("the program has no association table".into()))?;
        let nominal_association = association_table.location;
        let association_capacity = association_table.max_entries.unwrap_or(0);
        let address_bytes = 3 + 2 * count_a as u32;
        let association_bytes = 1 + 2 * count_r as u32;

        let association_base = if dynamic {
            let relocated = address_base.start() + address_bytes;

            let end = nominal_association.start() + 1 + 2 * association_capacity;
            if relocated > end || association_bytes > end - relocated {
                return Err(overflow("association"));
            }

            // One canvas spans both regions when they are not covered yet.
            let range = ImageRange::new(address_base, end - address_base.start());

            if self.image.find_covering(&range).is_none() {
                self.image.merge(Segment::canvas(address_base, end - address_base.start()));
            }

            self.relocate_system7_allocations(address_bytes, relocated);
            address_base.with_start(relocated)
        } else {
            if address_capacity.is_some_and(|capacity| count_a as u64 > u64::from(capacity)) {
                return Err(overflow("group address"));
            }

            if count_r as u64 > u64::from(association_capacity) && association_table.max_entries.is_some() {
                return Err(overflow("association"));
            }

            nominal_association
        };

        // The nominal table regions are released before the tables are written;
        // authored bytes beyond a table's capacity stay as the product has them.
        if let Some(capacity) = address_capacity {
            self.invalidate_system7_table(address_base, 3 + 2 * capacity)?;
        }

        if association_table.max_entries.is_some() {
            self.invalidate_system7_table(nominal_association, 1 + 2 * association_capacity)?;
        }

        // Addresses: the count includes the IA slot, which stays as it is.
        self.write_table(address_base, &[(count_a + 1) as u8])?;

        let mut addresses = Vec::with_capacity(2 * count_a);

        for address in &tables.addresses {
            addresses.extend_from_slice(&address.to_be_bytes());
        }

        self.write_table(address_base.offset(3), &addresses)?;

        let mut associations = vec![count_r as u8];

        for association in &tables.associations {
            associations.push((association.address + 1) as u8);
            associations.push(association.object as u8);
        }

        self.write_table(association_base, &associations)?;

        let Some(objects_table) = objects_table else { return Ok(()) };

        self.format_system7_objects(tables, objects_table.location)
    }

    /// Move the allocations: state machine 1 holds the address table, state
    /// machine 2 starts at the relocated association table and keeps its end.
    fn relocate_system7_allocations(&mut self, address_bytes: u32, association: u32) {
        self.patch_first(
            |record| matches!(record, LoadControl::LdCtrlAbsSegment(segment) if segment.lsm_idx == Some(1)),
            |record| {
                if let LoadControl::LdCtrlAbsSegment(segment) = record {
                    segment.size = address_bytes as u16;
                }
            },
        );
        self.patch_first(
            |record| matches!(record, LoadControl::LdCtrlAbsSegment(segment) if segment.lsm_idx == Some(2)),
            |record| {
                if let LoadControl::LdCtrlAbsSegment(segment) = record {
                    let end = u32::from(segment.address) + u32::from(segment.size);
                    segment.address = association as u16;
                    segment.size = end.saturating_sub(association) as u16;
                }
            },
        );
        self.patch_first(
            |record| matches!(record, LoadControl::LdCtrlTaskSegment(task) if task.lsm_idx == Some(2)),
            |record| {
                if let LoadControl::LdCtrlTaskSegment(task) = record {
                    task.address = association as u16;
                }
            },
        );
    }

    fn format_system7_objects(&mut self, tables: &Tables, base: ResourceLocation) -> Result<(), BuildError> {
        // The count is set unless the product already defines a different one,
        // which then stays.
        let count = tables.objects.len() as u8;

        if self.image.mask_at(base) == 0 || self.image.byte_at(base) == count {
            self.write_table(base, &[count])?;
        }

        for header in 1..3 {
            let location = base.offset(header);
            self.write_table(location, &[self.image.byte_at(location)])?;
        }

        for (index, object) in tables.objects.iter().enumerate() {
            let row = base.offset(3 + 4 * index as i64);
            let pointer = [self.image.byte_at(row), self.image.byte_at(row.offset(1))];
            let old_flags = self.image.byte_at(row.offset(2));
            let old_size = self.image.byte_at(row.offset(3));

            let (flags, size) = if object.active {
                (
                    (old_flags & READ_ON_INIT) | (object.flags & !READ_ON_INIT),
                    (old_size & 0xC0) | (object.size_code & 0x3F),
                )
            } else {
                ((old_flags & !COMMUNICATION) | (object.flags & COMMUNICATION), old_size)
            };

            self.write_table(row, &[pointer[0], pointer[1], flags, size])?;
        }

        Ok(())
    }

    fn invalidate_system7_table(&mut self, location: ResourceLocation, length: u32) -> Result<(), BuildError> {
        if length == 0 {
            return Ok(());
        }

        if let Some(segment) = self.image.covering_mut(location, length) {
            segment.invalidate(location.start(), length)?;
        }

        Ok(())
    }
}
