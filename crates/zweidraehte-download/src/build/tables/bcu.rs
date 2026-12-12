//! BCU1 (System 1) and BCU2 (System 2) tables in absolute memory.
//!
//! ```text
//! addresses     A+1:u8, IA:u16 (left alone), A × address:u16
//! associations  R:u8, R × (address index + 1 or FE:u8, object:u8)
//! objects       N:u8, RAM pointer:u8, N × (pointer:u8, flags:u8, size:u8)
//! ```
//!
//! Associations reserve one row per object for its sending address; further
//! links follow. With dynamic table management the association table moves
//! directly behind the address table.

use zweidraehte_ets_files::schema::LoadControl;

use super::{READ_ON_INIT, Tables, overflow};
use crate::build::{BuildError, Builder};
use crate::image::Segment;
use crate::location::{ImageRange, ResourceLocation};
use crate::profile::{ResourceFlavour, ResourceName};

/// The placeholder address index of an unused reserved row.
const UNUSED: u8 = 0xFE;

/// Where a BCU keeps the pointer to its association table: the low octet
/// of the table's address in page 0100h.
pub(super) const ASSOCIATION_POINTER: u32 = 0x111;

/// Which of the two BCU layouts the tables are written in. They differ in
/// what moves with dynamic table management and in what a missing table
/// means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Generation {
    Bcu1,
    Bcu2,
}

impl Builder<'_> {
    pub(super) fn format_bcu_tables(&mut self, tables: &Tables, generation: Generation) -> Result<(), BuildError> {
        let first = self.first();
        let dynamic = first.options.dynamic_table_management()
            && !self.input.device.quirks_of(first).has(crate::Quirk::StaticGroupCommunicationTables);

        let any_active = tables.objects.iter().any(|object| object.active);

        // Easy-controller products leave their tables without reserved rows
        // while no object is in use.
        let easy = generation == Generation::Bcu2
            && !any_active
            && first.options.easy_ctrl_mode_style_empty_group_com_tables().value;

        let rows = if easy { plain_rows(tables) } else { reserved_rows(tables) };

        let count_a = tables.addresses.len() as u32;
        let count_r = rows.len() as u32;

        let address_table = first.tables.addresses.clone();
        let association_table = first.tables.associations.clone();
        let object_table = first.tables.objects.clone();

        let address_base =
            address_table.as_ref().map_or(ResourceLocation::standard_memory(0x116), |table| table.location);

        let Some(association_table) = association_table else {
            // Only the missing table is skipped.
            // TODO: report the skipped table as a warning.
            self.write_bcu_addresses(tables, address_base)?;

            return self.format_bcu_objects(tables, object_table.map(|table| table.location), generation);
        };

        let nominal_association = association_table.location;
        if nominal_association.start() == 0 {
            return Err(BuildError::ProductData("the association table has address 0".into()));
        }

        let nominal_addresses = address_table.and_then(|table| table.max_entries).unwrap_or(0);
        let nominal_associations = association_table.max_entries.unwrap_or(0);

        if generation == Generation::Bcu2 && (count_a > 254 || count_r > 255) {
            return Err(overflow(if count_a > 254 { "group address" } else { "association" }));
        }

        let address_bytes = 3 + 2 * count_a;
        let association_bytes = 1 + 2 * count_r;
        let old_end = nominal_association.start() + 1 + 2 * nominal_associations;

        let association_base = if dynamic {
            let gap = match generation {
                Generation::Bcu2
                    if self.profile().segments_have_inline_crc() && self.first_segment_flags() & 0x80 != 0 =>
                {
                    1
                }
                _ => 0,
            };

            let relocated = address_base.start() + address_bytes + gap;

            let fits = match generation {
                Generation::Bcu1 => {
                    address_bytes + association_bytes <= 3 + 2 * nominal_addresses + 1 + 2 * nominal_associations
                }
                Generation::Bcu2 => relocated <= old_end && association_bytes <= old_end - relocated,
            };
            if !fits {
                return Err(overflow("association"));
            }

            relocated
        } else {
            if count_a > nominal_addresses {
                return Err(overflow("group address"));
            }

            if count_r > nominal_associations {
                return Err(overflow("association"));
            }

            nominal_association.start()
        };

        // Unused regions are invalidated before the tables are written.
        // System 1 releases one span from the first address through the old
        // association end; System 2 releases each table's span on its own and
        // keeps the bytes between them.
        let addresses_start = address_base.start() + 3;

        if dynamic && generation == Generation::Bcu1 {
            if nominal_association.start() > addresses_start {
                let length = old_end.saturating_sub(addresses_start);
                self.invalidate_bcu_table(ResourceLocation::standard_memory(addresses_start), length)?;
            }
        } else {
            let address_end = (addresses_start + 2 * nominal_addresses).min(old_end.max(addresses_start));
            self.invalidate_bcu_table(
                ResourceLocation::standard_memory(addresses_start),
                address_end - addresses_start,
            )?;
            self.invalidate_bcu_table(nominal_association, old_end - nominal_association.start())?;
        }

        if dynamic && generation == Generation::Bcu2 {
            let span = old_end - address_base.start();

            if self.image.find_covering(&ImageRange::new(address_base, span)).is_none() {
                self.image.merge(Segment::canvas(address_base, span));
            }

            self.relocate_bcu_allocations(address_bytes, association_base);
        }

        self.write_bcu_addresses(tables, address_base)?;

        // The association pointer is the low byte of its address. System 2 moves
        // it only for a table in page 1.
        let pointer = match generation {
            Generation::Bcu1 => true,
            Generation::Bcu2 => (0x100..=0x1FF).contains(&nominal_association.start()),
        };

        if pointer {
            self.write_table(ResourceLocation::standard_memory(ASSOCIATION_POINTER), &[association_base as u8])?;
        }

        let mut associations = vec![count_r as u8];

        for (address, object) in &rows {
            associations.push(*address);
            associations.push(*object);
        }

        self.write_table(ResourceLocation::standard_memory(association_base), &associations)?;

        self.format_bcu_objects(tables, object_table.map(|table| table.location), generation)
    }

    /// Write the address table. The power-line table carries each address's
    /// acknowledgement in its top bit.
    fn write_bcu_addresses(&mut self, tables: &Tables, base: ResourceLocation) -> Result<(), BuildError> {
        let power_line = self.resource(ResourceName::GroupAddressTable).and_then(|resource| resource.flavour)
            == Some(ResourceFlavour::AddressTableBcu1Pl);

        self.write_table(base, &[(tables.addresses.len() + 1) as u8])?;

        let mut addresses = Vec::with_capacity(2 * tables.addresses.len());

        for (address, acknowledge) in tables.addresses.iter().zip(&tables.acknowledge) {
            let address =
                if power_line { (address & 0x7FFF) | if *acknowledge { 0x8000 } else { 0 } } else { *address };

            addresses.extend_from_slice(&address.to_be_bytes());
        }

        self.write_table(base.offset(3), &addresses)
    }
}

/// Association rows without reserved slots, sending links first.
fn plain_rows(tables: &Tables) -> Vec<(u8, u8)> {
    tables.associations.iter().map(|link| ((link.address + 1) as u8, link.object as u8)).collect()
}

/// Association rows with one reserved slot per object.
///
/// An object's first sending link takes its slot; further sending links and
/// all receiving links form the tail. An unused slot takes the first tail
/// row of its own object, and otherwise stays a placeholder.
fn reserved_rows(tables: &Tables) -> Vec<(u8, u8)> {
    let mut slots: Vec<Option<(u8, u8)>> = vec![None; tables.objects.len()];
    let mut tail: Vec<(u8, u8)> = Vec::new();

    for link in &tables.associations {
        let row = ((link.address + 1) as u8, link.object as u8);

        if link.sending && slots[link.object].is_none() {
            slots[link.object] = Some(row);
        } else {
            tail.push(row);
        }
    }

    for (object, slot) in slots.iter_mut().enumerate() {
        if slot.is_none()
            && let Some(position) = tail.iter().position(|(_, owner)| usize::from(*owner) == object)
        {
            *slot = Some(tail.remove(position));
        }
    }

    slots.into_iter().enumerate().map(|(object, slot)| slot.unwrap_or((UNUSED, object as u8))).chain(tail).collect()
}

impl Builder<'_> {
    fn invalidate_bcu_table(&mut self, location: ResourceLocation, length: u32) -> Result<(), BuildError> {
        if length == 0 {
            return Ok(());
        }

        if let Some(segment) = self.image.covering_mut(location, length) {
            segment.invalidate(location.start(), length)?;
        }

        Ok(())
    }

    /// The segment flags of the first state machine 1 allocation.
    fn first_segment_flags(&self) -> u8 {
        self.procedure
            .as_ref()
            .and_then(|procedure| {
                procedure.controls().iter().find_map(|control| match control.as_record() {
                    Some(LoadControl::LdCtrlAbsSegment(segment)) if segment.lsm_idx == Some(1) => {
                        Some(segment.seg_flags)
                    }
                    _ => None,
                })
            })
            .unwrap_or(0)
    }

    /// Size state machine 1 to the address table and start state machine 2 at
    /// the relocated association table, keeping its end.
    fn relocate_bcu_allocations(&mut self, address_bytes: u32, association: u32) {
        self.patch_first(
            |record| matches!(record, LoadControl::LdCtrlAbsSegment(segment) if segment.lsm_idx == Some(1)),
            |record| {
                if let LoadControl::LdCtrlAbsSegment(segment) = record {
                    let crc = u32::from(segment.seg_flags & 0x80 != 0);
                    segment.size = (address_bytes + crc) as u16;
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

    fn format_bcu_objects(
        &mut self,
        tables: &Tables,
        base: Option<ResourceLocation>,
        generation: Generation,
    ) -> Result<(), BuildError> {
        let Some(base) = base.filter(|base| base.start() != 0) else {
            // System 2 skips a missing table; System 1 cannot.
            // TODO: report the skipped table as a warning.
            return match generation {
                Generation::Bcu1 => Err(BuildError::ProductData("the object table has address 0".into())),
                Generation::Bcu2 => Ok(()),
            };
        };

        let count = tables.objects.len() as u8;

        if self.image.mask_at(base) == 0 || self.image.byte_at(base) == count {
            self.write_table(base, &[count])?;
        }

        self.write_table(base.offset(1), &[self.image.byte_at(base.offset(1))])?;

        // The flag bits the product keeps, and the ones the firmware forces.
        let (kept, forced) = match (generation, self.profile().group_object_table_flavour()) {
            (Generation::Bcu2, _) | (_, 4) => (READ_ON_INIT, 0),
            (_, 1) => (READ_ON_INIT, 0xC0),
            (_, 3) => (0xA0, 0),
            _ => (READ_ON_INIT, 0x80),
        };

        let keep_pointer_masks = self.input.device.quirks_of(self.first()).has(crate::Quirk::KeepObjectPointerMasks);

        for (index, object) in tables.objects.iter().enumerate() {
            let row = base.offset(2 + 3 * index as i64);
            let old_flags = self.image.byte_at(row.offset(1));
            let old_size = self.image.byte_at(row.offset(2));
            let flags = (old_flags & kept) | (object.flags & !kept) | forced;

            let size = if object.active { (old_size & 0xC0) | (object.size_code & 0x3F) } else { old_size };

            if keep_pointer_masks {
                self.write_table(row.offset(1), &[flags, size])?;
            } else {
                self.write_table(row, &[self.image.byte_at(row), flags, size])?;
            }
        }

        Ok(())
    }
}
