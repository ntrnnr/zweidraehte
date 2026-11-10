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

use super::{READ_ON_INIT, Tables, existing_byte, existing_mask, overflow, patch_first, write};
use crate::build::{BuildError, Context};
use crate::image::Segment;
use crate::location::{ImageRange, ResourceLocation};
use crate::profile::{ResourceFlavour, ResourceName};

/// Products whose object pointers stay as the product's masks have them.
const KEEP_OBJECT_POINTER_MASKS: &[&str] = &[
    "M-00FD_A-0006-10",
    "M-00FD_A-0001-11",
    "M-00FD_A-0001-1B",
    "M-00FD_A-0003-10",
    "M-00FD_A-0007-10",
    "M-00FD_A-0008-10",
    "M-00FD_A-0009-10",
    "M-00FD_A-000A-10",
    "M-00FD_A-000B-10",
    "M-00FD_A-000C-10",
];

/// The placeholder address index of an unused reserved row.
const UNUSED: u8 = 0xFE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    System1,
    System2,
}

pub(super) fn format(context: &mut Context<'_>, tables: &Tables, family: Family) -> Result<(), BuildError> {
    let first = context.first();
    let dynamic = first.options.dynamic_table_management();

    let any_active = tables.objects.iter().any(|object| object.active);

    // Easy-controller products leave their tables without reserved rows
    // while no object is in use.
    let easy =
        family == Family::System2 && !any_active && first.options.easy_ctrl_mode_style_empty_group_com_tables().value;

    let rows = if easy { plain_rows(tables) } else { reserved_rows(tables) };

    let count_a = tables.addresses.len() as u32;
    let count_r = rows.len() as u32;

    let address_table = first.tables.addresses.clone();
    let association_table = first.tables.associations.clone();
    let object_table = first.tables.objects.clone();

    let address_base = address_table.as_ref().map_or(ResourceLocation::standard_memory(0x116), |table| table.location);

    let Some(association_table) = association_table else {
        // Only the missing table is skipped.
        // TODO: report the skipped table as a warning.
        write_addresses(context, tables, address_base)?;

        return format_objects(context, tables, object_table.map(|table| table.location), family);
    };

    let nominal_association = association_table.location;
    if nominal_association.start() == 0 {
        return Err(BuildError::ProductData("the association table has address 0".into()));
    }

    let nominal_addresses = address_table.and_then(|table| table.max_entries).unwrap_or(0);
    let nominal_associations = association_table.max_entries.unwrap_or(0);

    if family == Family::System2 && (count_a > 254 || count_r > 255) {
        return Err(overflow(if count_a > 254 { "group address" } else { "association" }));
    }

    let address_bytes = 3 + 2 * count_a;
    let association_bytes = 1 + 2 * count_r;
    let old_end = nominal_association.start() + 1 + 2 * nominal_associations;

    let association_base = if dynamic {
        let gap = match family {
            Family::System2
                if context.profile().segments_have_inline_crc() && first_segment_flags(context) & 0x80 != 0 =>
            {
                1
            }
            _ => 0,
        };

        let relocated = address_base.start() + address_bytes + gap;

        let fits = match family {
            Family::System1 => {
                address_bytes + association_bytes <= 3 + 2 * nominal_addresses + 1 + 2 * nominal_associations
            }
            Family::System2 => relocated <= old_end && association_bytes <= old_end - relocated,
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

    if dynamic && family == Family::System1 {
        if nominal_association.start() > addresses_start {
            let length = old_end.saturating_sub(addresses_start);
            invalidate(context, ResourceLocation::standard_memory(addresses_start), length)?;
        }
    } else {
        let address_end = (addresses_start + 2 * nominal_addresses).min(old_end.max(addresses_start));
        invalidate(context, ResourceLocation::standard_memory(addresses_start), address_end - addresses_start)?;
        invalidate(context, nominal_association, old_end - nominal_association.start())?;
    }

    if dynamic && family == Family::System2 {
        let span = old_end - address_base.start();

        if context.image.find_covering(&ImageRange::new(address_base, span)).is_none() {
            context.image.merge(Segment::canvas(address_base, span));
        }

        relocate_allocations(context, address_bytes, association_base);
    }

    write_addresses(context, tables, address_base)?;

    // The association pointer is the low byte of its address. System 2 moves
    // it only for a table in page 1.
    let pointer = match family {
        Family::System1 => true,
        Family::System2 => (0x100..=0x1FF).contains(&nominal_association.start()),
    };

    if pointer {
        write(context, ResourceLocation::standard_memory(0x111), &[association_base as u8])?;
    }

    let mut associations = vec![count_r as u8];

    for (address, object) in &rows {
        associations.push(*address);
        associations.push(*object);
    }

    write(context, ResourceLocation::standard_memory(association_base), &associations)?;

    format_objects(context, tables, object_table.map(|table| table.location), family)
}

/// Write the address table. The power-line table carries each address's
/// acknowledgement in its top bit.
fn write_addresses(context: &mut Context<'_>, tables: &Tables, base: ResourceLocation) -> Result<(), BuildError> {
    let power_line = context.resource(ResourceName::GroupAddressTable).and_then(|resource| resource.flavour)
        == Some(ResourceFlavour::AddressTableBcu1Pl);

    write(context, base, &[(tables.addresses.len() + 1) as u8])?;

    let mut addresses = Vec::with_capacity(2 * tables.addresses.len());

    for (address, acknowledge) in tables.addresses.iter().zip(&tables.acknowledge) {
        let address = if power_line { (address & 0x7FFF) | if *acknowledge { 0x8000 } else { 0 } } else { *address };

        addresses.extend_from_slice(&address.to_be_bytes());
    }

    write(context, base.offset(3), &addresses)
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

fn invalidate(context: &mut Context<'_>, location: ResourceLocation, length: u32) -> Result<(), BuildError> {
    if length == 0 {
        return Ok(());
    }

    if let Some(index) = context.image.find_covering(&ImageRange::new(location, length)) {
        context.image.get_mut(index).expect("found segments exist").invalidate(location.start(), length)?;
    }

    Ok(())
}

/// The segment flags of the first state machine 1 allocation.
fn first_segment_flags(context: &Context<'_>) -> u8 {
    context
        .procedure
        .as_ref()
        .and_then(|procedure| {
            procedure.controls().iter().find_map(|control| match control.as_record() {
                Some(LoadControl::LdCtrlAbsSegment(segment)) if segment.lsm_idx == Some(1) => Some(segment.seg_flags),
                _ => None,
            })
        })
        .unwrap_or(0)
}

/// Size state machine 1 to the address table and start state machine 2 at
/// the relocated association table, keeping its end.
fn relocate_allocations(context: &mut Context<'_>, address_bytes: u32, association: u32) {
    patch_first(
        context,
        |record| matches!(record, LoadControl::LdCtrlAbsSegment(segment) if segment.lsm_idx == Some(1)),
        |record| {
            if let LoadControl::LdCtrlAbsSegment(segment) = record {
                let crc = u32::from(segment.seg_flags & 0x80 != 0);
                segment.size = (address_bytes + crc) as u16;
            }
        },
    );
    patch_first(
        context,
        |record| matches!(record, LoadControl::LdCtrlAbsSegment(segment) if segment.lsm_idx == Some(2)),
        |record| {
            if let LoadControl::LdCtrlAbsSegment(segment) = record {
                let end = u32::from(segment.address) + u32::from(segment.size);
                segment.address = association as u16;
                segment.size = end.saturating_sub(association) as u16;
            }
        },
    );
    patch_first(
        context,
        |record| matches!(record, LoadControl::LdCtrlTaskSegment(task) if task.lsm_idx == Some(2)),
        |record| {
            if let LoadControl::LdCtrlTaskSegment(task) = record {
                task.address = association as u16;
            }
        },
    );
}

fn format_objects(
    context: &mut Context<'_>,
    tables: &Tables,
    base: Option<ResourceLocation>,
    family: Family,
) -> Result<(), BuildError> {
    let Some(base) = base.filter(|base| base.start() != 0) else {
        // System 2 skips a missing table; System 1 cannot.
        // TODO: report the skipped table as a warning.
        return match family {
            Family::System1 => Err(BuildError::ProductData("the object table has address 0".into())),
            Family::System2 => Ok(()),
        };
    };

    let count = tables.objects.len() as u8;

    if existing_mask(context, base) == 0 || existing_byte(context, base) == count {
        write(context, base, &[count])?;
    }

    write(context, base.offset(1), &[existing_byte(context, base.offset(1))])?;

    // The flag bits the product keeps, and the ones the firmware forces.
    let (kept, forced) = match (family, context.profile().group_object_table_flavour()) {
        (Family::System2, _) | (_, 4) => (READ_ON_INIT, 0),
        (_, 1) => (READ_ON_INIT, 0xC0),
        (_, 3) => (0xA0, 0),
        _ => (READ_ON_INIT, 0x80),
    };

    let keep_pointer_masks = KEEP_OBJECT_POINTER_MASKS.iter().any(|prefix| context.first().id.starts_with(prefix));

    for (index, object) in tables.objects.iter().enumerate() {
        let row = base.offset(2 + 3 * index as i64);
        let old_flags = existing_byte(context, row.offset(1));
        let old_size = existing_byte(context, row.offset(2));
        let flags = (old_flags & kept) | (object.flags & !kept) | forced;

        let size = if object.active { (old_size & 0xC0) | (object.size_code & 0x3F) } else { old_size };

        if keep_pointer_masks {
            write(context, row.offset(1), &[flags, size])?;
        } else {
            write(context, row, &[existing_byte(context, row), flags, size])?;
        }
    }

    Ok(())
}
