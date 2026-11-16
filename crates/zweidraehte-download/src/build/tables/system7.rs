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

use super::{COMMUNICATION, READ_ON_INIT, Tables, existing_byte, existing_mask, overflow, patch_first, write};
use crate::build::{BuildError, Context};
use crate::image::Segment;
use crate::location::{ImageRange, ResourceLocation};

pub(super) fn format(context: &mut Context<'_>, tables: &Tables) -> Result<(), BuildError> {
    let first = context.first();
    let addresses_table = first.tables.addresses.clone();
    let address_capacity = addresses_table.as_ref().and_then(|table| table.max_entries);
    let associations_table = first.tables.associations.clone();
    let objects_table = first.tables.objects.clone();
    let dynamic = first.options.dynamic_table_management()
        && !context.input.device.quirks_of(first).has(crate::Quirk::StaticGroupCommunicationTables);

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

        if context.image.find_covering(&range).is_none() {
            context.image.merge(Segment::canvas(address_base, end - address_base.start()));
        }

        relocate_allocations(context, address_bytes, relocated);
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
        invalidate(context, address_base, 3 + 2 * capacity)?;
    }

    if association_table.max_entries.is_some() {
        invalidate(context, nominal_association, 1 + 2 * association_capacity)?;
    }

    // Addresses: the count includes the IA slot, which stays as it is.
    write(context, address_base, &[(count_a + 1) as u8])?;

    let mut addresses = Vec::with_capacity(2 * count_a);

    for address in &tables.addresses {
        addresses.extend_from_slice(&address.to_be_bytes());
    }

    write(context, address_base.offset(3), &addresses)?;

    let mut associations = vec![count_r as u8];

    for association in &tables.associations {
        associations.push((association.address + 1) as u8);
        associations.push(association.object as u8);
    }

    write(context, association_base, &associations)?;

    let Some(objects_table) = objects_table else { return Ok(()) };

    format_objects(context, tables, objects_table.location)
}

/// Move the allocations: state machine 1 holds the address table, state
/// machine 2 starts at the relocated association table and keeps its end.
fn relocate_allocations(context: &mut Context<'_>, address_bytes: u32, association: u32) {
    patch_first(
        context,
        |record| matches!(record, LoadControl::LdCtrlAbsSegment(segment) if segment.lsm_idx == Some(1)),
        |record| {
            if let LoadControl::LdCtrlAbsSegment(segment) = record {
                segment.size = address_bytes as u16;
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

fn format_objects(context: &mut Context<'_>, tables: &Tables, base: ResourceLocation) -> Result<(), BuildError> {
    // The count is set unless the product already defines a different one,
    // which then stays.
    let count = tables.objects.len() as u8;

    if existing_mask(context, base) == 0 || existing_byte(context, base) == count {
        write(context, base, &[count])?;
    }

    for header in 1..3 {
        let location = base.offset(header);
        write(context, location, &[existing_byte(context, location)])?;
    }

    for (index, object) in tables.objects.iter().enumerate() {
        let row = base.offset(3 + 4 * index as i64);
        let pointer = [existing_byte(context, row), existing_byte(context, row.offset(1))];
        let old_flags = existing_byte(context, row.offset(2));
        let old_size = existing_byte(context, row.offset(3));

        let (flags, size) = if object.active {
            ((old_flags & READ_ON_INIT) | (object.flags & !READ_ON_INIT), (old_size & 0xC0) | (object.size_code & 0x3F))
        } else {
            ((old_flags & !COMMUNICATION) | (object.flags & COMMUNICATION), old_size)
        };

        write(context, row, &[pointer[0], pointer[1], flags, size])?;
    }

    Ok(())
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
