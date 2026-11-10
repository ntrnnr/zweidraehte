//! System B tables, in the relative memory of their load state machines.
//!
//! ```text
//! state machine 1  addresses     A:u16, A × address:u16 (no IA slot)
//! state machine 2  associations  R:u16, R × (address index + 1, object)
//!                                as u8 pairs, or u16 pairs on devices with
//!                                four-byte entries
//! state machine 3  objects       N-1:u16, then (flags, size) for objects
//!                                1 … N-1; object 0 is a dummy
//! ```
//!
//! After each table, the first allocation (`LdCtrlRelSegment`) and write
//! (`LdCtrlWriteRelMem`) of its state machine take the table's exact size.

use zweidraehte_ets_files::schema::LoadControl;

use super::{COMMUNICATION, Tables, existing_byte, overflow, patch_first, write};
use crate::build::{BuildError, Context};
use crate::location::ResourceLocation;

pub(super) fn format(context: &mut Context<'_>, tables: &Tables) -> Result<(), BuildError> {
    let first = context.first();
    let address_capacity = first.tables.addresses.as_ref().and_then(|table| table.max_entries);
    let association_capacity = first.tables.associations.as_ref().and_then(|table| table.max_entries);

    if address_capacity.is_some_and(|capacity| tables.addresses.len() as u64 > u64::from(capacity))
        || tables.addresses.len() > usize::from(u16::MAX)
    {
        return Err(overflow("group address"));
    }

    if association_capacity.is_some_and(|capacity| tables.associations.len() as u64 > u64::from(capacity))
        || tables.associations.len() > usize::from(u16::MAX)
    {
        return Err(overflow("association"));
    }

    // Addresses.
    let mut addresses = (tables.addresses.len() as u16).to_be_bytes().to_vec();

    for address in &tables.addresses {
        addresses.extend_from_slice(&address.to_be_bytes());
    }

    write(context, ResourceLocation::relative_memory(1, 0), &addresses)?;
    resize_controls(context, 1, addresses.len() as u32);

    // Associations, in the width the device reports.
    let wide = match context.input.online.association_entry_size {
        Some(4) => true,
        Some(2) => false,
        Some(other) => return Err(BuildError::Unsupported(format!("{other}-byte association entries"))),
        None => return Err(BuildError::Unsupported("the device's association entry size is unknown".into())),
    };

    let mut associations = (tables.associations.len() as u16).to_be_bytes().to_vec();

    for association in &tables.associations {
        let address = association.address + 1;

        if wide {
            associations.extend_from_slice(&(address as u16).to_be_bytes());
            associations.extend_from_slice(&(association.object as u16).to_be_bytes());
        } else {
            // Oversized indices truncate, as the narrow rows cast them.
            associations.push(address as u8);
            associations.push(association.object as u8);
        }
    }

    write(context, ResourceLocation::relative_memory(2, 0), &associations)?;
    resize_controls(context, 2, associations.len() as u32);

    // Objects. Object 0 is the dummy and has no row. An unused object keeps
    // its row from the product, with communication switched off.
    let rows = tables.objects.len().saturating_sub(1);
    let mut objects = (rows as u16).to_be_bytes().to_vec();

    for (index, object) in tables.objects.iter().enumerate().skip(1) {
        let row = ResourceLocation::relative_memory(3, 2 + 2 * (index as u32 - 1));

        if object.active {
            objects.extend_from_slice(&[object.flags, object.size_code]);
        } else {
            let flags = existing_byte(context, row);
            let size = existing_byte(context, row.offset(1));
            objects.extend_from_slice(&[(flags & !COMMUNICATION) | (object.flags & COMMUNICATION), size]);
        }
    }

    write(context, ResourceLocation::relative_memory(3, 0), &objects)?;
    resize_controls(context, 3, objects.len() as u32);

    Ok(())
}

/// Size the first allocation and write of `machine` to `size` bytes.
fn resize_controls(context: &mut Context<'_>, machine: u8, size: u32) {
    patch_first(
        context,
        |record| matches!(record, LoadControl::LdCtrlRelSegment(segment) if segment.lsm_idx == Some(machine)),
        |record| {
            if let LoadControl::LdCtrlRelSegment(segment) = record {
                segment.size = size;
            }
        },
    );
    patch_first(
        context,
        |record| matches!(record, LoadControl::LdCtrlWriteRelMem(write) if write.obj_idx == Some(machine)),
        |record| {
            if let LoadControl::LdCtrlWriteRelMem(write) = record {
                write.size = size;
            }
        },
    );
}
