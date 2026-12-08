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

use super::{COMMUNICATION, Tables, overflow};
use crate::build::{BuildError, Builder};
use crate::location::ResourceLocation;
use crate::procedure::{Control, Procedure};
use crate::profile::ResourceName;

impl Builder<'_> {
    pub(super) fn format_system_b_tables(&mut self, tables: &Tables) -> Result<(), BuildError> {
        let first = self.first();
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

        self.write_table(ResourceLocation::relative_memory(1, 0), &addresses)?;
        self.resize_controls(1, addresses.len() as u32);
        self.write_acknowledgements(tables)?;

        // Associations, in the width the device reports (03/05/01 §4.3.23:
        // the type of `PID_TABLE`; no mask fixes it). A device that was asked
        // and did not say gets no table: rows of the wrong width would link
        // every object to the wrong address. A build no device was asked for
        // (an offline build of a device no load or comparison has reached
        // yet) takes the narrow rows, as the read-back does; the project
        // shows that width as assumed and lets the user choose the other.
        let online = self.input.online;

        let wide = match online.association_entry_size {
            Some(4) => true,
            Some(2) => false,
            Some(other) => return Err(BuildError::Unsupported(format!("{other}-byte association entries"))),
            None if online.association_entry_size_asked => {
                return Err(BuildError::Unsupported("the device's association entry size is unknown".into()));
            }
            None => false,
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

        self.write_table(ResourceLocation::relative_memory(2, 0), &associations)?;
        self.resize_controls(2, associations.len() as u32);

        // Objects. Object 0 is the dummy and has no row. An unused object keeps
        // its row from the product, with communication switched off.
        let rows = tables.objects.len().saturating_sub(1);
        let mut objects = (rows as u16).to_be_bytes().to_vec();

        for (index, object) in tables.objects.iter().enumerate().skip(1) {
            let row = ResourceLocation::relative_memory(3, 2 + 2 * (index as u32 - 1));

            if object.active {
                objects.extend_from_slice(&[object.flags, object.size_code]);
            } else {
                let flags = self.image.byte_at(row);
                let size = self.image.byte_at(row.offset(1));
                objects.extend_from_slice(&[(flags & !COMMUNICATION) | (object.flags & COMMUNICATION), size]);
            }
        }

        self.write_table(ResourceLocation::relative_memory(3, 0), &objects)?;
        self.resize_controls(3, objects.len() as u32);

        Ok(())
    }

    /// Write which group addresses the device acknowledges, for a mask that
    /// keeps them in a table of their own (power line): one bit per address
    /// table entry, the first entry in the lowest bit of the first octet.
    ///
    /// The procedure's write of that property carries as many octets as the
    /// table has; with no address there is nothing to write and the control
    /// goes.
    fn write_acknowledgements(&mut self, tables: &Tables) -> Result<(), BuildError> {
        let Some(resource) = self.resource(ResourceName::GroupAcknowledgeTable) else { return Ok(()) };
        let Some(location) = resource.image_or_access_location() else { return Ok(()) };

        let table = acknowledge_bits(tables.addresses.len(), &tables.acknowledge);
        self.write_table(location, &table)?;

        if let Some(procedure) = self.procedure.as_mut() {
            fit_acknowledge_write(procedure, location.object() as u8, location.property_id(), table.len());
        }

        Ok(())
    }
}

/// Make the procedure's first write of property `pid` of object `object`
/// carry a table of `octets` octets: an element each, or no write at all
/// for an empty table. Later writes of the property are the product's own
/// and stay as authored.
fn fit_acknowledge_write(procedure: &mut Procedure, object: u8, pid: u16, octets: usize) {
    let writes_table = |control: &Control| {
        matches!(control.as_record(), Some(LoadControl::LdCtrlWriteProp(write))
            if write.obj_idx == Some(object) && write.prop_id == pid)
    };

    let Some(control) = procedure.find_first(writes_table) else { return };

    if octets == 0 {
        procedure.remove(control);

        return;
    }

    let first = procedure.controls_mut().iter_mut().find(|control| writes_table(control));

    if let Some(LoadControl::LdCtrlWriteProp(write)) = first.and_then(Control::as_record_mut) {
        write.count = Some(octets as u16);
    }
}

/// One bit per address table entry, the first entry in the lowest bit of
/// the first octet; the last octet is padded with zero bits.
fn acknowledge_bits(entries: usize, acknowledge: &[bool]) -> Vec<u8> {
    let mut table = vec![0u8; entries.div_ceil(8)];

    for (entry, acknowledge) in acknowledge.iter().take(entries).enumerate() {
        if *acknowledge {
            table[entry / 8] |= 1 << (entry % 8);
        }
    }

    table
}

impl Builder<'_> {
    /// Size the first allocation and write of `machine` to `size` bytes.
    fn resize_controls(&mut self, machine: u8, size: u32) {
        self.patch_first(
            |record| matches!(record, LoadControl::LdCtrlRelSegment(segment) if segment.lsm_idx == Some(machine)),
            |record| {
                if let LoadControl::LdCtrlRelSegment(segment) = record {
                    segment.size = size;
                }
            },
        );
        self.patch_first(
            |record| matches!(record, LoadControl::LdCtrlWriteRelMem(write) if write.obj_idx == Some(machine)),
            |record| {
                if let LoadControl::LdCtrlWriteRelMem(write) = record {
                    write.size = size;
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::schema::{LdCtrlWriteProp, LoadControl};

    use super::{acknowledge_bits, fit_acknowledge_write};
    use crate::procedure::{Control, Procedure};

    /// A procedure of one property write for each `(object, property,
    /// count)`.
    fn writes(controls: &[(u8, u16, u16)]) -> Procedure {
        let mut procedure = Procedure::new();

        for (object, pid, count) in controls {
            let write =
                LdCtrlWriteProp { obj_idx: Some(*object), prop_id: *pid, count: Some(*count), ..Default::default() };
            procedure.append(Control::record(LoadControl::LdCtrlWriteProp(write)).expect("a write is a control"));
        }

        procedure
    }

    /// The `(object, property, count)` of each write left in `procedure`.
    fn written(procedure: &Procedure) -> Vec<(u8, u16, u16)> {
        procedure
            .controls()
            .iter()
            .filter_map(|control| match control.as_record() {
                Some(LoadControl::LdCtrlWriteProp(write)) => {
                    Some((write.obj_idx.expect("an indexed write"), write.prop_id, write.count.expect("a count")))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_first_write_of_the_table_carries_as_many_octets_as_the_table_has() {
        // Object 1 property 52 is the table; the other writes are not.
        let mut procedure = writes(&[(1, 23, 1), (1, 52, 1), (2, 52, 1), (1, 52, 4)]);
        fit_acknowledge_write(&mut procedure, 1, 52, 2);

        assert_eq!(written(&procedure), [(1, 23, 1), (1, 52, 2), (2, 52, 1), (1, 52, 4)]);
    }

    #[test]
    fn an_empty_table_takes_its_write_out_of_the_procedure() {
        let mut procedure = writes(&[(1, 23, 1), (1, 52, 1), (1, 52, 4)]);
        fit_acknowledge_write(&mut procedure, 1, 52, 0);

        assert_eq!(written(&procedure), [(1, 23, 1), (1, 52, 4)]);
    }

    #[test]
    fn a_procedure_that_does_not_write_the_table_stays_as_it_is() {
        let mut procedure = writes(&[(1, 23, 1)]);
        fit_acknowledge_write(&mut procedure, 1, 52, 3);
        fit_acknowledge_write(&mut procedure, 1, 52, 0);

        assert_eq!(written(&procedure), [(1, 23, 1)]);
    }

    #[test]
    fn no_address_gives_an_empty_table() {
        assert!(acknowledge_bits(0, &[]).is_empty());
    }

    #[test]
    fn the_first_entry_is_the_lowest_bit_of_the_first_octet() {
        assert_eq!(acknowledge_bits(3, &[true, false, true]), [0b0000_0101]);
    }

    #[test]
    fn a_ninth_entry_opens_a_second_octet() {
        let mut acknowledge = [false; 9];
        acknowledge[7] = true;
        acknowledge[8] = true;

        assert_eq!(acknowledge_bits(9, &acknowledge), [0b1000_0000, 0b0000_0001]);
    }

    #[test]
    fn entries_that_ask_for_no_acknowledgement_still_take_their_bit() {
        assert_eq!(acknowledge_bits(8, &[false; 8]), [0]);
    }
}
