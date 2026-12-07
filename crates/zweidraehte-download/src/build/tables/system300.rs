//! Property-based (System 300) tables: plain property arrays without counts.
//!
//! ```text
//! OT 1 PID 23  A × address:u16
//! OT 2 PID 23  R × (address index + 1, object) as u8 or u16 pairs
//! OT 9 PID 51  per object 1 … N-1: six bytes; only byte 1 (flags without
//!              read-on-init) comes from the tables, the rest from parameters
//! ```
//!
//! The first type-based write of each property takes the row count, or is
//! removed when there are no rows.

use zweidraehte_ets_files::schema::LoadControl;

use super::{READ_ON_INIT, Tables};
use crate::build::{BuildError, Builder};
use crate::location::ResourceLocation;

impl Builder<'_> {
    pub(super) fn format_system300_tables(&mut self, tables: &Tables) -> Result<(), BuildError> {
        let addresses: Vec<u8> = tables.addresses.iter().flat_map(|address| address.to_be_bytes()).collect();

        self.write_table(ResourceLocation::property(1, 0, 23, 0), &addresses)?;
        self.set_system300_count(1, 23, tables.addresses.len());

        // The rows are as wide as the device says. A device that was asked and
        // did not say, on a mask whose rows may be either, gets no table: rows
        // of the wrong width would link every object to the wrong address.
        // Without a device to ask, the rows are the narrow ones every
        // property-based device seen so far has.
        let online = self.input.online;

        let wide = match online.association_entry_size {
            Some(4) => true,
            Some(2) => false,
            Some(other) => return Err(BuildError::Unsupported(format!("{other}-byte association entries"))),
            None if online.association_entry_size_asked && self.profile().may_have_4_byte_association_entries() => {
                return Err(BuildError::Unsupported("the device's association entry size is unknown".into()));
            }
            None => false,
        };

        let mut associations = Vec::new();

        for association in &tables.associations {
            let address = association.address + 1;

            if wide {
                associations.extend_from_slice(&(address as u16).to_be_bytes());
                associations.extend_from_slice(&(association.object as u16).to_be_bytes());
            } else {
                associations.extend_from_slice(&[address as u8, association.object as u8]);
            }
        }

        self.write_table(ResourceLocation::property(2, 0, 23, 0), &associations)?;
        self.set_system300_count(2, 23, tables.associations.len());

        // Object rows. A parameter download also defines the parameter bytes of
        // every row, as zero where no parameter set them.
        let parameters = self.parameters();
        let rows = tables.objects.len().saturating_sub(1);

        for (index, object) in tables.objects.iter().enumerate().skip(1) {
            let row = ResourceLocation::property(9, 0, 51, 6 * (index as u32 - 1));

            if parameters {
                for byte in [0, 2, 3, 4, 5] {
                    let location = row.offset(byte);

                    if self.image.mask_at(location) == 0 {
                        self.write_table(location, &[0])?;
                    }
                }
            }

            self.write_table(row.offset(1), &[object.flags & !READ_ON_INIT])?;
        }

        self.set_system300_count(9, 51, rows);

        if parameters && rows > 0 {
            self.set_system300_count(9, 52, rows);
        } else {
            self.set_system300_count(9, 52, 0);
        }

        Ok(())
    }

    /// Set the first type-based write of `property_id` on `object_type` to
    /// `count` elements, or remove it for none.
    fn set_system300_count(&mut self, object_type: u16, property_id: u16, count: usize) {
        let Some(procedure) = self.procedure.as_mut() else { return };
        let Some(cursor) = procedure.find_first(|control| {
            matches!(control.as_record(), Some(LoadControl::LdCtrlWriteProp(write))
                if write.obj_idx.is_none() && write.obj_type == Some(object_type) && write.prop_id == property_id)
        }) else {
            return;
        };

        if count == 0 {
            procedure.remove(cursor);
        } else if let Some(LoadControl::LdCtrlWriteProp(write)) =
            procedure.get_mut(cursor).and_then(|c| c.as_record_mut())
        {
            write.count = Some(count as u16);
        }
    }
}
