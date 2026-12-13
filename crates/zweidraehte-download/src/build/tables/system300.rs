//! Property-based (System 300) tables: plain property arrays without counts.
//!
//! Master Data names the property of each table as a resource of the mask
//! and addresses it by the type of its object. For the System 300 mask
//! they are (03/05/01 §4.18.5 for the group object table):
//!
//! ```text
//! GroupAddressTable      OT 1 PID 23  A × address:u16
//! GroupAssociationTable  OT 2 PID 23  R × (address index + 1, object) as u8 or u16 pairs
//! GroupObjectTable       OT 9 PID 51  per object 1 … N-1: six bytes; only byte 1 (flags
//!                                     without read-on-init) comes from the tables, the
//!                                     rest from parameters
//! ```
//!
//! The first type-based write of each property takes the row count, or is
//! removed when there are no rows.

use zweidraehte_ets_files::schema::LoadControl;

use super::{READ_ON_INIT, Tables};
use crate::build::{BuildError, Builder};
use crate::location::{AddressSpace, ResourceLocation};
use crate::profile::ResourceName;

/// The Extended Group Object Reference of the group object table's object
/// (PID_EXT_GRPOBJREFERENCE): one element for each element of the table
/// itself, of the same index (03/05/01 §4.18.5.2.5). Master Data names no
/// resource for it, so it is taken on the object the table is in.
const EXTENDED_OBJECT_REFERENCE: u16 = 52;

impl Builder<'_> {
    pub(super) fn format_system300_tables(&mut self, tables: &Tables) -> Result<(), BuildError> {
        let address_table = self.system300_table(ResourceName::GroupAddressTable)?;
        let association_table = self.system300_table(ResourceName::GroupAssociationTable)?;
        let object_table = self.system300_table(ResourceName::GroupObjectTable)?;

        let addresses: Vec<u8> = tables.addresses.iter().flat_map(|address| address.to_be_bytes()).collect();

        self.write_table(address_table, &addresses)?;
        self.set_system300_count(address_table, tables.addresses.len());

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

        self.write_table(association_table, &associations)?;
        self.set_system300_count(association_table, tables.associations.len());

        // Object rows. A parameter download also defines the parameter bytes of
        // every row, as zero where no parameter set them.
        let parameters = self.parameters();
        let rows = tables.objects.len().saturating_sub(1);

        for (index, object) in tables.objects.iter().enumerate().skip(1) {
            let row = object_table.offset(6 * (index as i64 - 1));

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

        self.set_system300_count(object_table, rows);

        let references =
            ResourceLocation::property(object_table.object(), object_table.occurrence(), EXTENDED_OBJECT_REFERENCE, 0);

        if parameters && rows > 0 {
            self.set_system300_count(references, rows);
        } else {
            self.set_system300_count(references, 0);
        }

        Ok(())
    }

    /// Where the mask keeps `table`: the property Master Data names for
    /// it.
    ///
    /// # Errors
    ///
    /// [`BuildError::Unsupported`] for a mask that names no such table, or
    /// names it anywhere but in a property addressed by its object's type.
    /// The tables are written through the procedure's writes of a property
    /// by object type, so no other place has a write to take them.
    fn system300_table(&self, table: ResourceName) -> Result<ResourceLocation, BuildError> {
        // Asked as the remote resource whatever the access, as the place
        // the mask gives the table.
        let location = self.input.profile.remote_resource(table).and_then(|resource| resource.location);

        match location {
            Some(location) if location.space() == AddressSpace::Property => Ok(location),
            Some(location) => Err(BuildError::Unsupported(format!(
                "{table:?} in {:?}, where a property-based table is a property by its object's type",
                location.space()
            ))),
            None => Err(BuildError::Unsupported(format!("the mask names no {table:?}"))),
        }
    }

    /// Set the first type-based write of the property at `location` to
    /// `count` elements, or remove it for none.
    fn set_system300_count(&mut self, location: ResourceLocation, count: usize) {
        let (object_type, property_id) = (location.object(), location.property_id());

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
