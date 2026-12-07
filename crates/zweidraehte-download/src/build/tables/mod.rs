//! Task 6: group communication tables.
//!
//! The device's objects and links are first normalized into one table set,
//! the same for every family: objects in position order, group addresses
//! sorted, links as zero-based address and object indices. A family
//! formatter then writes that set into the image in its own layout and
//! adjusts the procedure's allocation controls to the tables' sizes.

mod bcu;
pub(crate) mod decode;
pub(super) mod proxy;
mod rf_multi;
mod router;
mod security;
mod system300;
mod system7;
mod system_b;

use zweidraehte_ets_files::schema::LoadControl;

use super::{BuildError, Builder};
use crate::image::Segment;
use crate::location::ResourceLocation;
use crate::profile::ManagementModel;
use crate::provider::GroupObject;

/// The communication-enable flag of a packed object flag byte.
const COMMUNICATION: u8 = 0x04;
/// The read-on-init flag, which most families keep from the product.
const READ_ON_INIT: u8 = 0x20;

/// Family-independent group tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Tables {
    /// One entry per object position.
    pub objects: Vec<Object>,
    /// Sorted group addresses.
    pub addresses: Vec<u16>,
    /// Per address: whether any link to it asks for acknowledgement.
    pub acknowledge: Vec<bool>,
    /// Links, sending ones first, then by object and address.
    pub associations: Vec<Association>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Object {
    pub active: bool,
    /// Packed flags: priority in bits 0–1, then communication, read, write,
    /// read-on-init, transmit, update.
    pub flags: u8,
    /// The object-table code of the value size; 0 where the family's
    /// table has no size field.
    pub size_code: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Association {
    /// Index into [`Tables::addresses`].
    pub address: usize,
    /// Index into [`Tables::objects`].
    pub object: usize,
    pub sending: bool,
}

impl Builder<'_> {
    pub(super) fn apply_group_communication_tables(&mut self) -> Result<(), BuildError> {
        if !self.group_communication() {
            return Ok(());
        }

        let router = self.profile().is_coupler();
        if router {
            let filters = self.format_filter_table()?;

            // Routers have no object list; their security tables follow, with
            // the senders a security proxy checks among its peers, and then
            // the proxy's own tables.
            let senders = self.proxy_senders(filters);
            self.format_security_tables(&Tables::default(), false, &senders)?;
            self.format_proxy_tables(filters)?;

            // A coupler's RF Multi tables are keyed by the group addresses it
            // filters. It has them where it filters at all: on a line address
            // or as a segment coupler, whatever its filter table holds.
            let address = u16::from_be_bytes(self.device().individual_address.0);

            if self.profile().has_filter_table()
                && (address & 0xFF == 0 || self.device().topology.segment_coupler.is_some())
            {
                self.apply_rf_multi_tables(true, &[]);
            }

            return Ok(());
        }

        if !self.profile().has_group_communication() {
            return Ok(());
        }

        // Only the families whose object table has a type field need its
        // code, so only they refuse a size the field cannot hold. The
        // original descriptor keeps bits 6–7 of its type octet reserved
        // (03/05/01 §4.18.3.1.2.1); System B's descriptor gives the type the
        // whole octet (§4.18.6.2.4.1).
        let model = self.profile().management_model();

        let type_field_bits = match model {
            ManagementModel::Bcu1 | ManagementModel::Bcu2 | ManagementModel::BimM112 => Some(6),
            ManagementModel::SystemB => Some(8),
            _ => None,
        };

        let tables = self.normalize_tables(type_field_bits)?;

        match model {
            ManagementModel::Bcu1 => self.format_bcu_tables(&tables, bcu::Family::System1)?,
            ManagementModel::Bcu2 => self.format_bcu_tables(&tables, bcu::Family::System2)?,
            ManagementModel::BimM112 => self.format_system7_tables(&tables)?,
            ManagementModel::SystemB => self.format_system_b_tables(&tables)?,
            // The memory-based System 300 layout belongs to the mask variant
            // that loads through a system plug-in, which is refused before a
            // build (`programmability`); not planned.
            ManagementModel::PropertyBased => self.format_system300_tables(&tables)?,
            _ => {}
        }

        // Security tables follow the family's own, and the RF Multi tables
        // those.
        self.format_security_tables(&tables, true, &[])?;
        self.apply_rf_multi_tables(false, &tables.addresses);

        Ok(())
    }
}

// ================================================================================
// Normalization
// ================================================================================

impl Builder<'_> {
    fn normalize_tables(&self, type_field_bits: Option<u32>) -> Result<Tables, BuildError> {
        let objects = &self.device().objects;

        // Addresses are interned in first-use order, then sorted; association
        // indices are remapped with them.
        let mut interned: Vec<u16> = Vec::new();
        let mut acknowledge: Vec<bool> = Vec::new();
        let mut associations = Vec::new();

        for (index, object) in objects.iter().enumerate() {
            if !object.active {
                continue;
            }

            for link in &object.links {
                let address = u16::from_be_bytes(link.address.0);

                let position = match interned.iter().position(|known| *known == address) {
                    Some(position) => position,
                    None => {
                        interned.push(address);
                        acknowledge.push(false);
                        interned.len() - 1
                    }
                };

                // Links acknowledge unless the configuration says otherwise.
                acknowledge[position] = true;
                associations.push(Association { address: position, object: index, sending: link.sending });
            }
        }

        let mut order: Vec<usize> = (0..interned.len()).collect();
        order.sort_by_key(|position| interned[*position]);

        let mut remap = vec![0; interned.len()];

        for (sorted, position) in order.iter().enumerate() {
            remap[*position] = sorted;
        }

        let addresses = order.iter().map(|position| interned[*position]).collect();
        let acknowledge = order.iter().map(|position| acknowledge[*position]).collect();

        for association in &mut associations {
            association.address = remap[association.address];
        }

        associations.sort_by_key(|association| (!association.sending, association.object, association.address));

        // An unused object does not communicate. Products that leave their
        // tables empty in easy-controller mode communicate on every object.
        let any_active = objects.iter().any(|object| object.active);
        let easy = !any_active && self.first().options.easy_ctrl_mode_style_empty_group_com_tables().value;

        // Where a device leaves the factory with an object table of its own,
        // an object without a link keeps the flag as the product wrote it.
        let shipped_with_table = self
            .factory()
            .is_some_and(|factory| factory.image.iter().any(|held| self.is_object_table(held.location())));
        let objects = objects
            .iter()
            .map(|object| {
                let linked = object.active && !object.links.is_empty();
                let mut flags = object.flags.to_byte();

                if easy {
                    flags |= COMMUNICATION;
                } else if !linked && !shipped_with_table {
                    flags &= !COMMUNICATION;
                }

                let size_code = match type_field_bits {
                    Some(bits) => size_code(object, bits)?,
                    None => 0,
                };

                Ok(Object { active: object.active, flags, size_code })
            })
            .collect::<Result<_, BuildError>>()?;

        Ok(Tables { objects, addresses, acknowledge, associations })
    }
}

/// The object-table code of an object's value size.
///
/// The value field types (03/05/01 Table 88) number the sizes from 1 bit
/// (0) to 14 octets (14), the odd octet counts 5 to 13 (15 to 20), and
/// then every octet count from 15 (21) up to 248 (254) and 252 (255):
/// the type's own number, for every size. A family whose type field is
/// narrower refuses a code it cannot hold rather than writing it
/// truncated.
///
/// An encoder that writes 0 (1 bit) for 15 to 49 octets is known; its
/// tables would make such an object a 1-bit object on the device, so
/// this one deliberately does not follow it.
fn size_code(object: &GroupObject, type_field_bits: u32) -> Result<u8, BuildError> {
    let code = object.object_type as u8;
    if u32::from(code) >> type_field_bits != 0 {
        let (octets, _) = object.object_type.size_in_bytes();

        return Err(BuildError::Unsupported(format!(
            "object {} of {octets} octets: its type code {code} does not fit the table's {type_field_bits}-bit type field",
            object.number
        )));
    }

    Ok(code)
}

// ================================================================================
// Image and procedure helpers
// ================================================================================

impl Builder<'_> {
    /// The segment covering `length` bytes at `location`, laid down as a canvas
    /// where the image holds none.
    fn table_segment(&mut self, location: ResourceLocation, length: u32) -> Result<&mut Segment, BuildError> {
        self.image
            .covering_or_canvas(location, length.max(1))
            .ok_or_else(|| BuildError::ProductData(format!("no segment covers the table at {location:?}")))
    }

    /// Write `bytes` at `location` as fully defined data.
    fn write_table(&mut self, location: ResourceLocation, bytes: &[u8]) -> Result<(), BuildError> {
        if bytes.is_empty() {
            return Ok(());
        }

        self.table_segment(location, bytes.len() as u32)?.set_bytes(location.start(), bytes)?;

        Ok(())
    }

    /// Apply `patch` to the first control `matches` selects.
    fn patch_first(&mut self, matches: impl Fn(&LoadControl) -> bool, patch: impl FnOnce(&mut LoadControl)) {
        let Some(procedure) = self.procedure.as_mut() else { return };

        if let Some(control) =
            procedure.controls_mut().iter_mut().find(|control| control.as_record().is_some_and(&matches))
            && let Some(record) = control.as_record_mut()
        {
            patch(record);
        }
    }
}

/// A table that would exceed its capacity.
fn overflow(table: &'static str) -> BuildError {
    BuildError::TableOverflow { table }
}

#[cfg(test)]
mod size_code_tests {
    use super::*;
    use zweidraehte_proto::com_object::ComObjectFlags;
    use zweidraehte_proto::com_object::ComObjectType;

    fn coded(object_type: ComObjectType, type_field_bits: u32) -> Result<u8, BuildError> {
        size_code(
            &GroupObject {
                number: 7,
                active: true,
                object_type,
                flags: ComObjectFlags::from_byte(0x03),
                datapoint_type: None,
                links: Vec::new(),
            },
            type_field_bits,
        )
    }

    #[test]
    fn every_size_encodes_as_its_value_field_type() {
        // The original table's codes, then the odd octet counts.
        assert_eq!(coded(ComObjectType::Uint1, 8).ok(), Some(0));
        assert_eq!(coded(ComObjectType::Byte14, 8).ok(), Some(14));
        assert_eq!(coded(ComObjectType::Byte13, 8).ok(), Some(20));

        // Past them, linearly from 15 octets: no size collapses to 1 bit.
        assert_eq!(coded(ComObjectType::Byte15, 8).ok(), Some(21));
        assert_eq!(coded(ComObjectType::Byte49, 8).ok(), Some(55));
        assert_eq!(coded(ComObjectType::Byte50, 8).ok(), Some(56));
        assert_eq!(coded(ComObjectType::Byte248, 8).ok(), Some(254));
        assert_eq!(coded(ComObjectType::Byte252, 8).ok(), Some(255));
    }

    #[test]
    fn a_narrow_type_field_refuses_a_code_it_cannot_hold() {
        // Six bits hold up to code 63, 57 octets.
        assert_eq!(coded(ComObjectType::Byte57, 6).ok(), Some(63));
        assert!(matches!(coded(ComObjectType::Byte58, 6), Err(BuildError::Unsupported(_))));
    }
}
