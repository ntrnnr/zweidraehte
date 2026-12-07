//! Data Secure tables of the security interface object (type 17).
//!
//! ```text
//! PID 53  group keys      per keyed address: address index + 1:u16, key:16
//! PID 54  peers (SIAT)    per peer: IA:u16, last valid sequence number:u48
//! PID 61  object security one byte per object (3 = authenticated and
//!                         encrypted), without the dummy object 0 where the
//!                         object table has one; devices without objects
//!                         (routers) have none
//! ```
//!
//! A program that can be secure gets these tables on every download, even
//! while its security is off; the lists are then empty. All their controls
//! run only on a secure connection.

use zweidraehte_ets_files::schema::{
    LdCtrlLoad, LdCtrlLoadCompleted, LdCtrlUnload, LdCtrlWriteProp, LoadControl, OnError,
};

use zweidraehte_proto::address::IndividualAddress;

use super::{Tables, overflow};
use crate::build::{BuildError, Builder, control};
use crate::location::ResourceLocation;
use crate::procedure::{Control, Procedure};

/// The interface object type of the security object.
const SECURITY: u16 = 17;

impl Builder<'_> {
    /// Format the security object's tables. `more_peers` are peers beyond those
    /// of the device's own secured communication.
    pub(super) fn format_security_tables(
        &mut self,
        tables: &Tables,
        objects: bool,
        more_peers: &[(IndividualAddress, u64)],
    ) -> Result<(), BuildError> {
        let first = self.first();
        if !first.options.is_secure_enabled().value {
            return Ok(());
        }

        let security = self.device().keys.application_security();

        // Keyed addresses, by their one-based index in the sorted table, and the
        // objects that use them.
        let mut keys: Vec<(u16, [u8; 16])> = Vec::new();
        let mut protected = vec![false; tables.objects.len()];

        if let Some(security) = security {
            for association in &tables.associations {
                let address = tables.addresses[association.address];

                let Some((_, key)) = security.group_keys().find(|(group, _)| u16::from_be_bytes(group.0) == address)
                else {
                    continue;
                };

                protected[association.object] = true;

                let index = association.address as u16 + 1;

                if !keys.iter().any(|(known, _)| *known == index) {
                    keys.push((index, *key));
                }
            }
        }

        keys.sort_by_key(|(index, _)| *index);

        // Peers: the first row of an address wins.
        let mut peers: Vec<(u16, u64)> = Vec::new();

        for (address, sequence) in security.map(|security| security.siat()).unwrap_or_default().iter().chain(more_peers)
        {
            let address = u16::from_be_bytes(address.0);

            if !peers.iter().any(|(known, _)| *known == address) {
                peers.push((address, *sequence));
            }
        }

        peers.sort_by_key(|(address, _)| *address);

        if first.options.max_security_group_key_table_entries().value < keys.len() as u16 && !keys.is_empty() {
            return Err(overflow("group key"));
        }

        if first.options.max_security_individual_address_entries().value < peers.len() as u16 && !peers.is_empty() {
            return Err(overflow("security individual address"));
        }

        if security.is_some() {
            self.required_apdu_length = self.required_apdu_length.max(19);
        }

        let mut key_rows = Vec::with_capacity(keys.len() * 18);

        for (index, key) in &keys {
            key_rows.extend_from_slice(&index.to_be_bytes());
            key_rows.extend_from_slice(key);
        }

        let mut peer_rows = Vec::with_capacity(peers.len() * 8);

        for (address, sequence) in &peers {
            peer_rows.extend_from_slice(&address.to_be_bytes());
            peer_rows.extend_from_slice(&sequence.to_be_bytes()[2..]);
        }

        // The System B and System 300 object tables start with a dummy object.
        let skip = usize::from(matches!(self.profile().group_object_table_flavour(), 6 | 7));
        let object_rows: Vec<u8> =
            protected.iter().skip(skip).map(|protected| if *protected { 3 } else { 0 }).collect();

        self.write_table(ResourceLocation::property(SECURITY, 0, 53, 0), &key_rows)?;
        self.write_table(ResourceLocation::property(SECURITY, 0, 54, 0), &peer_rows)?;
        self.write_table(ResourceLocation::property(SECURITY, 0, 61, 0), &object_rows)?;

        let Some(procedure) = self.procedure.as_mut() else { return Ok(()) };

        let objects = objects.then_some(object_rows.len() as u16);
        insert_controls(procedure, keys.len() as u16, peers.len() as u16, objects);

        Ok(())
    }
}

fn insert_controls(procedure: &mut Procedure, keys: u16, peers: u16, objects: Option<u16>) {
    // Both positions are taken first. Inserting the unload does not move the
    // later position, so the loading block lands one control earlier than
    // its anchor. That placement is intended.
    let mut unload_at =
        procedure.find_last(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlUnload(_)))).map(|mut cursor| {
            cursor.advance();
            cursor
        });
    let mut load_at = procedure
        .find_first(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlLoadCompleted(_))))
        .unwrap_or_else(|| crate::build::before_restart(procedure));

    let secure = |record: LoadControl| {
        let mut control: Control = control(record);
        control.set_secure_only(true);

        control
    };

    // Without an unload to follow, the unload opens the loading block.
    let unload = secure(LoadControl::LdCtrlUnload(LdCtrlUnload { obj_type: Some(SECURITY), ..Default::default() }));

    let mut block = Vec::new();

    match unload_at.as_mut() {
        Some(cursor) => procedure.insert(cursor, unload),
        None => block.push(unload),
    }

    let write_property = |property_id: u16, count: Option<u16>| LdCtrlWriteProp {
        obj_type: Some(SECURITY),
        prop_id: property_id,
        count,
        verify: true,
        ..Default::default()
    };
    block.push(secure(LoadControl::LdCtrlLoad(LdCtrlLoad { obj_type: Some(SECURITY), ..Default::default() })));

    let mut reset =
        LdCtrlWriteProp { start_element: Some(0), inline_data: Some("0000".into()), ..write_property(54, None) };

    if peers == 0 {
        reset.on_errors.push(OnError { cause: "ResourceNotFound".into(), ignore: Some(true), message_ref: None });
    }

    block.push(secure(LoadControl::LdCtrlWriteProp(reset)));

    if peers > 0 {
        block.push(secure(LoadControl::LdCtrlWriteProp(write_property(54, Some(peers)))));
    }

    block.push(secure(LoadControl::LdCtrlWriteProp(write_property(53, Some(keys)))));

    if let Some(objects) = objects {
        block.push(secure(LoadControl::LdCtrlWriteProp(write_property(61, Some(objects)))));
    }

    block.push(secure(LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted {
        obj_type: Some(SECURITY),
        ..Default::default()
    })));

    for control in block {
        procedure.insert(&mut load_at, control);
    }
}
