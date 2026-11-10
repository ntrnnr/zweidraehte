//! Tasks 9 and 10: tool-managed KNX/IP configuration and IP Secure.
//!
//! Both write properties of the KNXnet/IP parameter object (type 11) from
//! image data, inserted before the procedure's final restart. The device
//! applies them only after a restart.

use zweidraehte_ets_files::product::IpConfigurationMode;
use zweidraehte_ets_files::schema::{LdCtrlInvokeFunctionProp, LdCtrlLoadImageProp, LdCtrlWriteProp, LoadControl};
use zweidraehte_project::{IpAssignment, IpServiceSecurity};

use super::{BuildError, Context, before_restart, control};
use crate::access::AccessErrorKind;
use crate::image::Segment;
use crate::location::ResourceLocation;
use crate::options::DownloadOptions;
use crate::procedure::{Control, CredentialReport, Cursor, InternalAction, Procedure, ToleranceScope};

/// The KNXnet/IP parameter object.
const IP_PARAMETERS: u16 = 11;
/// The friendly name's fixed length.
const FRIENDLY_NAME_LENGTH: usize = 30;

fn location(property_id: u16) -> ResourceLocation {
    ResourceLocation::property(IP_PARAMETERS, 0, property_id, 0)
}

/// A verified write of `count` elements of `property_id` from the image.
fn write(property_id: u16, count: Option<u16>) -> Control {
    control(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
        obj_type: Some(IP_PARAMETERS),
        prop_id: property_id,
        count,
        verify: true,
        ..Default::default()
    }))
}

/// Task 9.
pub(super) fn add_ip_config_data(context: &mut Context<'_>) -> Result<(), BuildError> {
    let first = context.first();
    if !context.options.contains(DownloadOptions::IP_CONFIGURATION)
        || first.options.ip_configuration().value != IpConfigurationMode::Tool
    {
        return Ok(());
    }

    let Some(ip) = context.device().topology.ip.as_ref() else { return Ok(()) };

    if context.mask() == 0x091A {
        // TODO: couplers on mask 091A insert behind their router loads.
        return Err(BuildError::Unsupported("IP configuration of mask 091A".into()));
    }

    // The image data each write sends; the MAC address is only read back.
    let mut data: Vec<(u16, Vec<u8>)> = vec![(51, ip.project_installation_id.encode().to_be_bytes().to_vec())];
    data.push((66, ip.routing_multicast_address.to_vec()));
    data.push((67, vec![ip.multicast_ttl]));
    data.push((76, friendly_name(&ip.friendly_name)?));
    data.push((55, vec![if matches!(ip.assignment, IpAssignment::Fixed { .. }) { 0x01 } else { 0x04 }]));

    if let IpAssignment::Fixed { address, subnet_mask, default_gateway } = ip.assignment {
        data.push((60, address.to_vec()));
        data.push((61, subnet_mask.to_vec()));
        data.push((62, default_gateway.to_vec()));
    }

    let additional = first.options.additional_addresses_count().value;

    if additional > 0 {
        let device = u16::from_be_bytes(context.device().individual_address.0);
        let mut words = vec![0xFFFF_u16; additional as usize];

        for (word, address) in words.iter_mut().zip(&ip.additional_individual_addresses) {
            *word = (device & 0xFF00) | (u16::from_be_bytes(address.0) & 0x00FF);
        }

        data.push((53, words.iter().flat_map(|word| word.to_be_bytes()).collect()));
    }

    context.image.merge(Segment::canvas(location(64), 6));

    for (property_id, bytes) in &data {
        context.image.merge(Segment::unmasked(location(*property_id), bytes.clone()));
    }

    let Some(procedure) = context.procedure.as_mut() else { return Ok(()) };

    let mut cursor = before_restart(procedure);
    procedure.insert(
        &mut cursor,
        control(LoadControl::LdCtrlLoadImageProp(LdCtrlLoadImageProp {
            obj_type: Some(IP_PARAMETERS),
            prop_id: 64,
            ..Default::default()
        })),
    );

    for (property_id, bytes) in &data {
        let count = match property_id {
            76 => Some(FRIENDLY_NAME_LENGTH as u16),
            53 => Some((bytes.len() / 2) as u16),
            _ => None,
        };

        procedure.insert(&mut cursor, write(*property_id, count));
    }

    context.require_restart = true;

    Ok(())
}

/// The friendly name as 30 Latin-1 bytes, zero-padded.
fn friendly_name(name: &str) -> Result<Vec<u8>, BuildError> {
    let mut bytes = Vec::with_capacity(FRIENDLY_NAME_LENGTH);
    for character in name.trim().chars() {
        let code = u32::from(character);

        // TODO: transliterate characters outside Latin-1 instead of refusing
        // them.
        let byte = u8::try_from(code)
            .map_err(|_| BuildError::Unsupported(format!("friendly name character {character:?} outside Latin-1")))?;
        bytes.push(byte);
    }

    bytes.resize(FRIENDLY_NAME_LENGTH, 0);

    Ok(bytes)
}

/// Task 10.
///
/// Three service families are switched in the order routing (5), device
/// management (3), tunnelling (4). Each family's data precedes the function
/// call that enables or disables it. Disabling a family the device lacks is
/// not an error, so that call is wrapped in a temporary error mapping.
pub(super) fn add_ip_security_config_data(context: &mut Context<'_>) -> Result<(), BuildError> {
    if !context.options.contains(DownloadOptions::IP_CONFIGURATION)
        || !context.first().options.is_secure_enabled().value
    {
        return Ok(());
    }

    let Some(ip) = context.device().topology.ip.as_ref() else { return Ok(()) };
    let Some(intent) = ip.security.as_ref() else { return Ok(()) };

    let secrets = context.device().keys.ip_secure();
    let first = context.first();

    let backbone =
        secrets.and_then(|secrets| secrets.backbone_key()).filter(|_| intent.routing == IpServiceSecurity::Secure);
    let hashes: Option<Vec<[u8; 16]>> = secrets
        .map(|secrets| secrets.password_hashes().map(|(_, hash)| *hash).collect())
        .filter(|hashes: &Vec<_>| !hashes.is_empty());
    let authentication = secrets.and_then(|secrets| secrets.device_authentication_code());
    let users = (intent.tunnelling == IpServiceSecurity::Secure).then(|| {
        let mut users: Vec<(u8, u8)> =
            intent.tunnelling_users.iter().map(|user| (user.user_id.get(), user.address_index)).collect();
        users.sort();
        users.dedup();

        users
    });

    if let Some(hashes) = &hashes
        && hashes.len() > usize::from(first.options.max_user_entries().value)
    {
        return Err(BuildError::TableOverflow { table: "user" });
    }

    if let Some(users) = &users
        && users.len() > usize::from(first.options.max_tunneling_user_entries().value)
    {
        return Err(BuildError::TableOverflow { table: "tunnelling user" });
    }

    let mut image: Vec<(u16, Vec<u8>)> = Vec::new();

    let Some(procedure) = context.procedure.as_mut() else { return Ok(()) };

    let mut cursor = before_restart(procedure);
    let add = |procedure: &mut Procedure, cursor: &mut Cursor, mut control: Control| {
        if control.as_record().is_some() {
            control.set_secure_only(true);
        }

        procedure.insert(cursor, control);
    };
    let report = |credential| Control::internal(InternalAction::ReportCredential(credential));
    let switch = |procedure: &mut Procedure, cursor: &mut Cursor, family: u8, enabled: bool| {
        let invoke = control(LoadControl::LdCtrlInvokeFunctionProp(LdCtrlInvokeFunctionProp {
            obj_type: Some(IP_PARAMETERS),
            prop_id: 94,
            inline_data: Some(format!("0000{family:02X}{:02X}", u8::from(enabled))),
            ..Default::default()
        }));

        // A device may answer that it has no such function when a family
        // is switched off; that is tolerated for this one call.
        let tolerate = |tolerated| {
            Control::internal(InternalAction::Tolerate {
                failure: AccessErrorKind::ControlFailed,
                scope: ToleranceScope::EveryControl,
                tolerated,
            })
        };
        let mut controls = vec![invoke];

        if !enabled {
            controls.insert(0, tolerate(true));
            controls.push(tolerate(false));
        }

        for mut control in controls {
            control.set_secure_only(true);
            procedure.insert(cursor, control);
        }
    };

    // Routing.
    if let Some(key) = backbone {
        image.push((91, key.to_vec()));
        add(procedure, &mut cursor, write(91, None));
        add(procedure, &mut cursor, report(CredentialReport::IpRoutingBackboneKey));
        image.push((95, intent.multicast_latency_tolerance_ms.to_be_bytes().to_vec()));
        add(procedure, &mut cursor, write(95, None));
        image.push((96, vec![intent.sync_latency_fraction]));
        add(procedure, &mut cursor, write(96, None));
    }

    switch(procedure, &mut cursor, 5, backbone.is_some());

    // Device management, and the authentication data both families share.
    let mut authenticated = false;
    let mut authentication_data = |procedure: &mut Procedure, cursor: &mut Cursor, image: &mut Vec<(u16, Vec<u8>)>| {
        if authenticated || (hashes.is_none() && authentication.is_none()) {
            return;
        }

        authenticated = true;

        if let Some(code) = authentication {
            image.push((92, code.to_vec()));
            add(procedure, cursor, write(92, None));
            add(procedure, cursor, report(CredentialReport::DeviceAuthenticationKey));
        }

        if let Some(hashes) = &hashes {
            let count = hashes.len() as u16;
            add(
                procedure,
                cursor,
                control(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
                    obj_type: Some(IP_PARAMETERS),
                    prop_id: 93,
                    start_element: Some(0),
                    verify: true,
                    inline_data: Some(format!("{count:04X}")),
                    ..Default::default()
                })),
            );
            image.push((93, hashes.iter().flatten().copied().collect()));
            add(procedure, cursor, write(93, (count != 1).then_some(count)));
            add(procedure, cursor, report(CredentialReport::DeviceManagementPasswordHash));
        }
    };

    if hashes.is_some() {
        authentication_data(procedure, &mut cursor, &mut image);
    }

    switch(procedure, &mut cursor, 3, hashes.is_some());

    // Tunnelling.
    if let Some(users) = &users {
        authentication_data(procedure, &mut cursor, &mut image);

        let count = users.len() as u16;
        add(
            procedure,
            &mut cursor,
            control(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
                obj_type: Some(IP_PARAMETERS),
                prop_id: 97,
                start_element: Some(0),
                verify: true,
                inline_data: Some(format!("{count:04X}")),
                ..Default::default()
            })),
        );

        if count > 0 {
            image.push((97, users.iter().flat_map(|(user, address)| [*user, *address]).collect()));
            add(procedure, &mut cursor, write(97, (count != 1).then_some(count)));
        }
    }

    switch(procedure, &mut cursor, 4, users.is_some());

    if image.iter().any(|(property_id, _)| matches!(property_id, 91..=93)) {
        context.required_apdu_length = context.required_apdu_length.max(21);
    }

    for (property_id, bytes) in image {
        context.image.merge(Segment::unmasked(location(property_id), bytes));
    }

    Ok(())
}
