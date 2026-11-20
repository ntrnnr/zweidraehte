//! Task 11: RF configuration.

use zweidraehte_ets_files::schema::{LdCtrlWriteProp, LoadControl, OnError};
use zweidraehte_project::{DomainAddress, Medium, RfDeviceMode};

use super::{BuildError, Context, control};
use crate::options::DownloadOptions;
use crate::procedure::Control;

/// The medium type of KNX RF.
const RF: &str = "MT-2";
/// The RF medium interface object.
const RF_MEDIUM: u16 = 19;
/// The RF medium object's domain address property.
const DOMAIN_ADDRESS: u16 = 56;
/// The RF medium object's retransmitter switch.
const RETRANSMITTER: u16 = 57;

pub(super) fn add_rf_config_data(context: &mut Context<'_>) -> Result<(), BuildError> {
    let profile = context.profile();

    let rf = profile.medium_type() == Some(RF) || profile.other_medium_type() == Some(RF);
    if !rf || !context.options.intersects(DownloadOptions::MEDIUM_CONFIGURATION) {
        return Ok(());
    }

    let full = context.full();
    let secondary_rf = profile.other_medium_type() == Some(RF);
    let multi = context.device().topology.rf_device_mode == Some(RfDeviceMode::Multi);

    let domain = match context.device().topology.domain_address {
        Some(DomainAddress::Rf(domain)) => Some(domain),
        _ => None,
    };

    let local_medium = context.input.online.local_medium;
    let retransmitter = context.device().topology.rf_retransmitter;

    let Some(procedure) = context.procedure.as_mut() else { return Ok(()) };

    // A full load announces the device type: 1 for RF Multi, 0 otherwise.
    // Devices without the property ignore the plain type.
    // TODO: RF Multi devices, their fast-ack and slow-resender tables.
    if full {
        let mut cursor = procedure
            .find_last(|c| {
                matches!(c.as_record(), Some(LoadControl::LdCtrlUnload(_) | LoadControl::LdCtrlClearLCFilterTable(_)))
            })
            .map(|mut cursor| {
                cursor.advance();
                cursor
            })
            .or_else(|| {
                procedure.find_first(Control::is_connect).map(|mut cursor| {
                    cursor.advance();
                    cursor
                })
            })
            .unwrap_or_else(|| procedure.begin());

        let write = LdCtrlWriteProp {
            obj_type: Some(RF_MEDIUM),
            prop_id: 51,
            verify: true,
            inline_data: Some("00".into()),
            on_errors: vec![OnError { cause: "ResourceNotFound".into(), ignore: Some(true), message_ref: None }],
            ..Default::default()
        };
        procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
    }

    // What follows is the device's RF configuration. It goes before the
    // last `Restart`, else the last `Disconnect`, else the last confirmed
    // `MasterReset`, else to the end. Unlike the usual configuration slot,
    // a `Disconnect` wins over the reset.
    let mut cursor = procedure
        .find_last(Control::is_restart)
        .or_else(|| procedure.find_last(Control::is_disconnect))
        .or_else(|| {
            procedure.find_last(
                |c| matches!(c.as_record(), Some(LoadControl::LdCtrlMasterReset(reset)) if reset.erase_code == 1),
            )
        })
        .unwrap_or_else(|| procedure.end());

    // Hardware that can retransmit RF frames is told whether it does. A
    // device that is told not to may lack the switch altogether.
    if let Some(retransmits) = retransmitter {
        let write = LdCtrlWriteProp {
            obj_type: Some(RF_MEDIUM),
            prop_id: RETRANSMITTER,
            verify: true,
            inline_data: Some(if retransmits { "01" } else { "00" }.into()),
            on_errors: match retransmits {
                true => Vec::new(),
                false => vec![OnError { cause: "ResourceNotFound".into(), ignore: Some(true), message_ref: None }],
            },
            ..Default::default()
        };
        procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
    }

    // A device whose secondary medium is RF, configured online from
    // another medium, cannot be given its RF domain over the air; the
    // procedure writes it into the RF medium object instead. An offline
    // build leaves it out, as does a tool attached to RF itself.
    if let (true, false, Some(domain), Some(local)) = (secondary_rf, multi, domain, local_medium)
        && local != Medium::Rf
    {
        let write = LdCtrlWriteProp {
            obj_type: Some(RF_MEDIUM),
            prop_id: DOMAIN_ADDRESS,
            verify: true,
            inline_data: Some(domain.iter().map(|byte| format!("{byte:02X}")).collect()),
            ..Default::default()
        };
        procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
    }

    Ok(())
}
