//! Task 12: router and coupler configuration.
//!
//! Applies to every router mask (`0x09xx`) with interface objects, whatever
//! the download options say. The router object is type 6.

use zweidraehte_ets_files::schema::{
    CouplerCapability, LdCtrlCompareProp, LdCtrlLoad, LdCtrlLoadCompleted, LdCtrlUnload, LdCtrlWriteProp, LoadControl,
    OnError,
};

use super::identity::upper_hex;
use super::{BuildError, Context, control};
use crate::image::Segment;
use crate::location::ResourceLocation;
use crate::options::DownloadOptions;
use crate::procedure::Control;

const ROUTER: u16 = 6;
/// The device object's manufacturer code.
const MANUFACTURER_ID: u16 = 12;
const HARDWARE_TYPE: u16 = 78;
/// The router object's coupler type: 1 a repeater, 2 a segment coupler.
const COUPLER_TYPE: u16 = 59;
/// The secondary router object's individual-address filter.
const ADDRESS_FILTER: u16 = 68;
/// The medium type of KNX TP1.
const TP1: &str = "MT-0";

pub(super) fn add_router_config_data(context: &mut Context<'_>) -> Result<(), BuildError> {
    if !context.profile().is_coupler() || !context.profile().supports_interface_objects() {
        return Ok(());
    }

    configure_coupling(context)?;

    // A security proxy's firewall comes last: it goes before the first
    // completed load, which the coupling above may have appended.
    super::tables::proxy::set_firewall(context);

    Ok(())
}

/// Coupler type inferred from the device's position in the topology.
fn configure_coupling(context: &mut Context<'_>) -> Result<(), BuildError> {
    let profile = context.profile();
    let address = u16::from_be_bytes(context.device().individual_address.0);

    // A backbone coupler (x.0.0) routes as a backbone coupler.
    if address & 0x0FFF == 0 {
        context.image.merge(Segment::unmasked(ResourceLocation::property(ROUTER, 0, 61, 0), vec![0x00, 0x04]));
    }

    if address & 0xFF == 0 {
        return Ok(());
    }

    // A segment coupler on a full download first proves it is the product
    // the project places: its manufacturer and, where the application names
    // one, its hardware type.
    let segment_coupler = context.device().topology.segment_coupler.clone();

    if segment_coupler.is_some()
        && context.options.contains(DownloadOptions::FULL_APPLICATION)
        && let Some(procedure) = context.procedure.as_mut()
        && let Some(mut cursor) = procedure.find_first(Control::is_connect)
    {
        cursor.advance();

        // The manufacturer of the application program, as its identifier
        // names it.
        let manufacturer = context.input.device.applications.first().map_or(0, |first| {
            u16::from_be_bytes([first.identity.application_id[0], first.identity.application_id[1]])
        });
        let compare = LdCtrlCompareProp {
            obj_idx: Some(0),
            prop_id: MANUFACTURER_ID,
            start_element: Some(1),
            count: Some(1),
            inline_data: Some(format!("{manufacturer:04X}")),
            ..Default::default()
        };
        procedure.insert(&mut cursor, control(LoadControl::LdCtrlCompareProp(compare)));

        let hardware_type = context.input.device.applications.first().and_then(|first| first.hardware_type.clone());

        if let Some(hardware_type) = hardware_type {
            let compare = LdCtrlCompareProp {
                obj_idx: Some(0),
                prop_id: HARDWARE_TYPE,
                start_element: Some(1),
                count: Some(1),
                inline_data: Some(upper_hex(&hardware_type)),
                ..Default::default()
            };
            procedure.insert(&mut cursor, control(LoadControl::LdCtrlCompareProp(compare)));
        }
    }

    // A segment coupler runs as one and passes the individual addresses of
    // its sub-segment; a TP coupler on a device address otherwise works as
    // a repeater.
    // TODO: RF media couplers.
    let tp_repeater = (profile.medium_type() == Some(TP1) && profile.other_medium_type() == Some(TP1))
        || (context.mask() == 0x0912 && profile.legacy_version() == 0);

    let mut writes = Vec::new();

    if let Some(segment) = segment_coupler {
        context.image.merge(Segment::unmasked(ResourceLocation::property(ROUTER, 0, COUPLER_TYPE, 0), vec![0x02]));
        writes.push(LdCtrlWriteProp {
            obj_type: Some(ROUTER),
            occurrence: Some(0),
            prop_id: COUPLER_TYPE,
            start_element: Some(1),
            count: Some(1),
            verify: true,
            ..Default::default()
        });

        let mut filter = vec![0u8; 32];

        for low in segment.addresses {
            filter[usize::from(low / 8)] |= 1 << (low % 8);
        }

        context.image.merge(Segment::unmasked(ResourceLocation::property(ROUTER, 1, ADDRESS_FILTER, 0), filter));
        writes.push(LdCtrlWriteProp {
            obj_type: Some(ROUTER),
            occurrence: Some(1),
            prop_id: ADDRESS_FILTER,
            start_element: Some(1),
            count: Some(32),
            verify: true,
            ..Default::default()
        });
    } else if tp_repeater {
        context.image.merge(Segment::unmasked(ResourceLocation::property(ROUTER, 0, COUPLER_TYPE, 0), vec![0x01]));
        writes.push(LdCtrlWriteProp {
            obj_type: Some(ROUTER),
            prop_id: COUPLER_TYPE,
            verify: true,
            on_errors: vec![OnError { cause: "ResourceNotFound".into(), ignore: Some(true), message_ref: None }],
            ..Default::default()
        });
    }

    if writes.is_empty() {
        return Ok(());
    }

    let writes = writes.into_iter().map(|write| control(LoadControl::LdCtrlWriteProp(write)));

    let Some(procedure) = context.procedure.as_mut() else { return Ok(()) };

    // The writes follow the last router load. A procedure without one gets
    // load brackets around them: of the secondary router object, and of
    // the primary one first where the device is a security proxy, whose
    // two router objects are loaded together.
    let last_load = procedure.find_last(|c| {
        matches!(c.as_record(), Some(LoadControl::LdCtrlLoad(load)) if load.lsm_idx.is_none() && load.obj_type == Some(ROUTER))
    });

    match last_load {
        Some(mut cursor) => {
            cursor.advance();
            procedure.insert_all(&mut cursor, writes);
        }
        None => {
            let proxy = context
                .input
                .device
                .applications
                .first()
                .is_some_and(|first| first.coupler_capabilities.contains(&CouplerCapability::SecurityProxy));

            // The primary object is named without an occurrence, the
            // secondary as occurrence 1.
            let objects: &[Option<u16>] = if proxy { &[None, Some(1)] } else { &[Some(1)] };

            for &occurrence in objects {
                procedure.append(control(LoadControl::LdCtrlUnload(LdCtrlUnload {
                    obj_type: Some(ROUTER),
                    occurrence,
                    ..Default::default()
                })));
            }

            for &occurrence in objects {
                procedure.append(control(LoadControl::LdCtrlLoad(LdCtrlLoad {
                    obj_type: Some(ROUTER),
                    occurrence,
                    ..Default::default()
                })));
            }

            procedure.append_all(writes);

            for &occurrence in objects {
                procedure.append(control(LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted {
                    obj_type: Some(ROUTER),
                    occurrence,
                    ..Default::default()
                })));
            }
        }
    }

    Ok(())
}
