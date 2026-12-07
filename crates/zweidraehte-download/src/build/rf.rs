//! Task 11: RF configuration.
//!
//! What a device with an RF side is told through its RF medium object
//! (type 19), beyond the tables of its group communication
//! ([`super::tables`]):
//!
//! ```text
//! PID 51  device type          0 = RF Ready, 1 = RF Multi
//! PID 56  domain address       6 octets
//! PID 57  retransmitter        0 = off, 1 = on
//! PID 92  third fast channel   0 = not used
//! PID 93  Ready devices a slow resender repeats for   address:u16 a row
//! PID 94  group addresses it repeats slowly           address:u16,
//!                                                     acknowledge slots:64 bits
//!                                                     (octet k, bit j:
//!                                                     slot 8k + j)
//! ```
//!
//! Whether a device is an RF Multi device is its program's fact
//! (`RfCapabilities::multi_program`), not a project's choice.

use zweidraehte_ets_files::schema::{LdCtrlWriteProp, LoadControl, OnError};
use zweidraehte_project::{DomainAddress, Medium};

use super::{BuildError, Builder, control};
use crate::access::AccessErrorKind;
use crate::image::Segment;
use crate::location::ResourceLocation;
use crate::options::DownloadOptions;
use crate::procedure::{Control, InternalAction, ToleranceScope};

/// The medium type of KNX RF.
const RF: &str = "MT-2";
/// The RF medium interface object.
const RF_MEDIUM: u16 = 19;
/// The RF medium object's device type: RF Ready or RF Multi.
const MULTI_TYPE: u16 = 51;
/// The RF medium object's domain address property.
const DOMAIN_ADDRESS: u16 = 56;
/// The RF medium object's retransmitter switch.
const RETRANSMITTER: u16 = 57;
/// The settings of the third fast channel of RF Multi.
const FAST_CHANNEL_3: u16 = 92;
/// The Ready devices a slow resender repeats for, and the group addresses
/// it repeats slowly.
const READY_DEVICES: u16 = 93;
const SLOWLY_REPEATED_GROUPS: u16 = 94;
/// The octets of a row of each: an individual address, and a group
/// address with sixty-four slots.
const READY_DEVICE_ROW: usize = 2;
const SLOWLY_REPEATED_ROW: usize = 10;

/// A missing property is no failure of the write.
fn tolerated() -> Vec<OnError> {
    vec![OnError { cause: "ResourceNotFound".into(), ignore: Some(true), message_ref: None }]
}

impl Builder<'_> {
    pub(super) fn add_rf_config_data(&mut self) -> Result<(), BuildError> {
        let profile = self.profile();

        let rf = profile.medium_type() == Some(RF) || profile.other_medium_type() == Some(RF);
        if !rf || !self.options.intersects(DownloadOptions::MEDIUM_CONFIGURATION) {
            return Ok(());
        }

        let full = self.full();
        let secondary_rf = profile.other_medium_type() == Some(RF);
        let multi = self.device().rf.multi_program;

        let domain = match self.device().topology.domain_address {
            Some(DomainAddress::Rf(domain)) => Some(domain),
            _ => None,
        };

        let local_medium = self.input.online.local_medium;
        let retransmitter = self.device().topology.rf_retransmitter;

        // What a slow resender repeats: the RF Ready devices by ascending
        // address, and the group addresses in ascending order with the slots
        // of their slow receivers. It repeats only where it has both, and the
        // rows are then the image's.
        let tables = &self.device().topology.rf_multi;
        let repeats = multi && !tables.ready_devices.is_empty() && !tables.slowly_repeated.is_empty();
        let ready_devices: Vec<u8> = tables.ready_devices.iter().flat_map(|device| device.0).collect();
        let slowly_repeated: Vec<u8> = tables
            .slowly_repeated
            .iter()
            .flat_map(|(group, slots)| group.0.into_iter().chain(slots.to_le_bytes()))
            .collect();

        let rows = [
            (READY_DEVICES, ready_devices, READY_DEVICE_ROW),
            (SLOWLY_REPEATED_GROUPS, slowly_repeated, SLOWLY_REPEATED_ROW),
        ];

        if repeats {
            for (table, octets, _) in &rows {
                self.image
                    .merge(Segment::unmasked(ResourceLocation::property(RF_MEDIUM, 0, *table, 0), octets.clone()));
            }
        }

        let Some(procedure) = self.procedure.as_mut() else { return Ok(()) };

        // A full load announces the device type: 1 for RF Multi, 0 otherwise.
        // Only an RF Ready device may lack the property.
        if full {
            let mut cursor = procedure
                .find_last(|c| {
                    matches!(
                        c.as_record(),
                        Some(LoadControl::LdCtrlUnload(_) | LoadControl::LdCtrlClearLCFilterTable(_))
                    )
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
                prop_id: MULTI_TYPE,
                verify: true,
                inline_data: Some(if multi { "01" } else { "00" }.into()),
                on_errors: if multi { Vec::new() } else { tolerated() },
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

        // An RF Multi device is told not to use the third fast channel. One
        // that has no such channel answers that the value is void, which is
        // as good: that is tolerated for this one write.
        if multi {
            let write = LdCtrlWriteProp {
                obj_type: Some(RF_MEDIUM),
                prop_id: FAST_CHANNEL_3,
                verify: true,
                inline_data: Some("00".into()),
                ..Default::default()
            };
            let tolerate = |tolerated| {
                Control::internal(InternalAction::Tolerate {
                    failure: AccessErrorKind::ValueVoid,
                    scope: ToleranceScope::EveryControl,
                    tolerated,
                })
            };
            procedure.insert(&mut cursor, tolerate(true));
            procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
            procedure.insert(&mut cursor, tolerate(false));
        }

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
                    false => tolerated(),
                },
                ..Default::default()
            };
            procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
        }

        // An RF Multi device that repeats slowly for RF Ready devices holds
        // two tables: those devices, and the group addresses it repeats with
        // the acknowledge slots of their slow receivers. Every RF Multi device
        // gets both emptied; one that has nothing to repeat may lack them.
        // The rows of one that repeats follow.
        if multi {
            for (table, _, _) in &rows {
                let write = LdCtrlWriteProp {
                    obj_type: Some(RF_MEDIUM),
                    prop_id: *table,
                    start_element: Some(0),
                    count: Some(1),
                    verify: true,
                    inline_data: Some("0000".into()),
                    on_errors: if repeats { Vec::new() } else { tolerated() },
                    ..Default::default()
                };
                procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
            }
        }

        if repeats {
            for (table, octets, row) in &rows {
                let write = LdCtrlWriteProp {
                    obj_type: Some(RF_MEDIUM),
                    prop_id: *table,
                    start_element: Some(1),
                    count: Some((octets.len() / row) as u16),
                    verify: true,
                    ..Default::default()
                };
                procedure.insert(&mut cursor, control(LoadControl::LdCtrlWriteProp(write)));
            }
        }

        // A device whose secondary medium is RF, configured online from
        // another medium, cannot be given its RF domain over the air; the
        // procedure writes it into the RF medium object instead. An offline
        // build leaves it out, as does a tool attached to RF itself.
        if let (true, Some(domain), Some(local)) = (secondary_rf, domain, local_medium)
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
}
