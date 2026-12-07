//! Task 12: router and coupler configuration.
//!
//! Applies to every router mask (`0x09xx`) with interface objects, whatever
//! the download options say. The router object is type 6.

use zweidraehte_ets_files::schema::{
    CouplerCapability, LdCtrlCompareProp, LdCtrlLoad, LdCtrlLoadCompleted, LdCtrlUnload, LdCtrlWriteProp, LoadControl,
    OnError,
};

use super::identity::upper_hex;
use super::{BuildError, Builder, control};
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

impl Builder<'_> {
    pub(super) fn add_router_config_data(&mut self) -> Result<(), BuildError> {
        if !self.profile().is_coupler() || !self.profile().supports_interface_objects() {
            return Ok(());
        }

        self.configure_coupling()?;
        self.start_rf_multi();

        // A security proxy's firewall comes last: it goes before the first
        // completed load, which the steps above may have appended.
        self.set_firewall();

        Ok(())
    }
}

/// The RF medium object (type 19) and the property that says how an RF
/// media coupler works in RF Multi.
const RF_MEDIUM: u16 = 19;
const RF_MULTI_COUPLING: u16 = 78;

impl Builder<'_> {
    /// Whether the device is an RF media coupler: its product declares one of
    /// the RF coupler capabilities. Hardware of a coupler mask that declares
    /// none (a retransmitter, say) couples nothing.
    pub(super) fn is_rf_media_coupler(&self) -> bool {
        self.input.device.applications.first().is_some_and(|first| {
            first.coupler_capabilities.iter().any(|capability| {
                matches!(
                    capability,
                    CouplerCapability::RfReady | CouplerCapability::RfMultiFast | CouplerCapability::RfMultiSlow
                )
            })
        })
    }

    /// Configure an RF Multi media coupler to use RF Multi coupling mode.
    ///
    /// It is a media coupler by what its product declares (one of the RF
    /// coupler capabilities) and an RF Multi device by what its hardware
    /// sends, on an RF line. The write follows the last load of a router
    /// object; a procedure that loads none gets both router objects unloaded
    /// and loaded around it.
    // The value is 1 for every such coupler, whatever it declares: it
    // couples the fast frames of RF Multi and repeats nothing slowly, as a
    // tool that gives it no slow tables has to ask of it. AN186 (2.3.3.2)
    // names only 0, RF Ready only, and 3, fast and slow, for this property.
    // TODO: 3 for a coupler that is given slow tables, once a project can
    // describe them; and whether a coupler takes 1 at all is a question for
    // a device.
    fn start_rf_multi(&mut self) {
        let on_rf = matches!(self.device().topology.domain_address, Some(zweidraehte_project::DomainAddress::Rf(_)));
        if !self.is_rf_media_coupler() || !on_rf || !self.device().rf.is_multi_device() {
            return;
        }

        let Some(procedure) = self.procedure.as_mut() else { return };

        let write = control(LoadControl::LdCtrlWriteProp(LdCtrlWriteProp {
            obj_type: Some(RF_MEDIUM),
            occurrence: Some(0),
            prop_id: RF_MULTI_COUPLING,
            start_element: Some(1),
            count: Some(1),
            verify: true,
            inline_data: Some("01".into()),
            ..Default::default()
        }));
        let last_load = procedure.find_last(
            |c| matches!(c.as_record(), Some(LoadControl::LdCtrlLoad(load)) if load.lsm_idx.is_none() && load.obj_type == Some(ROUTER)),
        );

        match last_load {
            Some(mut cursor) => {
                cursor.advance();
                procedure.insert(&mut cursor, write);
            }
            None => {
                // The primary object is named without an occurrence, the
                // secondary as occurrence 1.
                let objects = [None, Some(1)];

                for occurrence in objects {
                    procedure.append(control(LoadControl::LdCtrlUnload(LdCtrlUnload {
                        obj_type: Some(ROUTER),
                        occurrence,
                        ..Default::default()
                    })));
                }

                for occurrence in objects {
                    procedure.append(control(LoadControl::LdCtrlLoad(LdCtrlLoad {
                        obj_type: Some(ROUTER),
                        occurrence,
                        ..Default::default()
                    })));
                }

                procedure.append(write);

                for occurrence in objects {
                    procedure.append(control(LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted {
                        obj_type: Some(ROUTER),
                        occurrence,
                        ..Default::default()
                    })));
                }
            }
        }
    }

    /// Coupler type inferred from the device's position in the topology.
    fn configure_coupling(&mut self) -> Result<(), BuildError> {
        let profile = self.profile();
        let address = u16::from_be_bytes(self.device().individual_address.0);

        // A backbone coupler (x.0.0) routes as a backbone coupler.
        if address & 0x0FFF == 0 {
            self.image.merge(Segment::unmasked(ResourceLocation::property(ROUTER, 0, 61, 0), vec![0x00, 0x04]));
        }

        if address & 0xFF == 0 {
            return Ok(());
        }

        // A segment coupler on a full download first proves it is the product
        // the project places: its manufacturer and, where the application names
        // one, its hardware type.
        let segment_coupler = self.device().topology.segment_coupler.clone();

        if segment_coupler.is_some()
            && self.options.contains(DownloadOptions::FULL_APPLICATION)
            && let Some(procedure) = self.procedure.as_mut()
            && let Some(mut cursor) = procedure.find_first(Control::is_connect)
        {
            cursor.advance();

            // The manufacturer of the application program, as its identifier
            // names it.
            let manufacturer = self.input.device.applications.first().map_or(0, |first| {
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

            let hardware_type = self.input.device.applications.first().and_then(|first| first.hardware_type.clone());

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
            || (self.mask() == 0x0912 && profile.legacy_version() == 0);

        let mut writes = Vec::new();

        if let Some(segment) = segment_coupler {
            self.image.merge(Segment::unmasked(ResourceLocation::property(ROUTER, 0, COUPLER_TYPE, 0), vec![0x02]));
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

            self.image.merge(Segment::unmasked(ResourceLocation::property(ROUTER, 1, ADDRESS_FILTER, 0), filter));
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
            self.image.merge(Segment::unmasked(ResourceLocation::property(ROUTER, 0, COUPLER_TYPE, 0), vec![0x01]));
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

        let Some(procedure) = self.procedure.as_mut() else { return Ok(()) };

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
                let proxy = self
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
}
