//! What each device holds, as ETS marks it.
//!
//! The marks come from the comparison that the status of the project is made
//! with, so an edit since the last download takes them away here as it does in
//! ETS. See [`ets_import`](crate::ets_import) for the other way.

use std::collections::BTreeMap;
use std::path::Path;

use zweidraehte_commissioning::{ProjectStatusCache, ProjectStatusRequest};
use zweidraehte_ets_files::installation::EtsProgramming;
use zweidraehte_project::{DeviceProgrammingStatus, ProjectDevice, ProjectDeviceId};

use super::Export;
use super::report::ExportNote;
use crate::Result;
use crate::ets_rest::{CHECKSUMS, DeviceRemains, IMAGE, description};

pub(super) type Statuses = BTreeMap<ProjectDeviceId, DeviceProgrammingStatus>;

/// Compare every device of the project with its last download. The second map has
/// the reasons of those that cannot be compared.
pub(super) fn statuses(
    project: &Path,
    master_data: Option<&Path>,
) -> Result<(Statuses, BTreeMap<ProjectDeviceId, String>)> {
    let mut request = ProjectStatusRequest::new(project);
    request.master_data = master_data;
    let inputs = ProjectStatusCache::default().load(request, || Ok(None), |_, _, _| {})?;

    let snapshot = inputs.snapshot()?;
    let view = snapshot.view();

    Ok((view.statuses.clone(), view.unbuildable.clone()))
}

impl Export<'_> {
    /// Take what [`statuses`] says. A device that was loaded and cannot be
    /// compared is exported as one that was not, which the report says. One
    /// that was never loaded loses nothing by that.
    pub(super) fn take_statuses(&mut self, statuses: Statuses, unbuildable: BTreeMap<ProjectDeviceId, String>) {
        for (id, reason) in unbuildable {
            let record = self.store.state().and_then(|state| state.programming(id.as_str()));
            let is_loaded = record.is_some_and(|record| {
                // This one goes by the project, see [`Self::programming`].
                let remains = self.remains.devices.get(id.as_str());
                let is_as_in_ets = record.is_imported && remains.is_some_and(|device| device.unbuilt.is_some());

                record.application_program_loaded && !is_as_in_ets
            });
            if is_loaded {
                self.report.notes.push(ExportNote::DeviceNotCompared { device: id, reason });
            }
        }

        self.statuses = statuses;
    }

    pub(super) fn programming(&self, device: &ProjectDevice, remains: &DeviceRemains) -> EtsProgramming {
        let id = device.id.as_str();
        let mut result = EtsProgramming::default();

        // What the device can take stays true whoever loads it.
        result.max_apdu = remains.max_apdu;
        result.max_routing_apdu = remains.max_routing_apdu;
        // The first download of the project itself removes these files.
        result.checksums = self.store.device_image(id, CHECKSUMS);
        result.image = self.store.device_image(id, IMAGE);

        let Some(record) = self.store.state().and_then(|state| state.programming(id)) else { return result };
        result.last_download = record.loaded_at;
        result.used_max_apdu = record.used_max_apdu;

        let recorded = DeviceProgrammingStatus {
            individual_address: record.individual_address_loaded,
            application_program: record.application_program_loaded,
            parameters: record.parameters_loaded,
            group_communication: record.communication_part_loaded,
            medium_configuration: record.medium_config_loaded,
        };
        let status = match &remains.unbuilt {
            // There was no build to compare this one with. It is as it was in
            // ETS while the project says the same of it.
            Some(unbuilt) if record.is_imported => {
                let is_same = description(self.project, &device.id).as_ref() == Some(unbuilt);
                if is_same { recorded } else { DeviceProgrammingStatus::NONE }
            }
            _ => self.statuses.get(&device.id).copied().unwrap_or(DeviceProgrammingStatus::NONE),
        };

        result.individual_address = status.individual_address;
        result.application_program = status.application_program;
        result.parameters = status.parameters;
        result.group_communication = status.group_communication;
        // A device without anything to load for its medium always has that part
        // up to date, and ETS marks it with the first download.
        result.medium_configuration = status.medium_configuration && recorded.medium_configuration;

        result
    }
}
