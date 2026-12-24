//! What each device holds after its last download, as the file has it.
//!
//! ETS marks the parts of a device that it has loaded, and takes the mark away
//! as soon as something is changed that the part is made of. A project has the
//! hash of what was loaded instead, and compares it with what it would load
//! now. Right after an import both say the same: a part that has its mark is
//! one whose build of this moment the device holds.
//!
//! Nobody asked the devices for it. The records say so, until the project loads
//! a device itself.

use std::collections::BTreeMap;
use std::path::Path;

use zweidraehte_commissioning::{ProjectStatusCache, ProjectStatusRequest};
use zweidraehte_ets_files::installation::EtsProgramming;
use zweidraehte_project::{
    DeviceProgrammingRecord, KeyId, KeyKind, KeyMaterialSource, KeyScope, LoadedKeyRecord, ProjectDeviceId,
    ProjectEvent, ProjectStore,
};

use super::Import;
use super::report::ImportNote;
use crate::ets_rest::{CHECKSUMS, EtsRemains, IMAGE, description};
use crate::{Error, Result, error_message};

impl Import<'_> {
    /// Record the loads of the file for the project at `target`, which is
    /// complete otherwise. `remains` gets what a project has no place for.
    pub(super) fn store_programming(
        &mut self,
        target: &Path,
        master_data: Option<&Path>,
        remains: &mut EtsRemains,
    ) -> Result<()> {
        let mut records = self.records(&ProjectStore::open(target)?)?;

        // Without a build of its own a device can only be recognized by what
        // the project says of it.
        let unbuildable: Vec<_> = match complete(target, master_data, &mut records) {
            Ok(reasons) => reasons.into_keys().collect(),
            Err(error) => {
                self.report.notes.push(ImportNote::ProgrammingNotCompared { reason: error_message(&error) });
                records.keys().cloned().collect()
            }
        };

        let mut writer = ProjectStore::open(target)?.into_writer()?;
        for id in &unbuildable {
            let described = description(writer.authored(), id);
            if let Some(device) = remains.devices.get_mut(id.as_str()) {
                device.unbuilt = described;
            }
        }

        writer.begin_mutation()?;
        for (id, placed) in &self.devices {
            let EtsProgramming { checksums, image, .. } = &placed.source.programming;
            let kept = [(CHECKSUMS, checksums), (IMAGE, image)];
            let kept: Vec<_> =
                kept.into_iter().filter_map(|(name, text)| Some((name.to_owned(), text.clone()?))).collect();
            if !kept.is_empty() {
                writer.store_device_images(id.as_str(), &kept)?;
            }
        }
        for (id, record) in records {
            writer.record(ProjectEvent::RecordProgrammingState { device: id.as_str().to_owned(), record })?;
        }

        Ok(())
    }

    /// What the file says of each device that ETS ever loaded, without the
    /// builds. One that it did not has no record here either.
    fn records(&self, store: &ProjectStore) -> Result<BTreeMap<ProjectDeviceId, DeviceProgrammingRecord>> {
        let mut records = BTreeMap::new();

        for (id, placed) in &self.devices {
            let source = placed.source;
            let programming = &source.programming;
            let Some(device) = store.authored().devices.get(id) else { continue };

            let mut record = DeviceProgrammingRecord {
                individual_address_loaded: programming.individual_address,
                medium_config_loaded: programming.medium_configuration,
                application_program_loaded: programming.application_program,
                parameters_loaded: programming.parameters,
                communication_part_loaded: programming.group_communication,
                used_max_apdu: programming.used_max_apdu,
                loaded_at: programming.last_download,
                ..DeviceProgrammingRecord::default()
            };
            if source.loaded_tool_key.is_some() && source.loaded_tool_key == source.tool_key {
                let key = KeyId { scope: KeyScope::Device(id.as_str().to_owned()), kind: KeyKind::ToolKey };
                let stored = store.keys().map(|keys| keys.read(&key, None)).transpose()?.flatten();
                if let Some(stored) = stored {
                    record.loaded_key = LoadedKeyRecord::Key { fingerprint: stored.metadata.fingerprint };
                }
            }
            if record == DeviceProgrammingRecord::default() {
                continue;
            }

            // A mark for the address means the address in the file. The device
            // may have another one here, where two had the same.
            let is_same = device.address.map(|address| address.device()) == source.address;
            record.individual_address_loaded &= is_same;
            record.individual_address =
                device.address.filter(|_| record.individual_address_loaded).map(|address| address.0);
            record.serial_number = device.serial;
            record.is_imported = true;
            records.insert(id.clone(), record);
        }

        Ok(records)
    }
}

/// Add the builds that the marks stand for. They are made from the same inputs
/// as the status of the project, so that they are the same until something is
/// changed. The answer has the devices without one.
fn complete(
    target: &Path,
    master_data: Option<&Path>,
    records: &mut BTreeMap<ProjectDeviceId, DeviceProgrammingRecord>,
) -> Result<BTreeMap<ProjectDeviceId, String>> {
    let mut request = ProjectStatusRequest::new(target);
    request.master_data = master_data;
    let inputs = ProjectStatusCache::default().load(request, || Ok(None), |_, _, _| {}).map_err(Error::from)?;

    inputs.complete_imported_records(records).map_err(Error::from)
}
