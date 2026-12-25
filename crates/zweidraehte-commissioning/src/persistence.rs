//! Record load and unload results in the project journal.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use zweidraehte_download::LoadOutcome;
use zweidraehte_project::{KeyId, KeyKind, KeyMaterialSource, KeyScope, LoadedKeyRecord, ProjectEvent};

use super::session::LockedProjectStore;
use super::{PlannedProjectDevice, ProjectTask, build, credential_commitments};

/// Save the device state established by a load or unload, including progress before
/// a failure. Clear the build digests of affected parts after a failed operation so
/// the next plan treats those parts as changed.
pub(super) fn record_outcome(
    shared: &LockedProjectStore,
    planned: &PlannedProjectDevice,
    outcome: &LoadOutcome,
) -> Result<()> {
    // A restart leaves the device as it was, and so its record: nothing is
    // journaled, not even for a device without a record yet. Neither does
    // a comparison change the device, and what it found is no record of a
    // load: a device that differs today was still loaded as recorded. The
    // same holds for what a device says when asked what it holds, and for
    // its programming mode, which a restart ends.
    if matches!(
        planned.task(),
        ProjectTask::Reset
            | ProjectTask::ProgrammingMode(_)
            | ProjectTask::Compare
            | ProjectTask::CompareAll
            | ProjectTask::Info
            | ProjectTask::Read
    ) {
        // What such a task learned about the device is kept all the same:
        // the width of its association entries, which its offline builds
        // need, is no record of a load. A width the plan only assumed is
        // replaced by the device's even where they agree, so that it no
        // longer shows as assumed.
        if let Some(size) = outcome.state.association_entry_size
            && (planned.assumed_association_entry_size().is_some() || Some(size) != planned.association_entry_size())
        {
            let mut store = shared.lock().map_err(|_| Error::ProjectStorePoisoned)?;
            let device = planned.id().to_string();
            store.record(ProjectEvent::ObserveAssociationEntrySize { device, size })?;
        }

        return Ok(());
    }

    let mut store = shared.lock().map_err(|_| Error::ProjectStorePoisoned)?;
    let mut record = planned.record().cloned().unwrap_or_default();
    outcome.state.update_record(&mut record);
    record.is_imported = false;

    // A first load learns the association row width a System B build needs,
    // so the plan could not digest its parts. Digest them again with what
    // the device reported, as the next status computation will.
    let learned;

    let digests = if record.association_entry_size != planned.digest_entry_size() {
        learned = build::part_digests(planned.device(), record.association_entry_size).unwrap_or_default();

        // The same for the parts that this load leaves as they are: one that
        // was current is that with every width.
        for (part, recorded) in &mut record.loaded_builds {
            if planned.digests().get(part) == Some(&*recorded)
                && let Some(digest) = learned.get(part)
            {
                *recorded = *digest;
            }
        }
        &learned
    } else {
        planned.digests()
    };

    match planned.task() {
        // A failed unload may have unloaded anything it names.
        ProjectTask::Unload(options) => build::record_unload(&mut record, options),
        ProjectTask::Reset
        | ProjectTask::ProgrammingMode(_)
        | ProjectTask::Compare
        | ProjectTask::CompareAll
        | ProjectTask::Info
        | ProjectTask::Read => {
            unreachable!("a task that writes nothing returned before any record was made")
        }
        ProjectTask::Update | ProjectTask::Load(_) => {
            build::record_load(
                &mut record,
                planned.device().individual_address(),
                planned.options(),
                outcome.result.is_ok(),
                digests,
                loaded_credentials(&store, planned, outcome)?,
            );

            if outcome.result.is_ok() {
                // A clock before 1970 is not set, and says nothing.
                let now = SystemTime::now().duration_since(UNIX_EPOCH).ok();
                record.loaded_at = now.and_then(|now| i64::try_from(now.as_secs()).ok());
            }
        }
    }

    // The record names its differential image by the hashes of its files,
    // so the files are in place before the record is journaled. A crash in
    // between leaves the old record naming files that changed, which voids
    // only the old record's shortcut.
    let device = planned.id().to_string();
    let images = outcome.state.image_files();
    let loaded_key = record.loaded_key;

    let event = ProjectEvent::RecordProgrammingState { device: device.clone(), record };

    store.store_device_images(&device, &images)?;
    store.record(event)?;

    forget_replaced_keys(&mut store, &device, loaded_key)
}

/// Forget the keys that were replaced and that no device holds any more, now
/// that `device` was loaded.
///
/// That it holds the project's tool key does not depend on how the rest of the
/// load went. This comes after the record: one that names a tool key nobody has
/// would lock the project out of the device.
fn forget_replaced_keys(
    store: &mut zweidraehte_project::ProjectWriter,
    device: &str,
    loaded_key: LoadedKeyRecord,
) -> Result<()> {
    let mut done = Vec::new();

    for id in store.keys().map(|keys| keys.replaced()).transpose()?.unwrap_or_default() {
        let is_open = match &id.scope {
            KeyScope::Group(_) | KeyScope::IpBackbone => !store.devices_with_other_key(&id)?.is_empty(),
            KeyScope::Device(owner) if owner == device => {
                let current = store.keys().map(|keys| keys.read(&id, None)).transpose()?.flatten();
                let current = current.map(|key| LoadedKeyRecord::Key { fingerprint: key.metadata.fingerprint });

                current != Some(loaded_key)
            }
            // It is up to the load of that device.
            _ => true,
        };

        if !is_open {
            done.push(id);
        }
    }

    if let Some(mut keys) = store.keys_mut() {
        keys.forget_retired(&done)?;
    }

    Ok(())
}

/// Select the credentials to record after a load. Use the planned credentials unless
/// the load installed a replacement device and generated a new tool key in the
/// project.
fn loaded_credentials(
    store: &zweidraehte_project::ProjectWriter,
    planned: &PlannedProjectDevice,
    outcome: &LoadOutcome,
) -> Result<Vec<zweidraehte_project::CredentialCommitment>> {
    let mut credentials = credential_commitments(planned.device().key_material());

    let (Some(left), Some(keys)) = (outcome.state.loaded_key.key(), store.keys()) else { return Ok(credentials) };

    let id = KeyId { scope: KeyScope::Device(planned.id().to_string()), kind: KeyKind::ToolKey };

    let Some(current) = keys.read(&id, None)? else { return Ok(credentials) };

    if current.value.key16_ref().ok() != Some(left) {
        return Ok(credentials);
    }

    if let Some(commitment) = zweidraehte_project::CredentialCommitment::from_metadata(&current.metadata) {
        credentials.retain(|credential| credential.id != id);
        credentials.push(commitment);
        credentials.sort_by(|a, b| a.id.cmp(&b.id));
    }

    Ok(credentials)
}
