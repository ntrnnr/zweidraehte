//! Offline build digests used to decide which parts of a device need programming.
//!
//! The project builds the application, parameters, group communication, and medium
//! configuration separately. It compares each digest with the digest recorded the
//! last time that part was loaded.
//!
//! A full application build includes parameters and group communication. If either
//! changes along with the application digest, the planner treats that change as a
//! possible partial download. Before writing, the load task verifies the installed
//! program and falls back to a full download if necessary.

use std::collections::BTreeMap;
use std::sync::Arc;

use zweidraehte_download::build::{placed_tables, transfers};
use zweidraehte_download::interp::{PropertyTypes, RehearsalConditions, rehearse};
use zweidraehte_download::profile::DeviceAccess;
use zweidraehte_download::provider::Device;
use zweidraehte_download::{Build, BuildInput, DeviceProfile, DownloadOptions, OnlineFacts};
use zweidraehte_project::{
    CredentialCommitment, DeviceProgrammingRecord, DeviceProgrammingStatus, KeyKind, LoadedPart, MutableProjectState,
};
use zweidraehte_proto::address::IndividualAddress;

use super::{DeviceBuilds, DownloadBuild, DownloadBuildError, PlannedDownload, PlannedProjectDevice};
use crate::MaterializedDevice;

/// Each part a download loads on its own, and the options of its build.
pub(crate) const PARTS: [(LoadedPart, DownloadOptions); 4] = [
    (LoadedPart::Application, DownloadOptions::APPLICATION),
    (LoadedPart::Parameters, DownloadOptions::PARAMETERS),
    (LoadedPart::GroupCommunication, DownloadOptions::GROUP_COMMUNICATION),
    (LoadedPart::MediumConfiguration, DownloadOptions::MEDIUM_CONFIGURATION),
];

/// Default association-table row width for an offline build when neither a device
/// observation nor a user selection is available. The builder and readback use the
/// same narrow format.
pub(crate) const ASSUMED_ASSOCIATION_ENTRY_SIZE: u8 = 2;

/// Whether `device`'s association table rows may be two or four octets
/// wide, which only the device says (the type of its `PID_TABLE`). A device
/// whose profile cannot be made has nothing to assume.
pub(crate) fn entry_width_varies(device: &MaterializedDevice) -> bool {
    let product = device.product();

    let Some(master_data) = product.master_data() else { return false };
    let Ok(provider) = device.provider_device() else { return false };

    zweidraehte_download::build::device_profile(master_data, product.mask_version_id(), &provider)
        .is_ok_and(|profile| profile.may_have_4_byte_association_entries())
}

/// Build the parts of `device` selected by `options` without accessing the bus.
///
/// For System B association rows, prefer the width observed during the last load or
/// comparison, then the user selection
/// ([`MutableProjectState::association_entry_size`]). If neither is available, use
/// [`ASSUMED_ASSOCIATION_ENTRY_SIZE`].
pub(crate) fn build(
    device: &MaterializedDevice,
    association_entry_size: Option<u8>,
    options: DownloadOptions,
) -> Result<DownloadBuild, DownloadBuildError> {
    BuildBase::new(device, device.provider_device()?)?.download(association_entry_size, options)
}

/// Build every part of `planned` on its own, and rehearse its load. A part
/// that has nothing to load is left out.
pub(crate) fn device_builds(
    planned: &PlannedProjectDevice,
    association_entry_size: Option<u8>,
) -> Result<DeviceBuilds, DownloadBuildError> {
    let device = planned.device();
    let base = BuildBase::new(device, device.provider_device()?)?;

    let master_data = device.product().master_data().ok_or(DownloadBuildError::MissingMasterData)?;
    let property_types = Arc::new(PropertyTypes::from_master_data(master_data));
    let conditions = RehearsalConditions {
        secure: planned.data_secure_enabled(),
        has_access_key: planned.has_access_key(),
        max_apdu: planned.record().and_then(|record| record.used_max_apdu),
    };

    let rehearsed = |download: DownloadBuild| PlannedDownload {
        rehearsal: rehearse(&base.provider, &download.build, &base.profile, property_types.clone(), conditions),
        download,
    };
    let parts = PARTS
        .into_iter()
        .map(|(part, options)| (part, base.download(association_entry_size, options)))
        .filter(|(_, download)| download.as_ref().map_or(true, |download| loads(&download.build)))
        .map(|(part, download)| (part, download.map(rehearsed)))
        .collect();

    Ok(DeviceBuilds { parameters: device.product().parameters().to_vec(), parts })
}

/// Whether a build writes or runs anything.
fn loads(build: &Build) -> bool {
    build.image.as_ref().is_some_and(|image| !image.is_empty())
        || build.procedure.as_ref().is_some_and(|procedure| !procedure.controls().is_empty())
}

/// What every build of one device starts from: the engine's view of the
/// device and the profile of its mask. Only the options differ between the
/// builds made from it, so it is resolved once.
struct BuildBase {
    provider: Device,
    mask_id: String,
    profile: DeviceProfile,
}

impl BuildBase {
    /// Resolve the profile of `provider`, the engine's view of `device`, as given.
    fn new(device: &MaterializedDevice, provider: Device) -> Result<Self, DownloadBuildError> {
        let product = device.product();
        let master_data = product.master_data().ok_or(DownloadBuildError::MissingMasterData)?;
        let mask_id = product.mask_version_id().to_owned();
        let profile = zweidraehte_download::build::device_profile(master_data, &mask_id, &provider)?;

        Ok(Self { provider, mask_id, profile })
    }

    fn input<'a>(&'a self, online: &'a OnlineFacts, options: DownloadOptions) -> BuildInput<'a> {
        BuildInput { device: &self.provider, profile: &self.profile, options, access: DeviceAccess::Remote, online }
    }

    /// Build the parts `options` select.
    fn build(&self, association_entry_size: Option<u8>, options: DownloadOptions) -> Result<Build, DownloadBuildError> {
        let online = OnlineFacts { association_entry_size, ..Default::default() };

        Ok(zweidraehte_download::build(&self.input(&online, options))?)
    }

    /// The same, with what says how the result is laid out.
    fn download(
        &self,
        association_entry_size: Option<u8>,
        options: DownloadOptions,
    ) -> Result<DownloadBuild, DownloadBuildError> {
        let online = OnlineFacts { association_entry_size, ..Default::default() };
        let input = self.input(&online, options);
        let build = zweidraehte_download::build(&input)?;

        Ok(DownloadBuild {
            device: self.provider.clone(),
            mask_id: self.mask_id.clone(),
            tables: placed_tables(&input, &build),
            transfers: transfers(&build, &self.profile),
            build,
        })
    }
}

/// The digest of each part that has anything to load. A part whose build
/// neither writes nor runs anything (a medium configuration on a device
/// without one) is left out and always current.
pub(crate) fn part_digests(
    device: &MaterializedDevice,
    association_entry_size: Option<u8>,
) -> Result<BTreeMap<LoadedPart, [u8; 32]>, DownloadBuildError> {
    // The security individual address table holds, beside each secured
    // peer, the last sequence number the device took from it. That number
    // moves on whenever the peer sends, so it is no part of what was
    // configured: the digest is taken with every one of them at zero. A
    // load still writes the numbers the project last observed.
    let mut provider = device.provider_device()?;

    if let Some(security) = provider.keys.application_security_mut() {
        let peers = security.siat().iter().map(|(address, _)| (*address, 0)).collect();
        security.replace_siat(peers);
    }

    let base = BuildBase::new(device, provider)?;

    let mut digests = BTreeMap::new();
    for (part, options) in PARTS {
        let built = base.build(association_entry_size, options)?;

        if loads(&built) {
            digests.insert(part, built.digest());
        }
    }

    Ok(digests)
}

/// Which parts of a device at `address` are current, from its record and
/// the project's part digests. A device the project marked inconsistent,
/// or one without a record, has nothing current.
pub(crate) fn status(
    id: &str,
    state: Option<&MutableProjectState>,
    address: IndividualAddress,
    digests: &BTreeMap<LoadedPart, [u8; 32]>,
) -> DeviceProgrammingStatus {
    let Some(state) = state else { return DeviceProgrammingStatus::NONE };

    if state.inconsistent_devices.iter().any(|inconsistent| inconsistent == id) {
        return DeviceProgrammingStatus::NONE;
    }

    let Some(record) = state.programming(id) else { return DeviceProgrammingStatus::NONE };

    let same = |part| record.loaded_builds.get(&part) == digests.get(&part);
    let parameters = record.parameters_loaded && same(LoadedPart::Parameters);
    let group_communication = record.communication_part_loaded && same(LoadedPart::GroupCommunication);

    DeviceProgrammingStatus {
        individual_address: record.individual_address_loaded && record.individual_address == Some(address.0),
        application_program: record.application_program_loaded
            && record.loaded_builds.contains_key(&LoadedPart::Application)
            && (same(LoadedPart::Application) || !parameters || !group_communication),
        parameters,
        group_communication,
        medium_configuration: !digests.contains_key(&LoadedPart::MediumConfiguration)
            || (record.medium_config_loaded && same(LoadedPart::MediumConfiguration)),
    }
}

/// The status of a device whose parts cannot be built, so that only its
/// address can be compared.
pub(crate) fn unbuildable_status(
    id: &str,
    state: Option<&MutableProjectState>,
    address: IndividualAddress,
) -> DeviceProgrammingStatus {
    let individual_address = status(id, state, address, &BTreeMap::new()).individual_address;

    DeviceProgrammingStatus { individual_address, ..DeviceProgrammingStatus::NONE }
}

/// Select a full application download when the installed program is out of date.
/// Otherwise select the parameter and group-communication parts whose status has
/// changed.
pub(crate) fn update_options(status: DeviceProgrammingStatus) -> DownloadOptions {
    let mut options = DownloadOptions::NONE;

    if !status.individual_address {
        options |= DownloadOptions::INDIVIDUAL_ADDRESS;
    }

    if !status.application_program {
        options |= DownloadOptions::APPLICATION;
    } else {
        if !status.parameters {
            options |= DownloadOptions::PARAMETERS;
        }

        if !status.group_communication {
            options |= DownloadOptions::GROUP_COMMUNICATION;
        }
    }

    if !status.medium_configuration {
        options |= DownloadOptions::MEDIUM_CONFIGURATION;
    }

    options
}

/// The parts a download with `options` loads.
fn loaded_parts(options: DownloadOptions) -> Vec<LoadedPart> {
    let mut parts = Vec::new();

    if options.contains(DownloadOptions::FULL_APPLICATION) {
        parts.extend([LoadedPart::Application, LoadedPart::Parameters, LoadedPart::GroupCommunication]);
    } else {
        if options.contains(DownloadOptions::PARAMETERS) {
            parts.push(LoadedPart::Parameters);
        }

        if options.contains(DownloadOptions::GROUP_COMMUNICATION) {
            parts.push(LoadedPart::GroupCommunication);
        }
    }

    if options.intersects(DownloadOptions::MEDIUM_CONFIGURATION) {
        parts.push(LoadedPart::MediumConfiguration);
    }

    parts
}

/// Update `record` after a load with `options` of a device at `address`.
///
/// A completed load takes the current digests of the parts it loaded; a
/// partial one that leaves parameters and group communication current also
/// makes the whole application current. A failed load forgets the digests
/// of every part it touched, since the device may hold anything there now.
/// It also keeps the group keys, or the backbone key, that it carried for such
/// a part, since the device may hold them already. Where the device had another
/// key in the same place, that one stays on record: until a load completes, it
/// may have either, and is not done with the change.
pub(crate) fn record_load(
    record: &mut DeviceProgrammingRecord,
    address: IndividualAddress,
    options: DownloadOptions,
    completed: bool,
    digests: &BTreeMap<LoadedPart, [u8; 32]>,
    credentials: Vec<CredentialCommitment>,
) {
    record.individual_address = record.individual_address_loaded.then_some(address.0);

    for part in loaded_parts(options) {
        match digests.get(&part).filter(|_| completed) {
            Some(digest) => record.loaded_builds.insert(part, *digest),
            None => record.loaded_builds.remove(&part),
        };
    }

    if completed && options.intersects(DownloadOptions::APPLICATION) {
        let current = |part| record.loaded_builds.get(&part) == digests.get(&part);

        if current(LoadedPart::Parameters)
            && current(LoadedPart::GroupCommunication)
            && let Some(application) = digests.get(&LoadedPart::Application)
        {
            record.loaded_builds.insert(LoadedPart::Application, *application);
        }
    }

    // A part that was not loaded leaves its keys in the device as they are,
    // which need not be those of the project any more.
    let parts = loaded_parts(options);
    let is_written = |credential: &CredentialCommitment| match part_of(credential.id.kind) {
        Some(part) => parts.contains(&part),
        None => completed && options.intersects(DownloadOptions::APPLICATION),
    };
    let written = credentials.into_iter().filter(is_written);

    if completed {
        let left = record.loaded_credentials.drain(..).filter(|old| !is_written(old)).collect::<Vec<_>>();
        record.loaded_credentials = written.chain(left).collect();
    } else {
        for exposed in written {
            if record.loaded_credentials.iter().all(|old| old.id != exposed.id) {
                record.loaded_credentials.push(exposed);
            }
        }
    }

    // Commitments stay ordered by key, as every record keeps them.
    record.loaded_credentials.sort_by(|a, b| a.id.cmp(&b.id));
}

/// The part of a load that writes the keys of `kind`. The other keys belong to
/// the device and not to what is loaded into it.
fn part_of(kind: KeyKind) -> Option<LoadedPart> {
    match kind {
        KeyKind::GroupKey => Some(LoadedPart::GroupCommunication),
        KeyKind::BackboneKey | KeyKind::DeviceAuthenticationCode | KeyKind::IpPasswordHash => {
            Some(LoadedPart::MediumConfiguration)
        }
        KeyKind::Fdsk | KeyKind::ToolKey | KeyKind::AccessKey | KeyKind::TunnellingKey => None,
    }
}

/// Complete `record`, which says what another tool loaded into a device at
/// `address`, with the builds that this makes current.
///
/// The other tool keeps a part marked as loaded for as long as its project has
/// what the device holds. So the digest of such a part is the one that a load
/// would have recorded. It is of the build as this project makes it: that the
/// device holds those very bytes is what the other tool says, and not something
/// anybody has compared.
pub(crate) fn record_import(
    record: &mut DeviceProgrammingRecord,
    address: IndividualAddress,
    digests: &BTreeMap<LoadedPart, [u8; 32]>,
    credentials: Vec<CredentialCommitment>,
) {
    record.is_imported = true;
    record.individual_address = record.individual_address_loaded.then_some(address.0);

    let is_whole = record.parameters_loaded && record.communication_part_loaded;
    for (part, is_loaded) in [
        (LoadedPart::Application, record.application_program_loaded),
        (LoadedPart::Parameters, record.parameters_loaded),
        (LoadedPart::GroupCommunication, record.communication_part_loaded),
        (LoadedPart::MediumConfiguration, record.medium_config_loaded),
    ] {
        let Some(digest) = digests.get(&part).filter(|_| is_loaded) else { continue };
        let is_known = part != LoadedPart::Application || is_whole;

        record.loaded_builds.insert(part, if is_known { *digest } else { DeviceProgrammingRecord::UNKNOWN_BUILD });
    }

    // Without the last load of a part the device may still have older keys in
    // it, which nobody knows here.
    let is_known = |credential: &CredentialCommitment| match part_of(credential.id.kind) {
        Some(LoadedPart::MediumConfiguration) => record.medium_config_loaded,
        _ => record.communication_part_loaded,
    };
    record.loaded_credentials = credentials.into_iter().filter(is_known).collect();
}

/// Update `record` after an unload with `options`: the unloaded parts are
/// no longer loaded with any build.
pub(crate) fn record_unload(record: &mut DeviceProgrammingRecord, options: DownloadOptions) {
    if options.intersects(DownloadOptions::APPLICATION) {
        for part in [LoadedPart::Application, LoadedPart::Parameters, LoadedPart::GroupCommunication] {
            record.loaded_builds.remove(&part);
        }

        record.loaded_credentials.retain(|old| part_of(old.id.kind) == Some(LoadedPart::MediumConfiguration));
    }

    if options.intersects(DownloadOptions::NETWORK_CONFIGURATION) {
        record.loaded_builds.remove(&LoadedPart::MediumConfiguration);
        record.loaded_credentials.retain(|old| part_of(old.id.kind) != Some(LoadedPart::MediumConfiguration));
        record.individual_address = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: IndividualAddress = IndividualAddress::new(1, 1, 10);

    fn digests(application: u8, parameters: u8, group: u8) -> BTreeMap<LoadedPart, [u8; 32]> {
        BTreeMap::from([
            (LoadedPart::Application, [application; 32]),
            (LoadedPart::Parameters, [parameters; 32]),
            (LoadedPart::GroupCommunication, [group; 32]),
        ])
    }

    fn state(record: DeviceProgrammingRecord) -> MutableProjectState {
        let mut state = MutableProjectState::new("status".into());
        state.programming.insert("relay".into(), record);

        state
    }

    fn loaded() -> DeviceProgrammingRecord {
        let mut record = DeviceProgrammingRecord {
            individual_address_loaded: true,
            application_program_loaded: true,
            parameters_loaded: true,
            communication_part_loaded: true,
            ..Default::default()
        };
        record_load(&mut record, ADDRESS, DownloadOptions::APPLICATION, true, &digests(1, 2, 3), Vec::new());

        record
    }

    #[test]
    fn a_fully_loaded_device_is_current_until_a_part_changes() {
        let state = state(loaded());
        let status = |digests| status("relay", Some(&state), ADDRESS, &digests);
        assert_eq!(status(digests(1, 2, 3)), DeviceProgrammingStatus::ALL);
        assert_eq!(update_options(status(digests(1, 2, 3))), DownloadOptions::NONE);

        // Changed parameters change the full build too; the program stays.
        let changed = status(digests(9, 8, 3));
        assert!(changed.application_program && !changed.parameters && changed.group_communication);
        assert_eq!(update_options(changed), DownloadOptions::PARAMETERS);

        // A change no part explains needs the whole application.
        assert_eq!(update_options(status(digests(9, 2, 3))), DownloadOptions::APPLICATION);

        // Another address needs the address too.
        let moved = super::status("relay", Some(&state), IndividualAddress::new(1, 1, 11), &digests(1, 2, 3));
        assert_eq!(update_options(moved), DownloadOptions::INDIVIDUAL_ADDRESS);
    }

    #[test]
    fn a_partial_load_makes_the_application_current_again_and_a_failed_one_forgets_its_parts() {
        let mut record = loaded();
        record_load(&mut record, ADDRESS, DownloadOptions::PARAMETERS, true, &digests(9, 8, 3), Vec::new());

        assert_eq!(
            status("relay", Some(&state(record.clone())), ADDRESS, &digests(9, 8, 3)),
            DeviceProgrammingStatus::ALL
        );

        record_load(&mut record, ADDRESS, DownloadOptions::GROUP_COMMUNICATION, false, &digests(7, 8, 6), Vec::new());

        assert!(!record.loaded_builds.contains_key(&LoadedPart::GroupCommunication));
        assert!(record.loaded_builds.contains_key(&LoadedPart::Parameters));
    }

    #[test]
    fn a_failed_load_keeps_the_group_keys_it_may_have_written() {
        use zweidraehte_project::{KeyId, KeyScope};

        let commitment = |kind, scope: KeyScope, value| CredentialCommitment {
            id: KeyId { kind, scope },
            epoch: None,
            commitment: [value; 32],
        };
        let light = commitment(KeyKind::GroupKey, KeyScope::Group("light".into()), 1);
        let blind = commitment(KeyKind::GroupKey, KeyScope::Group("blind".into()), 2);
        let tool = commitment(KeyKind::ToolKey, KeyScope::Device("relay".into()), 3);
        let mut record = loaded();
        let old_light = commitment(KeyKind::GroupKey, KeyScope::Group("light".into()), 9);
        record.loaded_credentials = vec![old_light.clone()];

        // Parameters alone write no group keys.
        let carried = vec![light.clone(), blind.clone(), tool.clone()];
        record_load(&mut record, ADDRESS, DownloadOptions::PARAMETERS, false, &digests(1, 1, 1), carried.clone());

        assert_eq!(record.loaded_credentials[0].commitment, [9; 32]);

        // Not even when they are loaded to the end.
        let carried_again = carried.clone();
        record_load(&mut record, ADDRESS, DownloadOptions::PARAMETERS, true, &digests(1, 1, 1), carried_again);
        let mut left = record.loaded_credentials.clone();
        left.retain(|credential| credential.id.kind == KeyKind::GroupKey);
        assert_eq!(left, std::slice::from_ref(&old_light));
        assert!(record.loaded_credentials.contains(&tool));

        let again = carried.clone();
        record_load(&mut record, ADDRESS, DownloadOptions::GROUP_COMMUNICATION, false, &digests(1, 1, 1), again);
        let mut left = record.loaded_credentials.clone();
        left.retain(|credential| credential.id.kind == KeyKind::GroupKey);
        assert_eq!(left, [blind, old_light], "it may still have the old one");

        record_load(&mut record, ADDRESS, DownloadOptions::GROUP_COMMUNICATION, true, &digests(1, 1, 1), carried);
        assert!(record.loaded_credentials.contains(&light), "now it has the new one");
    }

    #[test]
    fn a_backbone_key_is_on_record_with_the_load_that_writes_it() {
        use zweidraehte_project::{KeyId, KeyScope};

        let key = |value| CredentialCommitment {
            id: KeyId { kind: KeyKind::BackboneKey, scope: KeyScope::IpBackbone },
            epoch: None,
            commitment: [value; 32],
        };
        let mut record = loaded();
        let mut load = |options, completed, value| {
            record_load(&mut record, ADDRESS, options, completed, &digests(1, 2, 3), vec![key(value)]);
            record.loaded_credentials.clone()
        };

        assert_eq!(load(DownloadOptions::MEDIUM_CONFIGURATION, true, 1), [key(1)]);
        assert_eq!(load(DownloadOptions::GROUP_COMMUNICATION, true, 2), [key(1)], "that part has no such key");
        assert_eq!(load(DownloadOptions::MEDIUM_CONFIGURATION, false, 2), [key(1)], "it may still have the old one");
        assert_eq!(load(DownloadOptions::APPLICATION, true, 2), [key(2)]);

        // An unloaded application leaves the settings of the network.
        record_unload(&mut record, DownloadOptions::APPLICATION);
        assert_eq!(record.loaded_credentials, [key(2)]);
        record_unload(&mut record, DownloadOptions::NETWORK_CONFIGURATION);
        assert_eq!(record.loaded_credentials, []);
    }

    #[test]
    fn what_another_tool_marked_as_loaded_is_current_until_it_changes() {
        let marked = DeviceProgrammingRecord {
            individual_address_loaded: true,
            application_program_loaded: true,
            parameters_loaded: true,
            communication_part_loaded: true,
            ..Default::default()
        };
        let import = |mut record: DeviceProgrammingRecord| {
            record_import(&mut record, ADDRESS, &digests(1, 2, 3), Vec::new());
            state(record)
        };

        let whole = import(marked.clone());
        assert_eq!(status("relay", Some(&whole), ADDRESS, &digests(1, 2, 3)), DeviceProgrammingStatus::ALL);
        assert_eq!(
            update_options(status("relay", Some(&whole), ADDRESS, &digests(9, 8, 3))),
            DownloadOptions::PARAMETERS
        );

        // The parameters were changed before the import. The program is there
        // all the same, and only they are to be loaded.
        let partly = import(DeviceProgrammingRecord { parameters_loaded: false, ..marked.clone() });
        assert_eq!(
            update_options(status("relay", Some(&partly), ADDRESS, &digests(1, 2, 3))),
            DownloadOptions::PARAMETERS
        );

        let mut record = partly.programming["relay"].clone();
        record.parameters_loaded = true;
        record_load(&mut record, ADDRESS, DownloadOptions::PARAMETERS, true, &digests(1, 2, 3), Vec::new());
        assert_eq!(status("relay", Some(&state(record)), ADDRESS, &digests(1, 2, 3)), DeviceProgrammingStatus::ALL);

        // Without its program there is nothing for the other parts to be in.
        let empty = import(DeviceProgrammingRecord { application_program_loaded: false, ..marked });
        assert_eq!(
            update_options(status("relay", Some(&empty), ADDRESS, &digests(1, 2, 3))),
            DownloadOptions::APPLICATION
        );
    }

    #[test]
    fn an_unloaded_device_holds_no_build() {
        let mut record = loaded();
        record_unload(&mut record, DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION);

        assert!(record.loaded_builds.is_empty());
        assert_eq!(record.individual_address, None);
    }
}
