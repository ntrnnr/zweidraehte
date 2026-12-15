//! Record load and unload results in the project journal and export project
//! credentials to an ETS keyring.

use crate::error::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use zweidraehte_client::security::{Keyring, KeyringDevice};
use zweidraehte_download::LoadOutcome;
use zweidraehte_ets_files::keyring::{KeyringBackbone, KeyringInterface, KeyringInterfaceType};
use zweidraehte_project::{
    AuthoredProject, DomainAddress, KeyId, KeyKind, KeyMaterialSource, KeyScope, KeyStoreError, MutableProjectState,
    ProjectEvent, SenderIdentity, format_serial,
};

use super::session::LockedProjectStore;
use super::{PlannedProjectDevice, ProjectTask, build, credential_commitments};
use crate::ErrorDetail;

/// Header of an exported ETS keyring.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyringExport {
    pub project_name: String,
    /// The exporting tool and its version.
    pub created_by: String,
    /// Written with whole-second precision. The keyring derives its
    /// encryption IV from this text, so the format is fixed here.
    pub created: time::OffsetDateTime,
}

impl KeyringExport {
    pub fn new(project_name: impl Into<String>, created_by: impl Into<String>, created: time::OffsetDateTime) -> Self {
        Self { project_name: project_name.into(), created_by: created_by.into(), created }
    }
}

/// Build the ETS keyring representation of a project's active security
/// material and forward-only device sequence observations.
///
/// Historical group-key epochs and the commissioning client's own sending
/// counter cannot be represented by the `.knxkeys` schema. The active epoch
/// for every logical net is exported; `client_next` remains authoritative in
/// the project state.
/// The project's own credentials as a keyring held in memory, as
/// [`build_project_keyring`] collects them: what a tool needs to open a
/// secure tunnel or a secured device management connection to one of the
/// project's interfaces without an ETS keyring file.
pub fn project_keyring(store: &zweidraehte_project::ProjectStore) -> Result<Keyring> {
    let uninitialized = || Error::ProjectSetup(super::ProjectSetupRequirement::InitializeProject);
    let keys = store.keys().ok_or_else(uninitialized)?;
    let state = store.state().ok_or_else(uninitialized)?;
    let export = KeyringExport::new("zweidraehte project", "zweidraehte", time::OffsetDateTime::now_utc());

    build_project_keyring(store.authored(), state, keys, export)
}

pub fn build_project_keyring(
    project: &AuthoredProject,
    state: &MutableProjectState,
    keys: &dyn KeyMaterialSource,
    export: KeyringExport,
) -> Result<Keyring> {
    let KeyringExport { project_name, created_by, created } = export;
    let created = created
        .replace_nanosecond(0)
        .expect("zero nanoseconds are always in range")
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|error| {
            Error::KeyringExport(ErrorDetail::new(format!("keyring creation time is not RFC 3339: {error}")))
        })?;

    // A live SIAT read may be newer than the direct observation of its
    // sender. ETS has one sequence value per device, so export the greatest
    // last-valid value learned through any project-state path.
    let mut sender_last_valid = state.sender_floors.clone();
    for (serial, observation) in &state.devices {
        let identity = SenderIdentity::ManagedSerial(serial.clone());
        let direct = observation.outgoing_next.saturating_sub(1);
        sender_last_valid.entry(identity).and_modify(|old| *old = (*old).max(direct)).or_insert(direct);
        for (sender, &last_valid) in &observation.siat_last_valid {
            sender_last_valid
                .entry(sender.clone())
                .and_modify(|old| *old = (*old).max(last_valid))
                .or_insert(last_valid);
        }
    }

    let mut group_keys = BTreeMap::new();
    for net in project.nets.values() {
        let id = KeyId { scope: KeyScope::Group(net.id.to_string()), kind: KeyKind::GroupKey };
        let Some(record) = keys.read(&id, None)? else { continue };
        let address = u16::from_be_bytes(net.address.0);

        let key = record.value.key16().map_err(KeyStoreError::from)?;
        if let Some(previous) = group_keys.insert(address, key)
            && previous != key
        {
            return Err(Error::KeyringExport(ErrorDetail::new(format!(
                "multiple project nets assign different keys to group address {}",
                net.address
            ))));
        }
    }

    let backbone_record = keys.read(&KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey }, None)?;
    let backbone = backbone_record
        .map(|record| {
            let key = record.value.key16().map_err(KeyStoreError::from)?;
            let authored: BTreeSet<_> = project
                .topology_lines()
                .filter_map(|line| {
                    let DomainAddress::Ip(address) = line.domain? else { return None };
                    let multicast_address =
                        Some(format!("{}.{}.{}.{}", address[0], address[1], address[2], address[3]));
                    let latency_ms =
                        line.ip.and_then(|configuration| configuration.multicast_latency_tolerance_ms).map(u32::from);
                    Some((multicast_address, latency_ms))
                })
                .collect();
            let (multicast_address, latency_ms) = match authored.len() {
                0 => (None, None),
                1 => authored.into_iter().next().expect("one authored IP backbone exists"),
                _ => {
                    return Err(Error::KeyringExport(ErrorDetail::new(
                        "the ETS keyring format cannot represent multiple authored KNX/IP backbones",
                    )));
                }
            };
            Ok(KeyringBackbone::new(multicast_address, latency_ms).with_key(key))
        })
        .transpose()?;

    let mut devices = Vec::new();
    let mut interfaces = Vec::new();
    let mut occupied_addresses = BTreeSet::new();
    for device in project.devices.values().filter(|device| device.active) {
        let scope = KeyScope::Device(device.id.to_string());
        let fdsk = keys.read(&KeyId { scope: scope.clone(), kind: KeyKind::Fdsk }, None)?;
        let tool_key = keys.read(&KeyId { scope, kind: KeyKind::ToolKey }, None)?;
        let mut serial = device.serial;
        if let Some(embedded) = fdsk.as_ref().and_then(|record| record.embedded_serial) {
            if serial.is_some_and(|configured| configured != embedded) {
                return Err(Error::KeyringExport(ErrorDetail::new(format!(
                    "device `{}` serial disagrees with its FDSK certificate",
                    device.id
                ))));
            }
            serial = serial.or(Some(embedded));
        }
        let sequence_number = serial
            .as_ref()
            .and_then(|serial| sender_last_valid.get(&SenderIdentity::ManagedSerial(format_serial(serial))))
            .copied()
            .unwrap_or(0);
        let fdsk = fdsk.map(|record| record.value.key16()).transpose().map_err(KeyStoreError::from)?;

        let tool_key = tool_key.map(|record| record.value.key16()).transpose().map_err(KeyStoreError::from)?;

        // A keyring holds the texts of IP Secure credentials, not their
        // keys: those kept only as keys stay out of it.
        let ip_password = |scope: KeyScope, kind: KeyKind| -> Result<Option<String>> {
            let Some(record) = keys.read(&KeyId { scope, kind }, None)? else { return Ok(None) };
            let Some(text) = record.password else { return Ok(None) };

            String::from_utf8(text.as_slice().to_vec()).map(Some).map_err(|_| {
                Error::KeyringExport(ErrorDetail::new(format!(
                    "device `{}` has a password that is not UTF-8",
                    device.id
                )))
            })
        };
        let user_password = |user_id| {
            ip_password(KeyScope::IpUser { interface: device.id.to_string(), user_id }, KeyKind::IpPasswordHash)
        };
        let ip = device.ip.as_ref();
        let authentication = match ip {
            Some(_) => ip_password(KeyScope::IpInterface(device.id.to_string()), KeyKind::DeviceAuthenticationCode)?,
            None => None,
        };
        let management_password = match ip {
            Some(_) => user_password(std::num::NonZeroU8::MIN)?,
            None => None,
        };

        // Each tunnelling address a user is bound to is an interface of the
        // device, which that user's password opens.
        for binding in ip.and_then(|ip| ip.security.as_ref()).map_or(&[][..], |security| &security.tunnelling_users) {
            let address = match binding.address_index {
                0 => Some(device.address),
                index => ip.and_then(|ip| ip.additional_individual_addresses.get(usize::from(index) - 1)).copied(),
            };
            let Some(address) = address else { continue };

            let mut interface = KeyringInterface::new(KeyringInterfaceType::Tunneling, address)
                .with_host(device.address)
                .with_user_id(binding.user_id.get());
            if let Some(password) = user_password(binding.user_id)? {
                interface = interface.with_password(password);
            }
            if let Some(authentication) = authentication.clone() {
                interface = interface.with_authentication(authentication);
            }
            interfaces.push(interface);
        }

        // Plain, unobserved devices with no credentials add no information to
        // a security keyring. Data-Secure devices stay visible even while
        // incompletely provisioned so the export exposes that condition.
        if fdsk.is_none()
            && tool_key.is_none()
            && sequence_number == 0
            && !device.data_secure.is_enabled()
            && authentication.is_none()
            && management_password.is_none()
        {
            continue;
        }

        if !occupied_addresses.insert(device.address) {
            return Err(Error::KeyringExport(ErrorDetail::new(format!(
                "multiple keyring devices use individual address {}",
                device.address
            ))));
        }

        // The store may lack any of a device's credentials; the keyring
        // entry then leaves that element out.
        let mut entry = KeyringDevice::new(device.address).with_sequence_number(sequence_number);
        if let Some(tool_key) = tool_key {
            entry = entry.with_tool_key(tool_key);
        }
        if let Some(fdsk) = fdsk {
            entry = entry.with_fdsk(fdsk);
        }
        if let Some(serial) = serial {
            entry = entry.with_serial(serial);
        }
        if let Some(management_password) = management_password {
            entry = entry.with_management_password(management_password);
        }
        if let Some(authentication) = authentication {
            entry = entry.with_authentication(authentication);
        }
        devices.push(entry);
    }

    // Unmanaged secure senders have no project key slot, but their observed
    // last-valid number is useful to a later import and to SIAT derivation.
    for sender in project.external_senders.values() {
        let identity = SenderIdentity::UnmanagedAddress(sender.address.to_string());

        let sequence_number = sender_last_valid.get(&identity).copied().unwrap_or(0);
        if sequence_number == 0 {
            continue;
        }

        if !occupied_addresses.insert(sender.address) {
            return Err(Error::KeyringExport(ErrorDetail::new(format!(
                "managed and external keyring devices share individual address {}",
                sender.address
            ))));
        }

        devices.push(KeyringDevice::new(sender.address).with_sequence_number(sequence_number));
    }
    devices.sort_by_key(|device| u16::from_be_bytes(device.individual_address.0));

    let mut keyring = Keyring::new(project_name, created_by, created)
        .with_interfaces(interfaces)
        .with_group_keys(group_keys)
        .with_devices(devices);
    keyring.backbone = backbone;
    Ok(keyring)
}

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

    // A first load learns the association row width a System B build needs,
    // so the plan could not digest its parts. Digest them again with what
    // the device reported, as the next status computation will.
    let learned;

    let digests = if record.association_entry_size != planned.association_entry_size() {
        learned = build::part_digests(planned.device(), record.association_entry_size).unwrap_or_default();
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
        | ProjectTask::Info
        | ProjectTask::Read => {
            unreachable!("a task that writes nothing returned before any record was made")
        }
        ProjectTask::Update | ProjectTask::Load(_) => build::record_load(
            &mut record,
            planned.device().individual_address(),
            planned.options(),
            outcome.result.is_ok(),
            digests,
            loaded_credentials(&store, planned, outcome)?,
        ),
    }

    // The record names its differential image by the hashes of its files,
    // so the files are in place before the record is journaled. A crash in
    // between leaves the old record naming files that changed, which voids
    // only the old record's shortcut.
    let device = planned.id().to_string();
    let images = outcome.state.image_files();

    let event = ProjectEvent::RecordProgrammingState { device: device.clone(), record };

    store.store_device_images(&device, &images)?;
    store.record(event).map_err(Error::from)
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
