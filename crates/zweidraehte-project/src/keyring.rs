//! A project's credentials as an ETS keyring.
//!
//! The keyring is the form every tool already reads credentials in: a
//! commissioning frontend exports it as a `.knxkeys` file, and a bus tool
//! takes the passwords of a secure tunnel and the keys of Data Secure
//! devices from it. Building it here, next to the key store, lets a tool
//! that knows only a project file use those credentials without depending
//! on the commissioning crate.

use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_ets_files::keyring::{Keyring, KeyringBackbone, KeyringDevice, KeyringInterface, KeyringInterfaceType};

use crate::{
    AuthoredProject, DomainAddress, KeyId, KeyKind, KeyMaterialSource, KeyScope, KeyStoreError, MutableProjectState,
    ProjectStore, SenderIdentity, format_serial,
};

/// A project whose credentials do not form an ETS keyring.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectKeyringError {
    /// The project has no key store or no state yet: it was never
    /// initialised, so it holds no credentials to export.
    #[error("the project has no keys or state; initialise it first")]
    Uninitialized,

    /// A key could not be read from the key store.
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),

    /// The project holds something the `.knxkeys` format cannot express.
    #[error("cannot export the keyring: {0}")]
    Unrepresentable(String),
}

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

/// The project's own credentials as a keyring held in memory, as
/// [`build_project_keyring`] collects them: what a tool needs to open a
/// secure tunnel or a secured device management connection to one of the
/// project's interfaces, or a secure connection to one of its devices,
/// without an ETS keyring file.
pub fn project_keyring(store: &ProjectStore) -> Result<Keyring, ProjectKeyringError> {
    let keys = store.keys().ok_or(ProjectKeyringError::Uninitialized)?;
    let state = store.state().ok_or(ProjectKeyringError::Uninitialized)?;
    let export = KeyringExport::new("zweidraehte project", "zweidraehte", time::OffsetDateTime::now_utc());

    build_project_keyring(store.authored(), state, keys, export)
}

/// Build the ETS keyring representation of a project's active security
/// material and forward-only device sequence observations.
///
/// Historical group-key epochs and the commissioning client's own sending
/// counter cannot be represented by the `.knxkeys` schema. The active epoch
/// for every logical net is exported; `client_next` remains authoritative in
/// the project state.
pub fn build_project_keyring(
    project: &AuthoredProject,
    state: &MutableProjectState,
    keys: &dyn KeyMaterialSource,
    export: KeyringExport,
) -> Result<Keyring, ProjectKeyringError> {
    let KeyringExport { project_name, created_by, created } = export;
    let created = created
        .replace_nanosecond(0)
        .expect("zero nanoseconds are always in range")
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|error| {
            ProjectKeyringError::Unrepresentable(format!("keyring creation time is not RFC 3339: {error}"))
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
            return Err(ProjectKeyringError::Unrepresentable(format!(
                "multiple project nets assign different keys to group address {}",
                net.address
            )));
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
                    return Err(ProjectKeyringError::Unrepresentable(
                        "the ETS keyring format cannot represent multiple authored KNX/IP backbones".into(),
                    ));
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
                return Err(ProjectKeyringError::Unrepresentable(format!(
                    "device `{}` serial disagrees with its FDSK certificate",
                    device.id
                )));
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
        let ip_password = |scope: KeyScope, kind: KeyKind| -> Result<Option<String>, ProjectKeyringError> {
            let Some(record) = keys.read(&KeyId { scope, kind }, None)? else { return Ok(None) };
            let Some(text) = record.password else { return Ok(None) };

            String::from_utf8(text.as_slice().to_vec()).map(Some).map_err(|_| {
                ProjectKeyringError::Unrepresentable(format!("device `{}` has a password that is not UTF-8", device.id))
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
            return Err(ProjectKeyringError::Unrepresentable(format!(
                "multiple keyring devices use individual address {}",
                device.address
            )));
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
            return Err(ProjectKeyringError::Unrepresentable(format!(
                "managed and external keyring devices share individual address {}",
                sender.address
            )));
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
