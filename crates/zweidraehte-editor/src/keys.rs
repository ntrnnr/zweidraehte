//! The project's keys as an operator enters them.

use std::collections::BTreeMap;

use zweidraehte_project::{
    KeyEpoch, KeyId, KeyKind, KeyMaterialSource, KeyMetadata, KeyOrigin, KeyScope, NetId, ProjectDeviceId,
    ProjectStore, parse_fdsk,
};

use crate::project::ProjectEditor;
use crate::{Error, Result};

/// A key that can be entered. It names the destination only: the secret
/// goes from the front end's input straight into the key store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditableKey {
    DeviceFdsk(ProjectDeviceId),
    DeviceToolKey(ProjectDeviceId),
    /// A device's access key; `None` is the key every device without its
    /// own shares.
    AccessKey(Option<ProjectDeviceId>),
    GroupKey {
        net: NetId,
        epoch: KeyEpoch,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEditorEntry {
    pub target: EditableKey,
    pub label: String,
    pub status: String,
}

/// Every key that can be entered for the project in `store`.
pub fn key_entries(store: &ProjectStore) -> Result<Vec<KeyEditorEntry>> {
    let keys = store.keys().ok_or(Error::KeysNotInitialized)?;
    let metadata = keys.list()?;

    let mut by_id = BTreeMap::new();
    for key in metadata {
        by_id.insert((key.id.clone(), key.epoch), key);
    }

    let mut entries = Vec::new();
    let project_access_key = KeyId { scope: KeyScope::Project, kind: KeyKind::AccessKey };
    entries.push(KeyEditorEntry {
        target: EditableKey::AccessKey(None),
        label: "project access key".into(),
        status: masked_status(by_id.get(&(project_access_key, None))),
    });

    for device in store.authored().devices.keys() {
        for (kind, suffix) in
            [(KeyKind::Fdsk, "FDSK"), (KeyKind::ToolKey, "tool key"), (KeyKind::AccessKey, "access key")]
        {
            let id = KeyId { scope: KeyScope::Device(device.to_string()), kind };
            let key = by_id.get(&(id, None));
            entries.push(KeyEditorEntry {
                target: match kind {
                    KeyKind::Fdsk => EditableKey::DeviceFdsk(device.clone()),
                    KeyKind::ToolKey => EditableKey::DeviceToolKey(device.clone()),
                    _ => EditableKey::AccessKey(Some(device.clone())),
                },
                label: format!("device {device} {suffix}"),
                status: masked_status(key),
            });
        }
    }

    for net in store.authored().nets.keys() {
        let id = KeyId { scope: KeyScope::Group(net.to_string()), kind: KeyKind::GroupKey };
        let active = keys.read(&id, None)?;
        let epoch = active.as_ref().and_then(|record| record.metadata.epoch).unwrap_or(KeyEpoch(1));
        entries.push(KeyEditorEntry {
            target: EditableKey::GroupKey { net: net.clone(), epoch },
            label: format!("net {net} group key epoch {}", epoch.0),
            status: active.as_ref().map_or_else(|| "unset".into(), |record| masked_record(&record.metadata)),
        });
    }

    Ok(entries)
}

fn masked_status(metadata: Option<&KeyMetadata>) -> String {
    metadata.map_or_else(|| "unset".into(), masked_record)
}

fn masked_record(metadata: &KeyMetadata) -> String {
    format!(
        "set ({}…, {:?})",
        metadata.fingerprint[..4].iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        metadata.origin
    )
}

impl ProjectEditor {
    /// The keys of the saved project. A device or net that is not saved
    /// yet has none.
    pub fn key_entries(&self) -> Result<Vec<KeyEditorEntry>> {
        key_entries(&ProjectStore::open(self.path())?)
    }

    /// Store a key the operator entered. Keys are not part of the
    /// project's source, so there is nothing to save or undo.
    pub fn persist_key(&mut self, target: &EditableKey, input: &str) -> Result<()> {
        self.invalidate_status();

        let mut writer = ProjectStore::open(self.path())?.into_writer()?;
        writer.check_authored(self.saved_source())?;

        let configured = match target {
            EditableKey::DeviceFdsk(device) => writer.authored().devices.get(device).and_then(|device| device.serial),
            _ => None,
        };
        let mut keys = writer.keys_mut().ok_or(Error::KeysNotInitialized)?;

        match target {
            EditableKey::DeviceFdsk(device) => {
                let decoded = parse_fdsk(input)?;

                if let (Some(configured), Some(embedded)) = (configured, decoded.serial)
                    && configured != embedded
                {
                    return Err(Error::SerialMismatch { embedded, configured });
                }

                let origin = if decoded.serial.is_some() { KeyOrigin::DeviceLabel } else { KeyOrigin::Manual };

                keys.put_device_fdsk(device.as_str(), input, origin)?;
            }
            EditableKey::DeviceToolKey(device) => {
                keys.put_device_tool_key(device.as_str(), input, KeyOrigin::Manual)?;
            }
            EditableKey::AccessKey(device) => {
                keys.put_access_key(device.as_ref().map(ProjectDeviceId::as_str), input, KeyOrigin::Manual)?;
            }
            EditableKey::GroupKey { net, epoch } => {
                keys.put_group_key(net.as_str(), *epoch, input, KeyOrigin::Manual, true)?;
            }
        }

        Ok(())
    }
}
