//! The project's keys as an operator enters them.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;

use zweidraehte_project::{
    IpServiceSecurity, KeyEpoch, KeyId, KeyKind, KeyMaterialSource, KeyMetadata, KeyOrigin, KeyScope, KeyStoreError,
    NetId, ProjectDevice, ProjectDeviceId, ProjectKeys, ProjectStore, SpelledCredential, parse_access_key, parse_fdsk,
    parse_key16, parse_password,
};

use crate::project::ProjectEditor;
use crate::{Error, Result};

/// A key that can be entered. It names the destination only: the secret
/// goes from the front end's input straight into the key store.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EditableKey {
    DeviceFdsk(ProjectDeviceId),
    /// The certificate for a serial number, whichever device that is.
    Certificate([u8; 6]),
    DeviceToolKey(ProjectDeviceId),
    /// A device's access key; `None` is the key every device without its
    /// own shares.
    AccessKey(Option<ProjectDeviceId>),
    GroupKey {
        net: NetId,
        epoch: KeyEpoch,
    },
    /// The key of secured routing between the KNX/IP lines.
    BackboneKey,
    /// The code a KNX IP Secure device shows a client who it is with.
    AuthenticationCode(ProjectDeviceId),
    /// The password of a KNX IP Secure user. User 1 is the management.
    IpPassword {
        device: ProjectDeviceId,
        user: NonZeroU8,
    },
}

impl EditableKey {
    fn id(&self) -> KeyId {
        let of_device = |device: &ProjectDeviceId, kind| KeyId { scope: KeyScope::Device(device.to_string()), kind };

        match self {
            Self::DeviceFdsk(device) => of_device(device, KeyKind::Fdsk),
            Self::Certificate(serial) => KeyId { scope: KeyScope::SerialNumber(*serial), kind: KeyKind::Fdsk },
            Self::DeviceToolKey(device) => of_device(device, KeyKind::ToolKey),
            Self::AccessKey(Some(device)) => of_device(device, KeyKind::AccessKey),
            Self::AccessKey(None) => KeyId { scope: KeyScope::Project, kind: KeyKind::AccessKey },
            Self::GroupKey { net, .. } => KeyId { scope: KeyScope::Group(net.to_string()), kind: KeyKind::GroupKey },
            Self::BackboneKey => KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey },
            Self::AuthenticationCode(device) => {
                KeyId { scope: KeyScope::IpInterface(device.to_string()), kind: KeyKind::DeviceAuthenticationCode }
            }
            Self::IpPassword { device, user } => KeyId {
                scope: KeyScope::IpUser { interface: device.to_string(), user_id: *user },
                kind: KeyKind::IpPasswordHash,
            },
        }
    }

    fn epoch(&self) -> Option<KeyEpoch> {
        if let Self::GroupKey { epoch, .. } = self { Some(*epoch) } else { None }
    }

    /// Whether a stored one can be taken away; see [`KeyKind::is_removable`].
    pub fn is_removable(&self) -> bool {
        self.id().kind.is_removable()
    }

    /// Check what an operator typed, before it is stored.
    pub fn check(&self, input: &str) -> core::result::Result<(), KeyStoreError> {
        match self.id().kind {
            KeyKind::Fdsk => match (self, parse_fdsk(input)?.serial) {
                (Self::Certificate(wanted), serial) if serial != Some(*wanted) => {
                    Err(KeyStoreError::Malformed("this is not the certificate for the serial number".into()))
                }
                _ => Ok(()),
            },
            KeyKind::AccessKey => parse_access_key(input).map(drop),
            KeyKind::DeviceAuthenticationCode | KeyKind::IpPasswordHash => parse_password(input),
            KeyKind::ToolKey | KeyKind::GroupKey | KeyKind::BackboneKey | KeyKind::TunnellingKey => {
                parse_key16(input).map(drop)
            }
        }
    }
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

/// Who has the keys of some nets, or the backbone key; see
/// [`ProjectEditor::group_key_holders`] and [`ProjectEditor::backbone_key_holders`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyHolders {
    /// The devices of the project that are to be loaded.
    pub devices: Vec<ProjectDeviceId>,
    /// Those that were not loaded yet at the address they have now. They get the
    /// keys once somebody gives them the address.
    pub unprogrammed: Vec<ProjectDeviceId>,
    /// The external senders, which the project does not load.
    pub senders: BTreeSet<String>,
    /// The devices with a connection that a program on a computer uses these
    /// nets through. It is the program that has the keys, from a keyring.
    pub interfaces: BTreeSet<ProjectDeviceId>,
}

impl KeyHolders {
    fn add(&mut self, device: &ProjectDevice, is_at_its_address: bool) {
        let devices = if is_at_its_address { &mut self.devices } else { &mut self.unprogrammed };

        if !devices.contains(&device.id) {
            devices.push(device.id.clone());
        }
    }
}

/// A certificate of the project, and the device it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProjectCertificate {
    /// What it is stored as.
    pub key: EditableKey,
    /// `None` where no device of the project has the serial number.
    pub device: Option<ProjectDeviceId>,
    /// `None` for a key that was entered as its digits for a device whose
    /// serial number is not known either.
    pub serial: Option<[u8; 6]>,
    pub spelled: SpelledCredential,
}

impl ProjectEditor {
    /// The keys of the saved project. A device or net that is not saved
    /// yet has none.
    pub fn key_entries(&self) -> Result<Vec<KeyEditorEntry>> {
        key_entries(&ProjectStore::open(self.path())?)
    }

    /// The keys `targets` as the project's owner may see them, in the same
    /// order. A project that was never saved here has none.
    pub fn stored_keys(&self, targets: &[EditableKey]) -> Result<Vec<Option<SpelledCredential>>> {
        let Some(keys) = ProjectStore::open_keys(self.path())? else { return Ok(vec![None; targets.len()]) };
        let ids: Vec<_> = targets.iter().map(EditableKey::id).collect();
        let mut stored = keys.spelled(&ids)?;

        // A device without a certificate of its own has the one for its serial
        // number.
        for (stored, target) in stored.iter_mut().zip(targets).filter(|(stored, _)| stored.is_none()) {
            if let Some(certificate) = self.certificate_of(target) {
                *stored = keys.spelled(&[certificate.id()])?.pop().flatten();
            }
        }

        Ok(stored)
    }

    /// The devices that `target` was changed for and that no load has given the
    /// new one yet. Those a password or a certificate is of are not known.
    ///
    /// The previous key is kept for as long as there is such a device, so
    /// without one nothing else has to be read.
    pub fn devices_with_other_key(&self, target: &EditableKey) -> Result<Vec<ProjectDeviceId>> {
        let retired = ProjectStore::open_keys(self.path())?.map(|keys| keys.retired(&target.id())).transpose()?;
        if retired.is_none_or(|keys| keys.is_empty()) {
            return Ok(Vec::new());
        }

        match target {
            EditableKey::DeviceToolKey(device) => Ok(vec![device.clone()]),
            EditableKey::GroupKey { .. } | EditableKey::BackboneKey => {
                Ok(ProjectStore::open(self.path())?.devices_with_other_key(&target.id())?)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Who has the keys of `nets`, or gets them with its next load. The devices
    /// of one net follow each other, so that loading them in this order
    /// interrupts each net only for a short time.
    pub fn group_key_holders(&self, nets: &BTreeSet<NetId>) -> Result<KeyHolders> {
        let project = self.project();
        let is_at_its_address = self.devices_at_their_address()?;
        let mut holders = KeyHolders::default();

        for net in nets {
            let is_linked = |device: &&ProjectDevice| {
                let mut links = device.objects.values().flat_map(|object| &object.memberships);

                links.any(|link| link.net == *net)
            };
            for device in project.devices.values().filter(|device| device.is_on_bus()).filter(is_linked) {
                holders.add(device, is_at_its_address.contains(&device.id));
            }

            // Nothing in the project loads these. They need the key by hand, or
            // from a keyring that is exported again.
            let senders = project.external_senders.values().filter(|sender| sender.nets.contains(net));
            holders.senders.extend(senders.map(|sender| sender.id.clone()));
            for device in project.devices.values().filter(|device| device.is_on_bus()) {
                if device.details.interfaces.values().any(|interface| interface.nets.contains(net)) {
                    holders.interfaces.insert(device.id.clone());
                }
            }
        }

        Ok(holders)
    }

    /// Who has the backbone key, or gets it with its next load: the devices that
    /// take part in secure routing. The project has one key for all its KNX/IP
    /// lines.
    pub fn backbone_key_holders(&self) -> Result<KeyHolders> {
        let is_at_its_address = self.devices_at_their_address()?;
        let mut holders = KeyHolders::default();

        let routes_securely = |device: &&ProjectDevice| {
            let security = device.ip.as_ref().and_then(|ip| ip.security.as_ref());
            security.is_some_and(|security| security.routing == IpServiceSecurity::Secure)
        };
        for device in self.project().devices.values().filter(|device| device.is_on_bus()).filter(routes_securely) {
            holders.add(device, is_at_its_address.contains(&device.id));
        }

        Ok(holders)
    }

    /// The devices that were loaded at the address that the project has for
    /// them now.
    fn devices_at_their_address(&self) -> Result<BTreeSet<ProjectDeviceId>> {
        let store = ProjectStore::open(self.path())?;
        let is_there = |device: &&ProjectDevice| {
            let record = store.state().and_then(|state| state.programming(device.id.as_str()));
            let loaded = record.filter(|record| record.individual_address_loaded);

            loaded.is_some_and(|record| record.individual_address == device.address.map(|address| address.0))
        };

        Ok(self.project().devices.values().filter(is_there).map(|device| device.id.clone()).collect())
    }

    /// Replace the group keys of `nets` with new random ones, all or none. The
    /// devices get them with their next load; see
    /// [`Self::devices_with_other_key`].
    pub fn renew_group_keys(&mut self, nets: &BTreeSet<NetId>) -> Result<()> {
        self.edit_keys(|keys| keys.renew_group_keys(nets.iter().map(NetId::as_str)))
    }

    /// The certificate that stands in for `target` by the serial number of the
    /// device, where it is known.
    fn certificate_of(&self, target: &EditableKey) -> Option<EditableKey> {
        let EditableKey::DeviceFdsk(device) = target else { return None };

        self.project().devices.get(device)?.serial.map(EditableKey::Certificate)
    }

    /// Every certificate of the project, with a device or without one. A
    /// project that was never saved here has none.
    pub fn certificates(&self) -> Result<Vec<ProjectCertificate>> {
        let Some(keys) = ProjectStore::open_keys(self.path())? else { return Ok(Vec::new()) };
        let devices = &self.project().devices;
        let mut certificates: Vec<ProjectCertificate> = Vec::new();

        // Those of devices come first, so one that is there both ways is known
        // by the time that the one without a device comes up.
        for stored in keys.certificates()? {
            let certificate = match stored.scope {
                KeyScope::Device(id) => {
                    // A key can be left of a device that was deleted by hand.
                    let Some(device) = devices.get(id.as_str()) else { continue };

                    ProjectCertificate {
                        key: EditableKey::DeviceFdsk(device.id.clone()),
                        device: Some(device.id.clone()),
                        serial: stored.serial.or(device.serial),
                        spelled: stored.spelled,
                    }
                }
                KeyScope::SerialNumber(serial) => {
                    if certificates.iter().any(|known| known.serial == Some(serial)) {
                        continue;
                    }

                    ProjectCertificate {
                        key: EditableKey::Certificate(serial),
                        device: devices.values().find(|it| it.serial == Some(serial)).map(|it| it.id.clone()),
                        serial: Some(serial),
                        spelled: stored.spelled,
                    }
                }
                _ => continue,
            };
            certificates.push(certificate);
        }

        Ok(certificates)
    }

    /// Store the certificates on `labels`, all of them or none. A device gets
    /// its one by the serial number, now or when the project comes to know it.
    ///
    /// Another certificate for the same serial number is a conflict.
    pub fn add_certificates<'l>(&mut self, labels: impl IntoIterator<Item = &'l str>) -> Result<()> {
        self.edit_keys(|keys| keys.put_certificates(labels, KeyOrigin::DeviceLabel))
    }

    /// Store a key the operator entered. Keys are not part of the
    /// project's source, so there is nothing to save or undo.
    ///
    /// Another one in its place is a conflict.
    pub fn persist_key(&mut self, target: &EditableKey, input: &str) -> Result<()> {
        self.store_key(target, input, false)
    }

    /// [`Self::persist_key`] in place of the one that is stored.
    ///
    /// A tool key is only changed in the project by this. The device gets it
    /// with its next load, and until then the project keeps the one before. It is
    /// the same with a group key or the backbone key, and all devices that have
    /// it. See [`Self::devices_with_other_key`].
    pub fn replace_key(&mut self, target: &EditableKey, input: &str) -> Result<()> {
        self.store_key(target, input, true)
    }

    fn store_key(&mut self, target: &EditableKey, input: &str, replaces: bool) -> Result<()> {
        let mut origin = KeyOrigin::Manual;

        if let EditableKey::DeviceFdsk(_) | EditableKey::Certificate(_) = target
            && let Some(embedded) = parse_fdsk(input)?.serial
        {
            origin = KeyOrigin::DeviceLabel;

            let configured = match target {
                EditableKey::DeviceFdsk(device) => self.project().devices.get(device).and_then(|device| device.serial),
                EditableKey::Certificate(serial) => Some(*serial),
                _ => None,
            };
            if let Some(configured) = configured.filter(|configured| *configured != embedded) {
                return Err(Error::SerialMismatch { embedded, configured });
            }
        }

        self.edit_keys(|keys| keys.enter(target.id(), target.epoch(), input, origin, replaces))
    }

    /// Take a stored key away, where the project can do without it: see
    /// [`EditableKey::is_removable`].
    pub fn remove_key(&mut self, target: &EditableKey) -> Result<()> {
        // Otherwise the one that stands in for it would show up instead.
        let certificate = self.certificate_of(target);

        self.edit_keys(|keys| {
            [Some(target), certificate.as_ref()].into_iter().flatten().try_for_each(|key| keys.remove(&key.id()))
        })
    }

    /// Edit the keys on disk. A project that has none yet gets its key store.
    fn edit_keys(
        &mut self,
        edit: impl FnOnce(&mut ProjectKeys<'_>) -> core::result::Result<(), KeyStoreError>,
    ) -> Result<()> {
        self.invalidate_status();

        let mut writer = ProjectStore::open(self.path())?.into_writer()?;
        writer.check_authored(self.saved_source())?;

        if writer.keys().is_none() && writer.state().is_none() {
            writer.initialize()?;
        }

        Ok(edit(&mut writer.keys_mut().ok_or(Error::KeysNotInitialized)?)?)
    }
}
