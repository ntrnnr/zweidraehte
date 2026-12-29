//! The keys of Data Secure that telegrams are opened with.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::SystemTime;

use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::{KeyKind, KeyName, KeyOwner, Keys, KnownKey};
use zweidraehte_download::access::Credential;
use zweidraehte_ets_files::keyring::Keyring;
use zweidraehte_project::{
    KeyId, KeyKind as StoredKind, KeyMaterialSource, KeyRecord, KeyScope, KeyStoreError, NetSecurityPolicy,
    ProjectStore,
};
use zweidraehte_util::secret::SecretBytes;

use crate::{ProjectEditor, Result};

type StoredResult<T> = core::result::Result<T, KeyStoreError>;

/// Keys of a project, of a keyring file, or of both.
///
/// The keys of a project include those that were replaced and that some device
/// may still have. This is why it is not made from the keyring of a project,
/// which has present ones only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyRing {
    groups: BTreeMap<GroupAddress, GroupKeys>,
    devices: Vec<DeviceKeys>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GroupKeys {
    /// `None` if nobody says.
    is_secured: Option<bool>,
    keys: Vec<NamedKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeviceKeys {
    address: Option<IndividualAddress>,
    serial: Option<[u8; 6]>,
    keys: Vec<NamedKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NamedKey {
    key: SecretBytes,
    name: KeyName,
}

impl NamedKey {
    fn new(key: SecretBytes, kind: KeyKind, owner: KeyOwner) -> Self {
        Self { key, name: KeyName { kind, owner, is_replaced: false } }
    }

    /// Fails for a key that has another length, which no file can hold.
    fn from_record(record: KeyRecord, kind: KeyKind, owner: KeyOwner) -> StoredResult<Self> {
        record.value.key16_ref()?;

        Ok(Self::new(record.value, kind, owner))
    }

    fn replaced(mut self) -> Self {
        self.name.is_replaced = true;

        self
    }

    fn as_known(&self) -> KnownKey<'_> {
        KnownKey { key: self.key.key16_ref().expect("only keys of 16 octets are taken in"), name: self.name }
    }
}

impl ProjectEditor {
    /// The keys to open the telegrams of this installation with: those on disk,
    /// for the addresses that the project has now. One that was never saved has
    /// none.
    pub fn key_ring(&self) -> Result<KeyRing> {
        let Some(keys) = ProjectStore::open_keys(self.path())? else { return Ok(KeyRing::default()) };

        Ok(KeyRing::of_project(self, &keys)?)
    }

    /// When the file with the keys was last written, by whomever: a load that
    /// ends forgets the keys it replaced, and other programs work on the same
    /// file. `None` where there is none.
    pub fn keys_written(&self) -> Option<SystemTime> {
        ProjectStore::keys_path(self.path()).metadata().and_then(|metadata| metadata.modified()).ok()
    }
}

impl KeyRing {
    /// The keys in a `.knxkeys` file.
    pub fn load(file: &Path, password: &str) -> Result<Self> {
        Ok(Self::from(&Keyring::load(file, password)?))
    }

    fn of_project(editor: &ProjectEditor, stored: &dyn KeyMaterialSource) -> StoredResult<Self> {
        let project = editor.project();
        let mut ring = Self::default();

        // The present key first, then the others from the newest to the oldest.
        let with_replaced = |scope: KeyScope, stored_kind, kind, owner| -> StoredResult<Vec<NamedKey>> {
            let id = KeyId { scope, kind: stored_kind };
            let named = |record| NamedKey::from_record(record, kind, owner);

            let present = stored.read(&id, None)?.into_iter().map(named);
            let replaced = stored.retired(&id)?.into_iter().rev().map(|record| Ok(named(record)?.replaced()));
            present.chain(replaced).collect()
        };

        for net in project.nets.values() {
            let scope = KeyScope::Group(net.id.to_string());
            let owner = KeyOwner::Group(net.address);
            let policy = project.effective_net_security(&net.id);

            // Nothing keeps two nets from having the same address.
            let group = ring.groups.entry(net.address).or_default();
            group.keys.extend(with_replaced(scope, StoredKind::GroupKey, KeyKind::GroupKey, owner)?);
            group.is_secured = Some(
                group.is_secured == Some(true)
                    || matches!(
                        policy,
                        Some(NetSecurityPolicy::Authentication | NetSecurityPolicy::AuthenticationConfidentiality)
                    ),
            );
        }

        // Also those that are left out: they can still be on the bus.
        for device in project.devices.values() {
            let owner = match (device.address, device.serial) {
                (Some(address), _) => KeyOwner::Device(address),
                (None, Some(serial)) => KeyOwner::SerialNumber(serial),
                // Nobody could recognise it on the bus either.
                (None, None) => continue,
            };

            let scope = KeyScope::Device(device.id.to_string());
            let mut keys = with_replaced(scope, StoredKind::ToolKey, KeyKind::ToolKey, owner)?;
            if let Some(fdsk) = stored.device_fdsk(device.id.as_str(), device.serial)? {
                keys.push(NamedKey::from_record(fdsk, KeyKind::Fdsk, owner)?);
            }

            ring.add_device(DeviceKeys { address: device.address, serial: device.serial, keys });
        }

        // Certificates of devices that are not in the project yet.
        for certificate in stored.list()? {
            let KeyScope::SerialNumber(serial) = certificate.id.scope else { continue };
            if ring.devices.iter().any(|device| device.serial == Some(serial)) {
                continue;
            }

            if let Some(fdsk) = stored.read(&certificate.id, None)? {
                let key = NamedKey::from_record(fdsk, KeyKind::Fdsk, KeyOwner::SerialNumber(serial))?;
                ring.add_device(DeviceKeys { address: None, serial: Some(serial), keys: vec![key] });
            }
        }

        Ok(ring)
    }

    /// These keys, and those of `others` that are missing here.
    pub fn with(mut self, others: Self) -> Self {
        for (address, others) in others.groups {
            let group = self.groups.entry(address).or_default();

            group.is_secured = group.is_secured.or(others.is_secured);
            for key in others.keys {
                if !group.keys.iter().any(|known| known.key == key.key) {
                    group.keys.push(key);
                }
            }
        }

        for mut device in others.devices {
            // The owner of a key does not matter for telegrams, as those of all
            // devices are tried.
            device.keys.retain(|key| !self.has_device_key(&key.key));
            self.add_device(device);
        }

        self
    }

    /// These keys, and all that were there `before`, as replaced ones.
    ///
    /// The project forgets a replaced key once every device has the present
    /// one. What was recorded until then is still to be read.
    pub fn after(self, before: Self) -> Self {
        let replaced = |keys: Vec<NamedKey>| keys.into_iter().map(NamedKey::replaced).collect();

        let groups = before.groups.into_iter();
        let groups =
            groups.map(|(address, group)| (address, GroupKeys { is_secured: None, keys: replaced(group.keys) }));
        let devices = before.devices.into_iter().map(|device| DeviceKeys { keys: replaced(device.keys), ..device });

        self.with(Self { groups: groups.collect(), devices: devices.collect() })
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.groups.values().all(|group| group.keys.is_empty())
    }

    /// What the connection to the device at `address` can be secured with, the
    /// key that it should have now first.
    ///
    /// Whether it has to be secured at all, only the device can tell: one that
    /// is not in security mode has a key as well.
    pub fn credentials(&self, address: IndividualAddress) -> Vec<(KeyName, Credential)> {
        let devices = self.devices.iter().filter(|device| device.address == Some(address));

        devices
            .flat_map(|device| {
                let credential = |key: &NamedKey| Credential::Secure { key: key.key.clone(), serial: device.serial };

                device.keys.iter().map(move |key| (key.name, credential(key)))
            })
            .collect()
    }

    /// The devices that have a key, by their address.
    pub fn secured_devices(&self) -> BTreeSet<IndividualAddress> {
        self.devices.iter().filter_map(|device| device.address).collect()
    }

    fn add_device(&mut self, device: DeviceKeys) {
        if !device.keys.is_empty() {
            self.devices.push(device);
        }
    }

    fn has_device_key(&self, key: &SecretBytes) -> bool {
        self.devices.iter().flat_map(|device| &device.keys).any(|known| known.key == *key)
    }

    fn of_devices(&self, is_wanted: impl Fn(&DeviceKeys) -> bool) -> Vec<KnownKey<'_>> {
        let wanted = self.devices.iter().filter(|device| is_wanted(device));

        wanted.flat_map(|device| &device.keys).map(NamedKey::as_known).collect()
    }
}

impl From<&Keyring> for KeyRing {
    fn from(keyring: &Keyring) -> Self {
        let mut ring = Self::default();

        for (address, key) in keyring.group_keys() {
            let address = GroupAddress(address.to_be_bytes());
            let key = NamedKey::new((*key).into(), KeyKind::GroupKey, KeyOwner::Group(address));

            ring.groups.insert(address, GroupKeys { is_secured: Some(true), keys: vec![key] });
        }

        for device in &keyring.devices {
            let owner = KeyOwner::Device(device.individual_address);
            let named = |kind, key: Option<&[u8; 16]>| key.map(|key| NamedKey::new((*key).into(), kind, owner));
            let keys = [named(KeyKind::ToolKey, device.tool_key()), named(KeyKind::Fdsk, device.fdsk())];

            ring.add_device(DeviceKeys {
                address: Some(device.individual_address),
                serial: device.serial,
                keys: keys.into_iter().flatten().collect(),
            });
        }

        ring
    }
}

impl Keys for KeyRing {
    fn of_group(&self, group: GroupAddress) -> Vec<KnownKey<'_>> {
        let keys = self.groups.get(&group).into_iter().flat_map(|group| &group.keys);

        keys.map(NamedKey::as_known).collect()
    }

    fn is_secured(&self, group: GroupAddress) -> bool {
        self.groups.get(&group).and_then(|group| group.is_secured).unwrap_or(false)
    }

    fn of_device(&self, address: IndividualAddress) -> Vec<KnownKey<'_>> {
        self.of_devices(|device| device.address == Some(address))
    }

    fn of_serial_number(&self, serial: [u8; 6]) -> Vec<KnownKey<'_>> {
        self.of_devices(|device| device.serial == Some(serial))
    }

    fn of_all_devices(&self) -> Vec<KnownKey<'_>> {
        self.of_devices(|_| true)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use zweidraehte_ets_files::keyring::KeyringDevice;
    use zweidraehte_project::NetId;

    use super::*;
    use crate::fixture::{PROJECT, id};
    use crate::keys::EditableKey;

    const LIGHTS: GroupAddress = GroupAddress([0x08, 0x01]);
    const BUTTON: IndividualAddress = IndividualAddress([0x11, 10]);
    /// The serial number in [`LABEL`].
    const SERIAL: [u8; 6] = [0x00, 0xFA, 0xDE, 0xAD, 0xBE, 0xEF];
    const LABEL: &str = "AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX";

    /// The project of the fixture, saved, so that it has a group key.
    fn bench() -> (tempfile::TempDir, ProjectEditor) {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("project.knx");
        fs::write(&path, PROJECT).expect("the project is written");
        let mut editor = ProjectEditor::open(path).expect("the project opens");
        editor.save(None).expect("the save makes the keys");

        (directory, editor)
    }

    fn ring(editor: &ProjectEditor) -> KeyRing {
        editor.key_ring().expect("the keys read")
    }

    fn names(keys: Vec<KnownKey<'_>>) -> Vec<String> {
        keys.iter().map(|key| key.name.to_string()).collect()
    }

    fn first_octets(keys: Vec<KnownKey<'_>>) -> Vec<u8> {
        keys.iter().map(|key| key.key[0]).collect()
    }

    /// The other half of the reason why this does not come from the keyring of
    /// the project.
    #[test]
    fn replaced_keys_come_after_the_present_one() {
        let (_directory, mut editor) = bench();
        let tool_key = EditableKey::DeviceToolKey(id("button"));
        for octet in ["01", "02", "03"] {
            editor.replace_key(&tool_key, &octet.repeat(16)).expect("it is a key");
        }
        editor.persist_key(&EditableKey::DeviceFdsk(id("button")), &"0F".repeat(16)).expect("it is a key");
        let nets = BTreeSet::from([NetId::new("lights").expect("literal is an identifier")]);
        editor.renew_group_keys(&nets).expect("the group key can be changed");

        let ring = ring(&editor);
        assert_eq!(names(ring.of_group(LIGHTS)), ["Group key of 1/0/1", "Group key of 1/0/1 (replaced)"]);
        assert_eq!(first_octets(ring.of_device(BUTTON)), [3, 2, 1, 0x0F]);
        assert_eq!(names(ring.of_device(BUTTON)), [
            "Tool key of 1.1.10",
            "Tool key of 1.1.10 (replaced)",
            "Tool key of 1.1.10 (replaced)",
            "FDSK of 1.1.10",
        ]);
        assert!(ring.is_secured(LIGHTS));
        assert!(ring.secured_devices().contains(&BUTTON));
        assert!(!format!("{ring:?}").contains("[3, 3"), "keys are not printed");
    }

    #[test]
    fn a_net_that_became_plain_keeps_its_key_and_is_not_secured() {
        let (_directory, mut editor) = bench();
        let plain = PROJECT.replace("security authentication_confidentiality", "security plain");
        fs::write(editor.path(), plain).expect("the project is written");
        editor = ProjectEditor::open(editor.path()).expect("the project opens");

        let ring = ring(&editor);
        assert_eq!(ring.of_group(LIGHTS).len(), 1);
        assert!(!ring.is_secured(LIGHTS));
    }

    /// A certificate that was scanned before its device is in the project.
    #[test]
    fn a_certificate_without_a_device_is_found_by_its_serial_number() {
        let (_directory, mut editor) = bench();
        editor.add_certificates([LABEL]).expect("no device is needed");

        let ring = ring(&editor);
        assert_eq!(names(ring.of_serial_number(SERIAL)), ["FDSK of 00FADEADBEEF"]);
        assert_eq!(ring.of_all_devices().len(), 1);
    }

    #[test]
    fn a_project_without_a_key_store_has_no_keys() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("project.knx");
        fs::write(&path, PROJECT).expect("the project is written");
        let editor = ProjectEditor::open(path).expect("the project opens");

        assert!(ring(&editor).is_empty());
        assert_eq!(editor.keys_written(), None);
    }

    /// The project knows better whether a group address is secured, and a
    /// keyring only adds to its keys.
    #[test]
    fn a_keyring_adds_what_is_missing() {
        let other = GroupAddress([0x08, 0x02]);
        let keys = |keys: &[(GroupAddress, u8)]| {
            keys.iter().map(|(address, octet)| (u16::from_be_bytes(address.0), [*octet; 16])).collect()
        };
        let keyring = |group_keys: &[(GroupAddress, u8)], tool_key: u8| {
            let device = KeyringDevice::new(BUTTON).with_serial(SERIAL).with_tool_key([tool_key; 16]);
            let file = Keyring::new("bench".into(), "test".into(), "2026-01-01T00:00:00Z".into());

            KeyRing::from(&file.with_group_keys(keys(group_keys)).with_devices(vec![device]))
        };

        let mut project = keyring(&[(LIGHTS, 1)], 5);
        project.groups.get_mut(&LIGHTS).expect("it was put there").is_secured = Some(false);

        let both = project.clone().with(keyring(&[(LIGHTS, 1), (other, 2)], 5));
        assert_eq!(first_octets(both.of_group(LIGHTS)), [1]);
        assert!(!both.is_secured(LIGHTS));
        assert!(both.is_secured(other));
        assert_eq!(both.of_device(BUTTON).len(), 1);

        let both = project.with(keyring(&[(LIGHTS, 7)], 6));
        assert_eq!(first_octets(both.of_group(LIGHTS)), [1, 7]);
        assert_eq!(first_octets(both.of_device(BUTTON)), [5, 6]);
        assert_eq!(first_octets(both.of_serial_number(SERIAL)), [5, 6]);
        let credentials = both.credentials(BUTTON).into_iter().map(|(_, credential)| credential);
        assert_eq!(credentials.collect::<Vec<_>>(), [5, 6].map(|octet| Credential::secure([octet; 16], Some(SERIAL))));
    }

    /// A load that ends makes the project forget the key it replaced, and the
    /// telegrams of this very load are secured with it.
    #[test]
    fn what_the_project_forgets_stays_as_a_replaced_key() {
        let (_directory, mut editor) = bench();
        let tool_key = EditableKey::DeviceToolKey(id("button"));
        editor.persist_key(&tool_key, &"01".repeat(16)).expect("it is a key");
        let before = ring(&editor);

        let mut writer = ProjectStore::open(editor.path()).and_then(ProjectStore::into_writer).expect("it opens");
        let mut keys = writer.keys_mut().expect("there are keys");
        keys.remove_device("button").expect("it is removed");
        drop(writer);

        let after = ring(&editor).after(before.clone());
        assert_eq!(names(after.of_device(BUTTON)), ["Tool key of 1.1.10 (replaced)"]);
        assert_eq!(names(after.of_group(LIGHTS)), ["Group key of 1/0/1"]);
        assert_eq!(before.clone().after(before.clone()), before, "nothing changes without a reason");
    }
}
