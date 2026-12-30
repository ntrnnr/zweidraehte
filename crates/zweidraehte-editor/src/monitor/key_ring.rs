//! The keys of Data Secure that telegrams are opened with.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;
use std::path::Path;
use std::time::SystemTime;

use zweidraehte_client::{GroupAddress, IndividualAddress};
use zweidraehte_dissect::{KeyKind, KeyName, KeyOwner, Keys, KnownKey};
use zweidraehte_download::access::Credential;
use zweidraehte_ets_files::keyring::Keyring;
use zweidraehte_inspect::AccessKey;
use zweidraehte_project::{
    KeyId, KeyKind as StoredKind, KeyMaterialSource, KeyRecord, KeyScope, KeyStoreError, NetSecurityPolicy,
    ProjectStore, parse_serial,
};
use zweidraehte_util::secret::SecretBytes;

use crate::ip::tunnel_address;
use crate::keys::EditableKey;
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
    ip: Vec<IpCredential>,
    access: Vec<ListedAccessKey>,
}

/// The key that a device grants an access level for. It secures no telegram,
/// so no keyring file has any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListedAccessKey {
    /// `None` for all devices of the project that have none of their own.
    pub device: Option<IndividualAddress>,
    pub key: AccessKey,
}

/// What KNX IP Secure takes to get into a device, or to take part in routing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IpCredential {
    pub kind: IpCredentialKind,
    /// The device that it is for. `None` for the backbone, or if the device has
    /// no address yet.
    pub device: Option<IndividualAddress>,
    /// As its owner enters it: a password, or the digits of a key.
    pub text: SecretBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IpCredentialKind {
    BackboneKey,
    AuthenticationCode,
    ManagementPassword,
    TunnelPassword {
        user: u8,
        /// The address that a client gets with it.
        tunnel: Option<IndividualAddress>,
    },
}

/// A device in a [`KeyRing`].
#[derive(Debug)]
#[non_exhaustive]
pub struct ListedDevice<'a> {
    pub address: Option<IndividualAddress>,
    pub serial: Option<[u8; 6]>,
    /// The present ones first.
    pub keys: Vec<KnownKey<'a>>,
    /// The next sequence number of the device when a keyring file was written.
    /// For those of a project see [`ProjectEditor::stored_sequences`].
    pub next_sequence: Option<u64>,
}

/// A group address in a [`KeyRing`].
#[derive(Debug)]
#[non_exhaustive]
pub struct ListedGroup<'a> {
    pub address: GroupAddress,
    pub is_secured: bool,
    /// The present one first. Empty where the address is to be secured and has
    /// no key yet.
    pub keys: Vec<KnownKey<'a>>,
}

/// The sequence numbers that a project has stored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredSequences {
    /// The next one for all that this program sends, to whomever.
    pub ours: u64,
    /// The next one that is taken from each device, by its serial number.
    pub devices: BTreeMap<[u8; 6], u64>,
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
    next_sequence: Option<u64>,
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

        let mut ring = KeyRing::of_project(self, &keys)?;
        ring.ip = self.ip_credentials()?;
        ring.access = self.access_keys(&keys)?;

        Ok(ring)
    }

    /// That of the project first. Those of devices without an address are left
    /// out, as nobody can ask one of them.
    fn access_keys(&self, stored: &dyn KeyMaterialSource) -> StoredResult<Vec<ListedAccessKey>> {
        let devices = self.project().devices.values();
        let devices =
            devices.filter_map(|device| Some((Some(device.address?), KeyScope::Device(device.id.to_string()))));

        let mut keys = Vec::new();
        for (device, scope) in std::iter::once((None, KeyScope::Project)).chain(devices) {
            let Some(record) = stored.read(&KeyId { scope, kind: StoredKind::AccessKey }, None)? else { continue };
            let octets = record.value.as_slice();
            let octets = <[u8; 4]>::try_from(octets)
                .map_err(|_| KeyStoreError::InvalidLength { expected: 4, actual: octets.len() })?;

            keys.push(ListedAccessKey { device, key: AccessKey::new(u32::from_be_bytes(octets)) });
        }

        Ok(keys)
    }

    fn ip_credentials(&self) -> Result<Vec<IpCredential>> {
        let mut wanted = vec![(EditableKey::BackboneKey, IpCredentialKind::BackboneKey, None)];

        for device in self.project().devices.values() {
            let Some(ip) = device.ip.as_ref().filter(|ip| !ip.password_users.is_empty()) else { continue };
            let id = &device.id;
            let password = |user| EditableKey::IpPassword { device: id.clone(), user };

            let code = EditableKey::AuthenticationCode(id.clone());
            wanted.push((code, IpCredentialKind::AuthenticationCode, device.address));
            wanted.push((password(NonZeroU8::MIN), IpCredentialKind::ManagementPassword, device.address));
            for user in ip.security.iter().flat_map(|security| &security.tunnelling_users) {
                let tunnel = tunnel_address(device.address, &ip.additional_individual_addresses, user.address_index);
                let kind = IpCredentialKind::TunnelPassword { user: user.user_id.get(), tunnel };

                wanted.push((password(user.user_id), kind, device.address));
            }
        }

        let keys: Vec<_> = wanted.iter().map(|(key, ..)| key.clone()).collect();
        let stored = self.stored_keys(&keys)?.into_iter().zip(wanted);

        Ok(stored
            .filter_map(|(stored, (_, kind, device))| Some(IpCredential { kind, device, text: stored?.text }))
            .collect())
    }

    /// The sequence numbers that are stored now. `None` for a project that was
    /// never saved.
    pub fn stored_sequences(&self) -> Result<Option<StoredSequences>> {
        let Some(state) = ProjectStore::open_state(self.path())? else { return Ok(None) };
        let devices = state.devices.iter().filter_map(|(serial, observed)| {
            Some((parse_serial(serial).ok()?, observed.outgoing_next)).filter(|(_, next)| *next > 0)
        });

        Ok(Some(StoredSequences { ours: state.client_next, devices: devices.collect() }))
    }

    /// When the files with the sequence numbers were last written, by whomever.
    /// `None` where there are none.
    pub fn sequences_written(&self) -> Option<SystemTime> {
        let files = ProjectStore::input_files(self.path()).skip(2);

        files.filter_map(|file| file.metadata().ok()?.modified().ok()).max()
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

            ring.add_device(DeviceKeys { address: device.address, serial: device.serial, keys, next_sequence: None });
        }

        // Certificates of devices that are not in the project yet.
        for certificate in stored.list()? {
            let KeyScope::SerialNumber(serial) = certificate.id.scope else { continue };
            if ring.devices.iter().any(|device| device.serial == Some(serial)) {
                continue;
            }

            if let Some(fdsk) = stored.read(&certificate.id, None)? {
                let key = NamedKey::from_record(fdsk, KeyKind::Fdsk, KeyOwner::SerialNumber(serial))?;
                ring.add_device(DeviceKeys {
                    address: None,
                    serial: Some(serial),
                    keys: vec![key],
                    next_sequence: None,
                });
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

        for key in others.access {
            if !self.access.iter().any(|known| known.device == key.device) {
                self.access.push(key);
            }
        }
        self.ip.extend(others.ip);
        // The same from two files, or from one of a project that is open.
        let mut seen: Vec<IpCredential> = Vec::new();
        self.ip.retain(|credential| {
            let is_new = !seen.contains(credential);
            if is_new {
                seen.push(credential.clone());
            }

            is_new
        });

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

        self.with(Self { groups: groups.collect(), devices: devices.collect(), ip: Vec::new(), access: Vec::new() })
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.groups.values().all(|group| group.keys.is_empty())
    }

    /// Every device that has a key, also without an address, in the order of the
    /// addresses. Two with one address are told apart by their serial numbers.
    pub fn devices(&self) -> Vec<ListedDevice<'_>> {
        let mut listed: BTreeMap<_, Vec<ListedDevice<'_>>> = BTreeMap::new();

        for device in &self.devices {
            // Those without an address come last, each by its serial number.
            let place = (device.address.is_none(), device.address, device.serial.filter(|_| device.address.is_none()));
            let at_address = listed.entry(place).or_default();
            let is_same = |other: &&mut ListedDevice<'_>| {
                other.serial.zip(device.serial).is_none_or(|(serial, other)| serial == other)
            };
            let keys = device.keys.iter().map(NamedKey::as_known);

            match at_address.iter_mut().find(is_same) {
                Some(known) => {
                    known.keys.extend(keys);
                    known.serial = known.serial.or(device.serial);
                    known.next_sequence = known.next_sequence.max(device.next_sequence);
                }
                None => at_address.push(ListedDevice {
                    address: device.address,
                    serial: device.serial,
                    keys: keys.collect(),
                    next_sequence: device.next_sequence,
                }),
            }
        }

        let mut listed: Vec<_> = listed.into_values().flatten().collect();
        listed.iter_mut().for_each(|device| device.keys.sort_by_key(|key| key.name.is_replaced));

        listed
    }

    /// Every group address that has a key or should have one.
    pub fn groups(&self) -> impl Iterator<Item = ListedGroup<'_>> {
        let groups = self.groups.iter().map(|(address, group)| ListedGroup {
            address: *address,
            is_secured: group.is_secured == Some(true),
            keys: group.keys.iter().map(NamedKey::as_known).collect(),
        });

        groups.filter(|group| group.is_secured || !group.keys.is_empty())
    }

    pub fn access_keys(&self) -> &[ListedAccessKey] {
        &self.access
    }

    /// The key that the project programs the device at `address` with: its own,
    /// else that of the project.
    pub fn access_key(&self, address: IndividualAddress) -> Option<ListedAccessKey> {
        let of = |device| self.access.iter().find(|key| key.device == device).copied();

        of(Some(address)).or_else(|| of(None))
    }

    pub fn ip_credentials(&self) -> &[IpCredential] {
        &self.ip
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
                // The file has the last one that was seen, and 0 for none.
                next_sequence: device.sequence_number.checked_add(1).filter(|next| *next > 1),
            });

            let mut add = |kind, text: Option<&str>| {
                let text = text.map(|text| SecretBytes::from(text.to_owned()));

                ring.ip.extend(text.map(|text| IpCredential { kind, device: Some(device.individual_address), text }));
            };
            add(IpCredentialKind::AuthenticationCode, device.authentication());
            add(IpCredentialKind::ManagementPassword, device.management_password());
        }

        for interface in &keyring.interfaces {
            let Some((user, password)) = interface.user_id.zip(interface.password()) else { continue };
            let kind = IpCredentialKind::TunnelPassword { user, tunnel: Some(interface.individual_address) };
            let text = SecretBytes::from(password.to_owned());

            ring.ip.push(IpCredential { kind, device: interface.host, text });
        }
        if let Some(key) = keyring.backbone.as_ref().and_then(|backbone| backbone.key()) {
            let digits: String = key.iter().map(|octet| format!("{octet:02X}")).collect();

            ring.ip.push(IpCredential {
                kind: IpCredentialKind::BackboneKey,
                device: None,
                text: SecretBytes::from(digits),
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

    use zweidraehte_client::security::SeqNumberStore;
    use zweidraehte_commissioning::ProjectCommissioningSession;
    use zweidraehte_ets_files::keyring::{KeyringBackbone, KeyringDevice, KeyringInterface, KeyringInterfaceType};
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

    #[test]
    fn the_sequence_numbers_are_read_without_taking_the_project() {
        let (_directory, editor) = bench();
        let mut session = ProjectCommissioningSession::begin(ProjectStore::open(editor.path()).expect("it opens"))
            .expect("nobody else has the project")
            .sequence_store();
        session.save_client_seq(500).expect("the project has a counter");
        session.save_device_seq(&SERIAL, 70).expect("the project has a counter");

        let stored = editor.stored_sequences().expect("the session has the project").expect("it was saved");
        assert_eq!(stored.ours, 500);
        assert_eq!(stored.devices, [(SERIAL, 70)].into());
        assert!(editor.sequences_written().is_some());
    }

    #[test]
    fn a_keyring_file_lists_all_that_is_in_it() {
        let interface = |kind, address| KeyringInterface::new(kind, address).with_host(BUTTON);
        let tunnel = IndividualAddress([0x11, 200]);
        let file = Keyring::new("bench".into(), "test".into(), "2026-01-01T00:00:00Z".into())
            .with_backbone(KeyringBackbone::new(None, None).with_key([0xAB; 16]))
            .with_interfaces(vec![
                interface(KeyringInterfaceType::Tunneling, tunnel).with_user_id(3).with_password("tunnel".into()),
                // A tunnel that is open to everybody.
                interface(KeyringInterfaceType::Tunneling, tunnel),
            ])
            .with_devices(vec![
                KeyringDevice::new(BUTTON)
                    .with_serial(SERIAL)
                    .with_tool_key([5; 16])
                    .with_sequence_number(41)
                    .with_authentication("code".into()),
            ]);
        let ring = KeyRing::from(&file);

        let devices = ring.devices();
        assert_eq!((devices[0].address, devices[0].serial), (Some(BUTTON), Some(SERIAL)));
        assert_eq!(devices[0].next_sequence, Some(42), "the file has the one before");
        let credentials: Vec<_> = ring
            .ip_credentials()
            .iter()
            .map(|it| (it.kind, it.device, it.text.as_str().expect("it is text")))
            .collect();
        assert_eq!(credentials, [
            (IpCredentialKind::AuthenticationCode, Some(BUTTON), "code"),
            (IpCredentialKind::TunnelPassword { user: 3, tunnel: Some(tunnel) }, Some(BUTTON), "tunnel"),
            (IpCredentialKind::BackboneKey, None, "AB".repeat(16).as_str()),
        ]);

        assert_eq!(ring.clone().with(KeyRing::from(&file)), ring, "the same file adds nothing");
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
    #[test]
    fn a_device_without_an_access_key_takes_that_of_the_project() {
        let (_directory, mut editor) = bench();
        assert_eq!(ring(&editor).access_key(BUTTON), None);

        editor.replace_key(&EditableKey::AccessKey(None), "11223344").expect("it is a key");
        let of_project = ListedAccessKey { device: None, key: AccessKey::new(0x1122_3344) };
        assert_eq!(ring(&editor).access_key(BUTTON), Some(of_project));

        editor.replace_key(&EditableKey::AccessKey(Some(id("button"))), "55667788").expect("it is a key");
        let own = ListedAccessKey { device: Some(BUTTON), key: AccessKey::new(0x5566_7788) };
        let both = ring(&editor);
        assert_eq!(both.access_keys(), [of_project, own]);
        assert_eq!(both.access_key(BUTTON), Some(own));
        assert!(!format!("{both:?}").contains(&0x5566_7788.to_string()), "a log has no keys");
    }
}
