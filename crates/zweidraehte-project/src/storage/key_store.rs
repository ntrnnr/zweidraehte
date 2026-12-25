//! Project-local secret material and its durable `keys.toml` representation.
//!
//! Keys are identified independently of their bytes, carry lifecycle metadata,
//! and are updated transactionally so commissioning can rotate related records
//! without exposing secret material through the authored project or state log.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::NonZeroU8;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use fdsk_label::{fdsk_crc4, fdsk_string};
use serde::Deserialize;
use toml_edit::{DocumentMut, Item, Table, value};
use zweidraehte_proto::crypto::ip_secure_password::{
    derive_ip_device_authentication_code, derive_ip_user_password_hash,
};
use zweidraehte_util::secret::{SecretBytes, SecretLengthError};

use crate::keys::{
    KeyEncoding, KeyEpoch, KeyId, KeyKind, KeyMetadata, KeyOrigin, KeyRecord, KeyScope, KeyState, format_serial,
};

pub trait KeyMaterialSource {
    fn list(&self) -> Result<Vec<KeyMetadata>, KeyStoreError>;
    fn read(&self, id: &KeyId, epoch: Option<KeyEpoch>) -> Result<Option<KeyRecord>, KeyStoreError>;

    /// The keys that `id` had before its present one, the oldest first, for as
    /// long as a device may still hold any of them. Only tool keys, group keys
    /// and the backbone key have some.
    fn retired(&self, id: &KeyId) -> Result<Vec<KeyRecord>, KeyStoreError>;

    /// What has [`Self::retired`] keys.
    fn replaced(&self) -> Result<Vec<KeyId>, KeyStoreError>;

    /// The FDSK of the logical device `device`: the one stored for it, or else
    /// the certificate for its `serial` number, where that is known.
    fn device_fdsk(&self, device: &str, serial: Option<[u8; 6]>) -> Result<Option<KeyRecord>, KeyStoreError> {
        let by_device = KeyId { scope: KeyScope::Device(device.to_owned()), kind: KeyKind::Fdsk };
        if let Some(record) = self.read(&by_device, None)? {
            return Ok(Some(record));
        }

        let Some(serial) = serial else { return Ok(None) };
        self.read(&KeyId { scope: KeyScope::SerialNumber(serial), kind: KeyKind::Fdsk }, None)
    }
}

pub trait KeyMaterialStore: KeyMaterialSource {
    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn KeyMaterialTransaction) -> Result<T, KeyStoreError>,
    ) -> Result<T, KeyStoreError>;
}

pub trait KeyMaterialTransaction {
    fn put(&mut self, record: KeyRecord) -> Result<(), KeyStoreError>;

    /// Overwrite a credential with another one.
    ///
    /// A certificate or an access key only says what a device has, so a wrong
    /// one is put right. The others are written by the next load. A device takes
    /// a tool key only from whoever knows the one it holds. A group key or a
    /// backbone key is in use between devices, which understand each other again
    /// when all of them are loaded. These three therefore stay as retired ones;
    /// see [`KeyMaterialSource::retired`]. A group key takes the next epoch,
    /// whatever the record says.
    fn replace_credential(&mut self, record: KeyRecord) -> Result<(), KeyStoreError>;

    /// Forget a credential, where [`KeyKind::is_removable`] says that the
    /// project can do without it. One that is not there is none to forget.
    fn remove_credential(&mut self, id: &KeyId) -> Result<(), KeyStoreError>;

    /// Forget what [`KeyMaterialSource::retired`] has for `id`, once every
    /// device holds the present key.
    fn forget_retired(&mut self, id: &KeyId) -> Result<(), KeyStoreError>;

    /// Give a device the tool key `tool_key` and forget its FDSK, for
    /// another device that replaces it: what the project held for the old
    /// one belongs to that device, not to its successor.
    fn replace_device(&mut self, tool_key: KeyRecord) -> Result<(), KeyStoreError>;

    fn set_active_epoch(&mut self, id: &KeyId, epoch: KeyEpoch) -> Result<(), KeyStoreError>;
    fn retire(&mut self, id: &KeyId, epoch: KeyEpoch) -> Result<(), KeyStoreError>;
    fn remove(&mut self, id: &KeyId, epoch: KeyEpoch) -> Result<(), KeyStoreError>;
}

#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    #[error("key material is unavailable: {0}")]
    Unavailable(String),
    #[error("conflicting values for {0:?}")]
    Conflict(KeyId),
    #[error("expected {expected} key bytes, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("key material is malformed: {0}")]
    Malformed(String),
    #[error("key-material persistence failed: {0}")]
    Persistence(String),
    /// The new key file replaced the old one, but a step after the
    /// replacement failed, so whether it is private and survives a crash
    /// is unknown. The store holds the new contents, as the file does.
    #[error("key-material persistence is uncertain: {0}")]
    PersistenceUncertain(String),
}

// Storage callers retain their existing error vocabulary; the shared value
// itself has no knowledge of project persistence.
impl From<SecretLengthError> for KeyStoreError {
    fn from(error: SecretLengthError) -> Self {
        Self::InvalidLength { expected: error.expected, actual: error.actual }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DecodedFdsk {
    pub serial: Option<[u8; 6]>,
    key: SecretBytes,
    pub encoding: KeyEncoding,
}

impl DecodedFdsk {
    pub fn key(&self) -> &[u8; 16] {
        self.key.key16_ref().expect("decoded FDSKs have fixed width")
    }
}

impl fmt::Debug for DecodedFdsk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecodedFdsk")
            .field("serial", &self.serial)
            .field("key", &"[REDACTED]")
            .field("encoding", &self.encoding)
            .finish()
    }
}

/// The certificate of a device, and who has it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredCertificate {
    /// The logical device, or the serial number where that is all there is.
    pub scope: KeyScope,
    /// The serial number on the label. A key that was stored as its digits
    /// has none.
    pub serial: Option<[u8; 6]>,
    pub spelled: SpelledCredential,
}

/// A credential in the spelling `keys.toml` has it in: the text of a password,
/// the label of a certificate, or hexadecimal digits.
///
/// This is for showing it to its owner. What a password stands for is not
/// calculated, which takes long enough to notice.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpelledCredential {
    pub text: SecretBytes,
    pub origin: KeyOrigin,
}

pub fn parse_serial(input: &str) -> Result<[u8; 6], KeyStoreError> {
    let compact = input.trim().replace(':', "");
    parse_hex_array::<6>(&compact, "serial number")
}

pub fn parse_key16(input: &str) -> Result<[u8; 16], KeyStoreError> {
    parse_hex_array::<16>(input.trim(), "128-bit key")
}

/// Parse an access key: eight hex digits, most significant first.
pub fn parse_access_key(input: &str) -> Result<u32, KeyStoreError> {
    Ok(u32::from_be_bytes(parse_hex_array::<4>(input.trim(), "access key")?))
}

/// A new key from the random source of the operating system.
pub fn random_key() -> Result<[u8; 16], KeyStoreError> {
    let mut key = [0; 16];
    getrandom::fill(&mut key).map_err(|error| KeyStoreError::Unavailable(format!("OS random source: {error}")))?;

    Ok(key)
}

/// Check the text of a KNX IP Secure password or authentication code: the
/// printable characters of ASCII, which every tool derives the same key from.
pub fn parse_password(input: &str) -> Result<(), KeyStoreError> {
    if input.is_empty() || !input.bytes().all(|byte| (0x20..0x7F).contains(&byte)) {
        return Err(KeyStoreError::Malformed("a password consists of printable ASCII characters".into()));
    }

    Ok(())
}

/// Read an FDSK: 32 hexadecimal digits, or the 36 letters and digits of the
/// label on a device with or without the dashes between them.
pub fn parse_fdsk(input: &str) -> Result<DecodedFdsk, KeyStoreError> {
    let input = input.trim();
    if input.len() == 32 {
        return Ok(DecodedFdsk { serial: None, key: parse_key16(input)?.into(), encoding: KeyEncoding::Hex });
    }

    let decoded = decode_fdsk_label(input)?;

    Ok(DecodedFdsk {
        serial: Some(decoded[..6].try_into().expect("decoded FDSK serial has fixed width")),
        key: SecretBytes::new(decoded[6..22].to_vec()),
        encoding: KeyEncoding::KnxFdsk,
    })
}

#[derive(Debug, Deserialize)]
struct KeyFile {
    version: u32,
    state_id: String,
    #[serde(default)]
    device: BTreeMap<String, DeviceKeys>,
    /// The certificates of devices that are not known by more than their
    /// serial number, by its hexadecimal digits.
    #[serde(default)]
    certificate: BTreeMap<String, StoredKey>,
    #[serde(default)]
    group: BTreeMap<String, GroupKeys>,
    #[serde(default)]
    ip_backbone: IpBackboneKeys,
    #[serde(default)]
    ip_interface: BTreeMap<String, IpInterfaceKeys>,
    #[serde(default)]
    project: ProjectWideKeys,
}

impl KeyFile {
    /// The key stored for `id`, and its epoch. Without an `epoch`, a group key
    /// is the one of the active epoch.
    fn stored(&self, id: &KeyId, epoch: Option<KeyEpoch>) -> Option<(&StoredKey, Option<KeyEpoch>)> {
        let device = |name: &str| self.device.get(name);
        let interface = |name: &str| self.ip_interface.get(name);

        let stored = match (&id.scope, id.kind) {
            (KeyScope::Device(name), KeyKind::Fdsk) => device(name)?.fdsk.as_ref(),
            (KeyScope::Device(name), KeyKind::ToolKey) => match epoch {
                None => device(name)?.tool_key.as_ref(),
                Some(KeyEpoch(number)) => device(name)?.retired_tool_key.get(&number),
            },
            (KeyScope::Device(name), KeyKind::AccessKey) => device(name)?.access_key.as_ref(),
            (KeyScope::SerialNumber(serial), KeyKind::Fdsk) => self.certificate.get(&serial_digits(serial)),
            (KeyScope::Project, KeyKind::AccessKey) => self.project.access_key.as_ref(),
            (KeyScope::Group(name), KeyKind::GroupKey) => {
                let keys = self.group.get(name)?;
                let selected = epoch.unwrap_or(KeyEpoch(keys.active_epoch));

                return Some((keys.epochs.get(&selected.0.to_string())?, Some(selected)));
            }
            (KeyScope::IpBackbone, KeyKind::BackboneKey) => match epoch {
                None => self.ip_backbone.backbone_key.as_ref(),
                Some(KeyEpoch(number)) => self.ip_backbone.retired_backbone_key.get(&number),
            },
            (KeyScope::IpInterface(name), KeyKind::DeviceAuthenticationCode) => {
                interface(name)?.device_authentication_code.as_ref()
            }
            (KeyScope::IpUser { interface: name, user_id }, KeyKind::IpPasswordHash) => {
                interface(name)?.password_hash.get(&user_id.get().to_string())
            }
            _ => None,
        };

        stored.map(|stored| (stored, epoch))
    }

    /// See [`KeyMaterialSource::retired`].
    fn retired(&self, id: &KeyId) -> Result<Vec<KeyRecord>, KeyStoreError> {
        let mut retired = match (&id.scope, id.kind) {
            (KeyScope::Device(name), KeyKind::ToolKey) => {
                let keys = self.device.get(name).into_iter().flat_map(|keys| &keys.retired_tool_key);
                keys.map(|(number, key)| (*number, key)).collect()
            }
            (KeyScope::IpBackbone, KeyKind::BackboneKey) => {
                self.ip_backbone.retired_backbone_key.iter().map(|(number, key)| (*number, key)).collect()
            }
            (KeyScope::Group(name), KeyKind::GroupKey) => {
                let epochs = self.group.get(name).into_iter().flat_map(|keys| &keys.epochs);
                let retired = epochs.filter(|(_, key)| key.state == KeyState::Retired);

                retired
                    .map(|(epoch, key)| Ok((parse_epoch(name, epoch)?, key)))
                    .collect::<Result<Vec<_>, KeyStoreError>>()?
            }
            _ => Vec::new(),
        };
        // Epochs are stored by their digits, and 10 comes before 2 there.
        retired.sort_by_key(|(number, _)| *number);

        retired
            .into_iter()
            .map(|(number, key)| decode_record(id.clone(), Some(KeyEpoch(number)), key.clone()))
            .collect()
    }
}

#[derive(Debug, Default, Deserialize)]
struct DeviceKeys {
    fdsk: Option<StoredKey>,
    tool_key: Option<StoredKey>,
    /// The tool keys before that one, numbered in the order they were replaced
    /// in. The device holds one of them until it is loaded.
    #[serde(default)]
    retired_tool_key: BTreeMap<u32, StoredKey>,
    access_key: Option<StoredKey>,
}

/// Keys every device of the project shares unless it has its own.
#[derive(Debug, Default, Deserialize)]
struct ProjectWideKeys {
    access_key: Option<StoredKey>,
}

#[derive(Debug, Deserialize)]
struct GroupKeys {
    active_epoch: u32,
    #[serde(default)]
    epochs: BTreeMap<String, StoredKey>,
}

#[derive(Debug, Default, Deserialize)]
struct IpBackboneKeys {
    backbone_key: Option<StoredKey>,
    /// The keys before that one, numbered as the tool keys are.
    #[serde(default)]
    retired_backbone_key: BTreeMap<u32, StoredKey>,
}

#[derive(Debug, Default, Deserialize)]
struct IpInterfaceKeys {
    device_authentication_code: Option<StoredKey>,
    #[serde(default)]
    password_hash: BTreeMap<String, StoredKey>,
}

#[derive(Debug, Deserialize)]
struct StoredKey {
    kind: String,
    encoding: KeyEncoding,
    value: String,
    origin: KeyOrigin,
    #[serde(default = "active_state")]
    state: KeyState,
}

fn active_state() -> KeyState {
    KeyState::Active
}

/// Read-only, comment-preserving view of a project's authoritative key file.
///
/// Mutation requires a [`ProjectKeys`] borrowed from a project writer:
///
/// ```compile_fail,E0599
/// use zweidraehte_project::{KeyOrigin, ProjectKeyStore};
/// fn edit_snapshot(mut keys: ProjectKeyStore) {
///     keys.put_device_tool_key("relay", "00112233445566778899AABBCCDDEEFF", KeyOrigin::Manual);
/// }
/// ```
pub struct ProjectKeyStore {
    path: PathBuf,
    original: String,
    document: DocumentMut,
}

impl ProjectKeyStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        let path = path.into();

        let metadata = fs::metadata(&path)
            .map_err(|error| KeyStoreError::Unavailable(format!("cannot inspect {}: {error}", path.display())))?;
        if !metadata.file_type().is_file() {
            return Err(KeyStoreError::Unavailable(format!("{} is not a regular key file", path.display())));
        }

        let original = fs::read_to_string(&path)
            .map_err(|error| KeyStoreError::Unavailable(format!("cannot read {}: {error}", path.display())))?;
        let document = original
            .parse::<DocumentMut>()
            .map_err(|error| KeyStoreError::Malformed(format!("{}: {error}", path.display())))?;
        let store = Self { path, original, document };
        store.decoded()?;

        Ok(store)
    }

    pub(crate) fn create(path: impl Into<PathBuf>, state_id: &str) -> Result<Self, KeyStoreError> {
        let path = path.into();
        if path.exists() {
            return Err(KeyStoreError::Persistence(format!("refusing to replace existing {}", path.display())));
        }

        let mut document = DocumentMut::new();
        document["version"] = value(1);
        document["state_id"] = value(state_id);
        let original = document.to_string();
        // On `PersistenceUncertain` the file exists; the caller can open
        // it, while a second `create` refuses to replace it.
        atomic_replace(&path, &original)?;

        Ok(Self { path, original, document })
    }

    pub fn state_id(&self) -> Result<String, KeyStoreError> {
        Ok(self.decoded()?.state_id)
    }

    /// The credentials `ids` name, as they are spelled, in the same order. A
    /// group key is the one of its active epoch.
    pub fn spelled<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a KeyId>,
    ) -> Result<Vec<Option<SpelledCredential>>, KeyStoreError> {
        let file = self.decoded()?;
        let spelled = |stored: &StoredKey| SpelledCredential {
            text: SecretBytes::from(stored.value.clone()),
            origin: stored.origin,
        };

        Ok(ids.into_iter().map(|id| file.stored(id, None).map(|(stored, _)| spelled(stored))).collect())
    }

    /// Every certificate of the project, those of its devices first.
    pub fn certificates(&self) -> Result<Vec<StoredCertificate>, KeyStoreError> {
        let file = self.decoded()?;
        let of_devices =
            file.device.iter().filter_map(|(id, keys)| Some((KeyScope::Device(id.clone()), keys.fdsk.as_ref()?)));
        let mut others = Vec::new();
        for (digits, stored) in &file.certificate {
            others.push((KeyScope::SerialNumber(parse_serial(digits)?), stored));
        }

        of_devices
            .chain(others)
            .map(|(scope, stored)| {
                Ok(StoredCertificate {
                    scope,
                    serial: parse_fdsk(&stored.value)?.serial,
                    spelled: SpelledCredential { text: SecretBytes::from(stored.value.clone()), origin: stored.origin },
                })
            })
            .collect()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn protect(&self) -> Result<(), KeyStoreError> {
        enforce_private_permissions(&self.path)
    }
}

/// Borrowed credential editing capability. Its private constructor keeps the
/// backing key document under the project writer's exclusion for every edit.
#[derive(Debug)]
pub struct ProjectKeys<'a> {
    store: &'a mut ProjectKeyStore,
    committed: bool,
}

impl<'a> ProjectKeys<'a> {
    pub(crate) fn new(store: &'a mut ProjectKeyStore) -> Self {
        Self { store, committed: false }
    }

    pub(crate) fn committed(&self) -> bool {
        self.committed
    }

    /// Forget the keys that `ids` had before their present ones, once every
    /// device holds those. Returns whether there was any.
    pub fn forget_retired(&mut self, ids: &[KeyId]) -> Result<bool, KeyStoreError> {
        let replaced = self.replaced()?;

        // Nearly every load comes by here with nothing to forget, and need not
        // write the file for that.
        if !ids.iter().any(|id| replaced.contains(id)) {
            return Ok(false);
        }
        self.transaction(|transaction| ids.iter().try_for_each(|id| transaction.forget_retired(id)))?;

        Ok(true)
    }

    /// Delete every key the project holds for `device`: its FDSK, tool key
    /// and access key, and as a KNX/IP interface its authentication code
    /// and user passwords. Returns whether there was any.
    ///
    /// This is for a device the project no longer has. A Data Secure device
    /// keeps the tool key it was loaded with, so a device deleted this way
    /// is reached again only by its FDSK, after a factory reset.
    pub fn remove_device(&mut self, device: &str) -> Result<bool, KeyStoreError> {
        let mut staged = self.store.document.clone();
        let mut removed = false;

        for table in ["device", "ip_interface"] {
            if let Some(entries) = staged.get_mut(table).and_then(toml_edit::Item::as_table_mut) {
                removed |= entries.remove(device).is_some();
            }
        }

        if removed {
            self.store.persist_document(staged)?;
            self.committed = true;
        }

        Ok(removed)
    }

    /// Another device replaces `device`: give it a new random tool key and
    /// forget the FDSK the project held, which is its predecessor's. The
    /// old tool key is the one the device that left holds, so the
    /// replacement must not get it. Returns the new key.
    pub fn replace_device(&mut self, device: &str) -> Result<[u8; 16], KeyStoreError> {
        let id = KeyId { scope: KeyScope::Device(device.to_string()), kind: KeyKind::ToolKey };
        let key = random_key()?;

        let record = record(id, None, KeyOrigin::Generated, KeyEncoding::Hex, KeyState::Active, key);
        self.transaction(|transaction| transaction.replace_device(record))?;

        Ok(key)
    }

    pub fn generate_tool_key(&mut self, device: &str) -> Result<[u8; 16], KeyStoreError> {
        let id = KeyId { scope: KeyScope::Device(device.to_string()), kind: KeyKind::ToolKey };
        if self.read(&id, None)?.is_some() {
            return Err(KeyStoreError::Conflict(id));
        }

        let key = random_key()?;

        let record = record(id, None, KeyOrigin::Generated, KeyEncoding::Hex, KeyState::Active, key);
        self.transaction(|transaction| transaction.put(record))?;

        Ok(key)
    }

    /// Generate and activate one key for every group which has no active
    /// epoch yet.
    ///
    /// Existing active keys are deliberately stable. If a group retains old
    /// epochs but no active one, the new key uses the next epoch instead of
    /// overwriting history; actual key rotation remains a separate
    /// commissioning workflow.
    pub fn materialize_group_keys<I, S>(&mut self, groups: I) -> Result<usize, KeyStoreError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let groups = groups.into_iter().map(Into::into).collect::<std::collections::BTreeSet<_>>();
        let metadata = self.list()?;

        let mut generated = Vec::new();

        for group in groups {
            let id = KeyId { scope: KeyScope::Group(group.clone()), kind: KeyKind::GroupKey };
            if self.read(&id, None)?.is_some() {
                continue;
            }

            let last_epoch = metadata
                .iter()
                .filter(|entry| entry.id == id)
                .filter_map(|entry| entry.epoch)
                .max()
                .map_or(0, |epoch| epoch.0);
            let epoch = KeyEpoch(last_epoch.checked_add(1).ok_or_else(|| {
                KeyStoreError::Malformed(format!("group `{group}` exhausted its key-epoch namespace"))
            })?);

            let key = random_key()?;

            let record = record(id.clone(), Some(epoch), KeyOrigin::Generated, KeyEncoding::Hex, KeyState::Active, key);
            generated.push((id, epoch, record));
        }

        let count = generated.len();

        if generated.is_empty() {
            return Ok(0);
        }

        self.transaction(|transaction| {
            // Establish a valid group table before `put` re-parses the staged
            // document to perform its conflict check.
            for (id, epoch, _) in &generated {
                transaction.set_active_epoch(id, *epoch)?;
            }

            for (_, _, record) in generated {
                transaction.put(record)?;
            }

            Ok(())
        })?;

        Ok(count)
    }

    /// Store the credential that a person typed as `text` for `id`. A group key
    /// needs its `epoch`, which becomes the active one.
    ///
    /// The code and the passwords of KNX IP Secure are taken as the text they
    /// are typed as elsewhere, and never as hexadecimal digits: 32 of them
    /// are a password like any other.
    ///
    /// Another credential in its place is a conflict, unless `replaces` says
    /// that it is to go. A group key that replaces another one takes the next
    /// epoch, and not `epoch`.
    pub fn enter(
        &mut self,
        id: KeyId,
        epoch: Option<KeyEpoch>,
        text: &str,
        origin: KeyOrigin,
        replaces: bool,
    ) -> Result<(), KeyStoreError> {
        let active = epoch.map(|epoch| (id.clone(), epoch));
        let record = typed_record(id, epoch, text, origin)?;

        self.transaction(|transaction| {
            if replaces {
                return transaction.replace_credential(record);
            }
            transaction.put(record)?;

            active.map_or(Ok(()), |(id, epoch)| transaction.set_active_epoch(&id, epoch))
        })
    }

    /// Replace the keys of `groups` with new random ones, all of them or none.
    /// Those without a key get one, too.
    pub fn renew_group_keys<'g>(&mut self, groups: impl IntoIterator<Item = &'g str>) -> Result<(), KeyStoreError> {
        let records: Vec<_> = groups
            .into_iter()
            .map(|group| {
                let id = KeyId { scope: KeyScope::Group(group.to_owned()), kind: KeyKind::GroupKey };
                let key = random_key()?;

                Ok(record(id, None, KeyOrigin::Generated, KeyEncoding::Hex, KeyState::Active, key))
            })
            .collect::<Result<_, KeyStoreError>>()?;

        self.transaction(|transaction| {
            records.into_iter().try_for_each(|record| transaction.replace_credential(record))
        })
    }

    /// Forget a credential the project can do without; see
    /// [`KeyKind::is_removable`].
    pub fn remove(&mut self, id: &KeyId) -> Result<(), KeyStoreError> {
        self.transaction(|transaction| transaction.remove_credential(id))
    }

    /// Store an FDSK under a logical project device without exposing the
    /// TOML table layout to editors and importers.
    pub fn put_device_fdsk(&mut self, device: &str, encoded: &str, origin: KeyOrigin) -> Result<(), KeyStoreError> {
        let id = KeyId { scope: KeyScope::Device(device.to_string()), kind: KeyKind::Fdsk };

        self.enter(id, None, encoded, origin, false)
    }

    /// Store the certificates of devices that the project knows only by the
    /// serial numbers on their `labels`, all of them or none.
    pub fn put_certificates<'l>(
        &mut self,
        labels: impl IntoIterator<Item = &'l str>,
        origin: KeyOrigin,
    ) -> Result<(), KeyStoreError> {
        let records: Vec<_> = labels
            .into_iter()
            .map(|label| {
                let serial = parse_fdsk(label)?.serial.ok_or_else(|| {
                    KeyStoreError::Malformed("a certificate without a device needs a label with a serial number".into())
                })?;

                typed_record(KeyId { scope: KeyScope::SerialNumber(serial), kind: KeyKind::Fdsk }, None, label, origin)
            })
            .collect::<Result<_, _>>()?;

        self.transaction(|transaction| records.into_iter().try_for_each(|record| transaction.put(record)))
    }

    /// Store an explicitly supplied tool key. Tool-key generation remains a
    /// separate operation so callers cannot accidentally turn manual input
    /// into an ephemeral credential.
    pub fn put_device_tool_key(&mut self, device: &str, encoded: &str, origin: KeyOrigin) -> Result<(), KeyStoreError> {
        let id = KeyId { scope: KeyScope::Device(device.to_string()), kind: KeyKind::ToolKey };

        self.enter(id, None, encoded, origin, false)
    }

    /// Add one immutable group-key epoch and optionally select it. Reusing an
    /// epoch with different bytes is a conflict; rotation therefore remains
    /// an explicit future workflow rather than an accidental overwrite.
    pub fn put_group_key(
        &mut self,
        group: &str,
        epoch: KeyEpoch,
        encoded: &str,
        origin: KeyOrigin,
        make_active: bool,
    ) -> Result<(), KeyStoreError> {
        let key = parse_key16(encoded)?;
        let id = KeyId { scope: KeyScope::Group(group.to_string()), kind: KeyKind::GroupKey };
        let record = record(id.clone(), Some(epoch), origin, KeyEncoding::Hex, KeyState::Active, key);
        self.transaction(|transaction| {
            transaction.put(record)?;
            if make_active {
                transaction.set_active_epoch(&id, epoch)?;
            }
            Ok(())
        })
    }

    /// Store the 16-byte IP Secure backbone key used by the project's
    /// tool-managed routing backbone.
    pub fn put_ip_backbone_key(&mut self, encoded: &str, origin: KeyOrigin) -> Result<(), KeyStoreError> {
        let key = parse_key16(encoded)?;
        self.transaction(|transaction| {
            transaction.put(record(
                KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey },
                None,
                origin,
                KeyEncoding::Hex,
                KeyState::Active,
                key,
            ))
        })
    }

    /// Generate the IP Secure backbone key if the store holds none. Returns
    /// how many keys were generated: one, or none where a key, generated or
    /// imported, is already stored.
    pub fn materialize_ip_backbone_key(&mut self) -> Result<usize, KeyStoreError> {
        let id = KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey };
        if self.read(&id, None)?.is_some() {
            return Ok(0);
        }

        let key = random_key()?;

        self.transaction(|transaction| {
            transaction.put(record(id, None, KeyOrigin::Generated, KeyEncoding::Hex, KeyState::Active, key))
        })?;

        Ok(1)
    }

    /// Store the access key of one project device, or with `device` `None`
    /// the key every device without its own shares. Replacing a different
    /// stored key is a conflict, as for every other singleton key.
    pub fn put_access_key(
        &mut self,
        device: Option<&str>,
        encoded: &str,
        origin: KeyOrigin,
    ) -> Result<(), KeyStoreError> {
        let record = access_key_record(device, parse_access_key(encoded)?, origin);
        self.transaction(|transaction| transaction.put(record))
    }

    /// Store `key` as `device`'s access key, replacing a different stored
    /// one. For a key the device has just granted access with: the device
    /// refused any stored key it differs from.
    pub fn replace_device_access_key(
        &mut self,
        device: &str,
        key: u32,
        origin: KeyOrigin,
    ) -> Result<(), KeyStoreError> {
        let record = access_key_record(Some(device), key, origin);
        self.transaction(|transaction| transaction.replace_credential(record))
    }

    /// Store a pre-derived 16-byte Device Authentication Code for one
    /// project device. Plaintext passwords never enter the project model.
    pub fn put_ip_device_authentication_code(
        &mut self,
        device: &str,
        encoded: &str,
        origin: KeyOrigin,
    ) -> Result<(), KeyStoreError> {
        let key = parse_key16(encoded)?;
        self.transaction(|transaction| {
            transaction.put(record(
                KeyId { scope: KeyScope::IpInterface(device.to_string()), kind: KeyKind::DeviceAuthenticationCode },
                None,
                origin,
                KeyEncoding::Hex,
                KeyState::Active,
                key,
            ))
        })
    }

    /// Store one pre-derived 16-byte IP Secure password hash. User zero is
    /// reserved by KNX Secure and cannot name a credential.
    pub fn put_ip_password_hash(
        &mut self,
        device: &str,
        user_id: NonZeroU8,
        encoded: &str,
        origin: KeyOrigin,
    ) -> Result<(), KeyStoreError> {
        let key = parse_key16(encoded)?;
        self.transaction(|transaction| {
            transaction.put(record(
                KeyId {
                    scope: KeyScope::IpUser { interface: device.to_string(), user_id },
                    kind: KeyKind::IpPasswordHash,
                },
                None,
                origin,
                KeyEncoding::Hex,
                KeyState::Active,
                key,
            ))
        })
    }

    /// Generate the IP Secure passwords each interface lacks: its device
    /// authentication code and the password of each of its `users`. They
    /// are kept as the texts a person types, so they can be handed to
    /// another tool; the keys are derived from them. Existing credentials
    /// are kept, whatever their spelling. Returns how many were generated.
    pub fn materialize_ip_secure_passwords<I, S>(&mut self, interfaces: I) -> Result<usize, KeyStoreError>
    where
        I: IntoIterator<Item = (S, Vec<NonZeroU8>)>,
        S: Into<String>,
    {
        let mut generated = Vec::new();

        for (interface, users) in interfaces {
            let interface = interface.into();
            let ids = std::iter::once(KeyId {
                scope: KeyScope::IpInterface(interface.clone()),
                kind: KeyKind::DeviceAuthenticationCode,
            })
            .chain(users.into_iter().map(|user_id| KeyId {
                scope: KeyScope::IpUser { interface: interface.clone(), user_id },
                kind: KeyKind::IpPasswordHash,
            }));

            for id in ids {
                if self.read(&id, None)?.is_some()
                    || generated.iter().any(|record: &KeyRecord| record.metadata.id == id)
                {
                    continue;
                }

                let password = generate_password()?;
                let value = SecretBytes::new(derive_from_password(id.kind, &password)?);
                generated.push(KeyRecord {
                    metadata: KeyMetadata {
                        id,
                        epoch: None,
                        origin: KeyOrigin::Generated,
                        encoding: KeyEncoding::Password,
                        state: KeyState::Active,
                        fingerprint: value.fingerprint(),
                    },
                    value,
                    embedded_serial: None,
                    password: Some(SecretBytes::new(password.into_bytes())),
                });
            }
        }

        let count = generated.len();

        if count > 0 {
            self.transaction(|transaction| generated.into_iter().try_for_each(|record| transaction.put(record)))?;
        }

        Ok(count)
    }
}

/// The characters of a generated password: letters and digits, so it can
/// be typed into any tool and survives every file it is written to.
const PASSWORD_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// The length of a generated password: 24 of 62 characters, some 143 bits.
const PASSWORD_LENGTH: usize = 24;

/// A random password, each character drawn evenly from the alphabet.
fn generate_password() -> Result<String, KeyStoreError> {
    let mut password = String::with_capacity(PASSWORD_LENGTH);

    while password.len() < PASSWORD_LENGTH {
        let mut random = [0u8; 32];
        getrandom::fill(&mut random)
            .map_err(|error| KeyStoreError::Unavailable(format!("OS random source: {error}")))?;

        // Bytes beyond the largest multiple of the alphabet's size are
        // dropped, so that no character is likelier than another.
        let limit = (256 / PASSWORD_ALPHABET.len() * PASSWORD_ALPHABET.len()) as u8;
        password.extend(
            random
                .iter()
                .filter(|byte| **byte < limit)
                .map(|byte| char::from(PASSWORD_ALPHABET[usize::from(*byte) % PASSWORD_ALPHABET.len()]))
                .take(PASSWORD_LENGTH - password.len()),
        );
    }

    Ok(password)
}

impl ProjectKeyStore {
    fn decoded(&self) -> Result<KeyFile, KeyStoreError> {
        let decoded: KeyFile = toml_edit::de::from_str(&self.document.to_string())
            .map_err(|error| KeyStoreError::Malformed(format!("{}: {error}", self.path.display())))?;

        if decoded.version != 1 {
            return Err(KeyStoreError::Malformed(format!("unsupported keys.toml version {}", decoded.version)));
        }

        if decoded.state_id.trim().is_empty() {
            return Err(KeyStoreError::Malformed("keys.toml has an empty state_id".into()));
        }

        Ok(decoded)
    }

    fn persist_document(&mut self, document: DocumentMut) -> Result<(), KeyStoreError> {
        let current = fs::read_to_string(&self.path)
            .map_err(|error| KeyStoreError::Persistence(format!("cannot re-read {}: {error}", self.path.display())))?;
        if current != self.original {
            return Err(KeyStoreError::Persistence(format!(
                "{} changed after it was opened; reload before writing",
                self.path.display()
            )));
        }

        let rendered = document.to_string();
        let replaced = atomic_replace(&self.path, &rendered);

        // Once the new file is in place the store must follow it, even if
        // a later step failed: keeping the old contents would make the
        // next write see a file that "changed after it was opened" and
        // refuse it.
        if let Err(error) = &replaced
            && !matches!(error, KeyStoreError::PersistenceUncertain(_))
        {
            return replaced;
        }
        self.original = rendered;
        self.document = document;

        replaced
    }
}

impl KeyMaterialSource for ProjectKeyStore {
    fn list(&self) -> Result<Vec<KeyMetadata>, KeyStoreError> {
        let file = self.decoded()?;
        let mut result = Vec::new();
        for (device, keys) in file.device {
            if let Some(key) = keys.fdsk {
                result.push(
                    decode_record(KeyId { scope: KeyScope::Device(device.clone()), kind: KeyKind::Fdsk }, None, key)?
                        .metadata,
                );
            }

            if let Some(key) = keys.tool_key {
                result.push(
                    decode_record(
                        KeyId { scope: KeyScope::Device(device.clone()), kind: KeyKind::ToolKey },
                        None,
                        key,
                    )?
                    .metadata,
                );
            }

            for (number, key) in keys.retired_tool_key {
                let id = KeyId { scope: KeyScope::Device(device.clone()), kind: KeyKind::ToolKey };
                result.push(decode_record(id, Some(KeyEpoch(number)), key)?.metadata);
            }

            if let Some(key) = keys.access_key {
                result.push(
                    decode_record(KeyId { scope: KeyScope::Device(device), kind: KeyKind::AccessKey }, None, key)?
                        .metadata,
                );
            }
        }

        for (digits, key) in file.certificate {
            let scope = KeyScope::SerialNumber(parse_serial(&digits)?);
            result.push(decode_record(KeyId { scope, kind: KeyKind::Fdsk }, None, key)?.metadata);
        }

        if let Some(key) = file.project.access_key {
            result
                .push(decode_record(KeyId { scope: KeyScope::Project, kind: KeyKind::AccessKey }, None, key)?.metadata);
        }

        for (group, keys) in file.group {
            for (epoch, key) in keys.epochs {
                let epoch = parse_epoch(&group, &epoch)?;
                result.push(
                    decode_record(
                        KeyId { scope: KeyScope::Group(group.clone()), kind: KeyKind::GroupKey },
                        Some(KeyEpoch(epoch)),
                        key,
                    )?
                    .metadata,
                );
            }
        }

        let retired = file.ip_backbone.retired_backbone_key.into_iter();
        let retired = retired.map(|(number, key)| (Some(KeyEpoch(number)), key));
        for (epoch, key) in file.ip_backbone.backbone_key.map(|key| (None, key)).into_iter().chain(retired) {
            let id = KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey };
            result.push(decode_record(id, epoch, key)?.metadata);
        }

        for (interface, keys) in file.ip_interface {
            if let Some(key) = keys.device_authentication_code {
                result.push(
                    decode_record(
                        KeyId {
                            scope: KeyScope::IpInterface(interface.clone()),
                            kind: KeyKind::DeviceAuthenticationCode,
                        },
                        None,
                        key,
                    )?
                    .metadata,
                );
            }

            for (user_id, key) in keys.password_hash {
                let user_id = parse_ip_user_id(&interface, &user_id)?;
                result.push(
                    decode_record(
                        KeyId {
                            scope: KeyScope::IpUser { interface: interface.clone(), user_id },
                            kind: KeyKind::IpPasswordHash,
                        },
                        None,
                        key,
                    )?
                    .metadata,
                );
            }
        }

        result.sort_by(|left, right| (&left.id, left.epoch).cmp(&(&right.id, right.epoch)));

        Ok(result)
    }

    fn read(&self, id: &KeyId, epoch: Option<KeyEpoch>) -> Result<Option<KeyRecord>, KeyStoreError> {
        let file = decode_scope(&self.document, &id.scope)?;
        let Some((stored, resolved_epoch)) = file.stored(id, epoch) else { return Ok(None) };

        let record = decode_record(id.clone(), resolved_epoch, stored.clone())?;
        if epoch.is_none()
            && (matches!(&id.scope, KeyScope::Group(_)) || is_singleton_key(id))
            && record.metadata.state != KeyState::Active
        {
            return Err(KeyStoreError::Malformed(format!("default key for {:?} does not name an active key", id)));
        }

        Ok(Some(record))
    }

    fn retired(&self, id: &KeyId) -> Result<Vec<KeyRecord>, KeyStoreError> {
        decode_scope(&self.document, &id.scope)?.retired(id)
    }

    fn replaced(&self) -> Result<Vec<KeyId>, KeyStoreError> {
        let file = self.decoded()?;
        let devices = file.device.iter().filter(|(_, keys)| !keys.retired_tool_key.is_empty());
        let devices = devices.map(|(name, _)| KeyId { scope: KeyScope::Device(name.clone()), kind: KeyKind::ToolKey });
        let is_retired = |key: &StoredKey| key.state == KeyState::Retired;
        let groups = file.group.iter().filter(|(_, keys)| keys.epochs.values().any(is_retired));
        let groups = groups.map(|(name, _)| KeyId { scope: KeyScope::Group(name.clone()), kind: KeyKind::GroupKey });
        let backbone = (!file.ip_backbone.retired_backbone_key.is_empty())
            .then_some(KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey });

        Ok(devices.chain(groups).chain(backbone).collect())
    }
}

impl KeyMaterialSource for ProjectKeys<'_> {
    fn list(&self) -> Result<Vec<KeyMetadata>, KeyStoreError> {
        self.store.list()
    }

    fn read(&self, id: &KeyId, epoch: Option<KeyEpoch>) -> Result<Option<KeyRecord>, KeyStoreError> {
        self.store.read(id, epoch)
    }

    fn retired(&self, id: &KeyId) -> Result<Vec<KeyRecord>, KeyStoreError> {
        self.store.retired(id)
    }

    fn replaced(&self) -> Result<Vec<KeyId>, KeyStoreError> {
        self.store.replaced()
    }
}

impl KeyMaterialStore for ProjectKeys<'_> {
    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn KeyMaterialTransaction) -> Result<T, KeyStoreError>,
    ) -> Result<T, KeyStoreError> {
        let mut staged = self.store.document.clone();
        let result = operation(&mut DocumentTransaction { document: &mut staged })?;
        self.store.persist_document(staged)?;
        self.committed = true;
        Ok(result)
    }
}

struct DocumentTransaction<'a> {
    document: &'a mut DocumentMut,
}

impl DocumentTransaction<'_> {
    fn write(&mut self, record: &KeyRecord) -> Result<(), KeyStoreError> {
        let table = key_table_mut(self.document, &record.metadata.id, record.metadata.epoch)?;
        let (encoding, encoded) = encode_record(record)?;

        table["kind"] = value(kind_name(record.metadata.id.kind));
        table["encoding"] = value(encoding_name(encoding));
        table["value"] = value(encoded);
        table["origin"] = value(origin_name(record.metadata.origin));
        table["state"] = value(state_name(record.metadata.state));

        Ok(())
    }

    /// Make `next` the key of `group`, as the next epoch. The one before stays,
    /// since the devices hold it until they are loaded.
    fn replace_group_key(&mut self, group: &str, mut next: KeyRecord) -> Result<(), KeyStoreError> {
        let id = next.metadata.id.clone();
        let keys = decode_scope(self.document, &id.scope)?.group.remove(group);
        let active = keys.as_ref().map(|keys| KeyEpoch(keys.active_epoch));

        let mut last = 0;
        let mut again = None;
        for (epoch, key) in keys.iter().flat_map(|keys| &keys.epochs) {
            let epoch = parse_epoch(group, epoch)?;
            last = last.max(epoch);
            if decode_record(id.clone(), None, key.clone())?.value == next.value {
                again = Some(KeyEpoch(epoch));
            }
        }

        // One that was there before gets its epoch back. The devices that were
        // not loaded in between are then up to date again.
        let epoch = again.unwrap_or(KeyEpoch(last + 1));
        next.metadata.epoch = Some(epoch);
        // Later steps read the document, which has to name an active epoch.
        self.set_active_epoch(&id, epoch)?;
        self.write(&next)?;

        match active.filter(|active| *active != epoch) {
            Some(before) if last > 0 => self.retire(&id, before),
            _ => Ok(()),
        }
    }

    /// Keep the tool key or backbone key that `next` is about to replace, for the
    /// devices that hold it.
    fn retire_numbered(&mut self, next: &KeyRecord) -> Result<(), KeyStoreError> {
        let id = &next.metadata.id;
        let Some(mut current) = read_document_record(self.document, id, None)? else { return Ok(()) };
        if current.value == next.value {
            return Ok(());
        }

        // Several can be there, if the key is changed again before the devices
        // are loaded. One that is taken into use again is not a retired one.
        let mut last = 0;
        let mut again = Vec::new();
        for retired in decode_scope(self.document, &id.scope)?.retired(id)? {
            let KeyEpoch(number) = retired.metadata.epoch.expect("retired keys are numbered");
            last = number;
            if retired.value == next.value {
                again.push(number);
            }
        }

        current.metadata.state = KeyState::Retired;
        current.metadata.epoch = Some(KeyEpoch(last + 1));
        self.write(&current)?;

        let retired = retired_table_mut(self.document, id)?;
        for number in again {
            retired.remove(&number.to_string());
        }

        Ok(())
    }
}

impl KeyMaterialTransaction for DocumentTransaction<'_> {
    fn put(&mut self, record: KeyRecord) -> Result<(), KeyStoreError> {
        if let Some(existing) = read_document_record(self.document, &record.metadata.id, record.metadata.epoch)? {
            if existing.value != record.value {
                return Err(KeyStoreError::Conflict(record.metadata.id));
            }

            return Ok(());
        }

        self.write(&record)
    }

    fn replace_credential(&mut self, record: KeyRecord) -> Result<(), KeyStoreError> {
        match (&record.metadata.id.scope, record.metadata.id.kind) {
            (_, KeyKind::ToolKey | KeyKind::BackboneKey) => self.retire_numbered(&record)?,
            (KeyScope::Group(group), KeyKind::GroupKey) => {
                let group = group.clone();

                return self.replace_group_key(&group, record);
            }
            _ => {}
        }

        self.write(&record)
    }

    fn forget_retired(&mut self, id: &KeyId) -> Result<(), KeyStoreError> {
        for retired in decode_scope(self.document, &id.scope)?.retired(id)? {
            let epoch = retired.metadata.epoch.expect("retired keys are numbered");

            if let KeyScope::Group(_) = &id.scope {
                self.remove(id, epoch)?;
            } else {
                retired_table_mut(self.document, id)?.remove(&epoch.0.to_string());
            }
        }

        Ok(())
    }

    fn remove_credential(&mut self, id: &KeyId) -> Result<(), KeyStoreError> {
        if !id.kind.is_removable() {
            return Err(KeyStoreError::Malformed(format!("a {} may not be removed", kind_name(id.kind))));
        }

        // Asking for the table of a key makes one where there is none.
        if read_document_record(self.document, id, None)?.is_none() {
            return Ok(());
        }

        let owner = match &id.scope {
            // It is a table of its own, not one entry among several.
            KeyScope::SerialNumber(serial) => {
                explicit_table(&mut self.document["certificate"])?.remove(&serial_digits(serial));

                return Ok(());
            }
            KeyScope::Device(device) => &mut explicit_table(&mut self.document["device"])?[device.as_str()],
            _ => &mut self.document["project"],
        };
        explicit_table(owner)?.remove(kind_name(id.kind));

        Ok(())
    }

    fn replace_device(&mut self, tool_key: KeyRecord) -> Result<(), KeyStoreError> {
        let KeyId { scope: KeyScope::Device(device), kind: KeyKind::ToolKey } = &tool_key.metadata.id else {
            return Err(KeyStoreError::Malformed("a replaced device is given a device tool key".into()));
        };

        let device = device.clone();

        self.write(&tool_key)?;

        let devices = explicit_table(&mut self.document["device"])?;

        if let Some(keys) = devices.get_mut(&device) {
            explicit_table(keys)?.remove("fdsk");
        }

        // The new device never held any of them.
        self.forget_retired(&tool_key.metadata.id)
    }

    fn set_active_epoch(&mut self, id: &KeyId, epoch: KeyEpoch) -> Result<(), KeyStoreError> {
        let KeyScope::Group(group) = &id.scope else {
            return Err(KeyStoreError::Malformed("only group keys have active epochs".into()));
        };

        if id.kind != KeyKind::GroupKey {
            return Err(KeyStoreError::Malformed("only group keys have active epochs".into()));
        }

        group_table_mut(self.document, group)?["active_epoch"] = value(i64::from(epoch.0));

        Ok(())
    }

    fn retire(&mut self, id: &KeyId, epoch: KeyEpoch) -> Result<(), KeyStoreError> {
        key_table_mut(self.document, id, Some(epoch))?["state"] = value("retired");
        Ok(())
    }

    fn remove(&mut self, id: &KeyId, epoch: KeyEpoch) -> Result<(), KeyStoreError> {
        let KeyScope::Group(group) = &id.scope else {
            return Err(KeyStoreError::Malformed("only epoch group keys may be removed".into()));
        };
        group_table_mut(self.document, group)?["epochs"]
            .as_table_mut()
            .ok_or_else(|| KeyStoreError::Malformed(format!("group `{group}` has no epochs table")))?
            .remove(&epoch.0.to_string());
        Ok(())
    }
}

/// The keys of `scope` in `document`, and none of the others. Planning a device
/// reads the key of each of its group addresses, and a transaction can have a
/// step for each of a thousand. That one would take half a minute if every step
/// decoded the whole file.
fn decode_scope(document: &DocumentMut, scope: &KeyScope) -> Result<KeyFile, KeyStoreError> {
    let (section, name) = match scope {
        KeyScope::Device(name) => ("device", Some(name.clone())),
        KeyScope::SerialNumber(serial) => ("certificate", Some(serial_digits(serial))),
        KeyScope::Group(name) => ("group", Some(name.clone())),
        KeyScope::IpInterface(name) | KeyScope::IpUser { interface: name, .. } => ("ip_interface", Some(name.clone())),
        KeyScope::IpBackbone => ("ip_backbone", None),
        KeyScope::Project => ("project", None),
    };

    let mut part = DocumentMut::new();
    for (key, item) in document.iter().filter(|(key, item)| item.is_value() || *key == section) {
        let Some(name) = name.as_ref().filter(|_| key == section) else {
            part.insert(key, item.clone());
            continue;
        };
        if let Some(keys) = item.get(name.as_str()) {
            part.insert(key, Item::Table(Table::from_iter([(name.as_str(), keys.clone())])));
        }
    }

    toml_edit::de::from_str(&part.to_string())
        .map_err(|error| KeyStoreError::Malformed(format!("keys.toml transaction: {error}")))
}

fn read_document_record(
    document: &DocumentMut,
    id: &KeyId,
    epoch: Option<KeyEpoch>,
) -> Result<Option<KeyRecord>, KeyStoreError> {
    let file = decode_scope(document, &id.scope)?;

    if matches!(id.scope, KeyScope::Group(_)) && epoch.is_none() {
        return Err(KeyStoreError::Malformed("a group-key record needs an epoch".into()));
    }

    file.stored(id, epoch).map(|(stored, epoch)| decode_record(id.clone(), epoch, stored.clone())).transpose()
}

fn key_table_mut<'a>(
    document: &'a mut DocumentMut,
    id: &KeyId,
    epoch: Option<KeyEpoch>,
) -> Result<&'a mut Item, KeyStoreError> {
    match (&id.scope, id.kind) {
        (KeyScope::Device(device), KeyKind::Fdsk) => device_key_table_mut(document, device, "fdsk"),
        // Of these, only the retired ones have a number.
        (_, KeyKind::ToolKey | KeyKind::BackboneKey) if let Some(KeyEpoch(number)) = epoch => {
            let item = retired_table_mut(document, id)?.entry(&number.to_string()).or_insert(Item::Table(Table::new()));
            explicit_table(item)?;

            Ok(item)
        }
        (KeyScope::Device(device), KeyKind::ToolKey) => device_key_table_mut(document, device, "tool_key"),
        (KeyScope::Device(device), KeyKind::AccessKey) => device_key_table_mut(document, device, "access_key"),
        (KeyScope::SerialNumber(serial), KeyKind::Fdsk) => {
            let certificates = explicit_table(&mut document["certificate"])?;
            let item = certificates.entry(&serial_digits(serial)).or_insert(Item::Table(Table::new()));
            explicit_table(item)?;

            Ok(item)
        }
        (KeyScope::Project, KeyKind::AccessKey) => {
            let project = explicit_table(&mut document["project"])?;
            let item = project.entry("access_key").or_insert(Item::Table(Table::new()));
            explicit_table(item)?;

            Ok(item)
        }
        (KeyScope::Group(group), KeyKind::GroupKey) => {
            let epoch = epoch.ok_or_else(|| KeyStoreError::Malformed("a group-key record needs an epoch".into()))?;
            let group = group_table_mut(document, group)?;
            let epochs = explicit_table(&mut group["epochs"])?;
            let item = epochs.entry(&epoch.0.to_string()).or_insert(Item::Table(Table::new()));
            explicit_table(item)?;

            Ok(item)
        }
        (KeyScope::IpBackbone, KeyKind::BackboneKey) => ip_backbone_key_table_mut(document, "backbone_key"),
        (KeyScope::IpInterface(interface), KeyKind::DeviceAuthenticationCode) => {
            ip_interface_key_table_mut(document, interface, "device_authentication_code")
        }
        (KeyScope::IpUser { interface, user_id }, KeyKind::IpPasswordHash) => {
            let interfaces = explicit_table(&mut document["ip_interface"])?;
            let interface = interfaces.entry(interface).or_insert(Item::Table(Table::new()));
            let interface = explicit_table(interface)?;
            let hashes = interface.entry("password_hash").or_insert(Item::Table(Table::new()));
            let hashes = explicit_table(hashes)?;
            let item = hashes.entry(&user_id.get().to_string()).or_insert(Item::Table(Table::new()));
            explicit_table(item)?;

            Ok(item)
        }
        _ => Err(KeyStoreError::Malformed("this key kind is reserved but not implemented".into())),
    }
}

/// The table with the numbered keys that `id` had before its present one.
fn retired_table_mut<'a>(document: &'a mut DocumentMut, id: &KeyId) -> Result<&'a mut Table, KeyStoreError> {
    let retired = match &id.scope {
        KeyScope::Device(device) => device_key_table_mut(document, device, "retired_tool_key")?,
        KeyScope::IpBackbone => ip_backbone_key_table_mut(document, "retired_backbone_key")?,
        _ => return Err(KeyStoreError::Malformed(format!("no retired {} is kept", kind_name(id.kind)))),
    };
    let retired = explicit_table(retired)?;
    // Only the keys in it have a heading.
    retired.set_implicit(true);

    Ok(retired)
}

fn ip_backbone_key_table_mut<'a>(document: &'a mut DocumentMut, key: &str) -> Result<&'a mut Item, KeyStoreError> {
    let backbone = explicit_table(&mut document["ip_backbone"])?;
    let item = backbone.entry(key).or_insert(Item::Table(Table::new()));
    explicit_table(item)?;

    Ok(item)
}

fn ip_interface_key_table_mut<'a>(
    document: &'a mut DocumentMut,
    interface: &str,
    key: &str,
) -> Result<&'a mut Item, KeyStoreError> {
    let interfaces = explicit_table(&mut document["ip_interface"])?;
    let interface = interfaces.entry(interface).or_insert(Item::Table(Table::new()));
    let interface = explicit_table(interface)?;
    let item = interface.entry(key).or_insert(Item::Table(Table::new()));
    explicit_table(item)?;
    Ok(item)
}

fn device_key_table_mut<'a>(
    document: &'a mut DocumentMut,
    device: &str,
    key: &str,
) -> Result<&'a mut Item, KeyStoreError> {
    let devices = explicit_table(&mut document["device"])?;
    let device = devices.entry(device).or_insert(Item::Table(Table::new()));
    let device = explicit_table(device)?;
    let item = device.entry(key).or_insert(Item::Table(Table::new()));
    explicit_table(item)?;
    Ok(item)
}

fn group_table_mut<'a>(document: &'a mut DocumentMut, group: &str) -> Result<&'a mut Table, KeyStoreError> {
    let groups = explicit_table(&mut document["group"])?;
    let group = groups.entry(group).or_insert(Item::Table(Table::new()));
    explicit_table(group)
}

fn explicit_table(item: &mut Item) -> Result<&mut Table, KeyStoreError> {
    if item.is_none() {
        *item = Item::Table(Table::new());
    }
    item.as_table_mut().ok_or_else(|| KeyStoreError::Malformed("expected a table in keys.toml".into()))
}

/// The record of a credential that was typed as `text`.
fn typed_record(id: KeyId, epoch: Option<KeyEpoch>, text: &str, origin: KeyOrigin) -> Result<KeyRecord, KeyStoreError> {
    let (value, encoding, embedded_serial, password) = match id.kind {
        KeyKind::Fdsk => {
            let decoded = parse_fdsk(text)?;
            (decoded.key, decoded.encoding, decoded.serial, None)
        }
        KeyKind::AccessKey => (SecretBytes::new(parse_access_key(text)?.to_be_bytes()), KeyEncoding::Hex, None, None),
        KeyKind::DeviceAuthenticationCode | KeyKind::IpPasswordHash => {
            parse_password(text)?;
            let key = SecretBytes::new(derive_from_password(id.kind, text)?);
            (key, KeyEncoding::Password, None, Some(SecretBytes::from(text.to_owned())))
        }
        KeyKind::ToolKey | KeyKind::GroupKey | KeyKind::BackboneKey | KeyKind::TunnellingKey => {
            (parse_key16(text)?.into(), KeyEncoding::Hex, None, None)
        }
    };
    let fingerprint = value.fingerprint();

    Ok(KeyRecord {
        metadata: KeyMetadata { id, epoch, origin, encoding, state: KeyState::Active, fingerprint },
        value,
        embedded_serial,
        password,
    })
}

fn access_key_record(device: Option<&str>, key: u32, origin: KeyOrigin) -> KeyRecord {
    let value = SecretBytes::new(key.to_be_bytes());
    let scope = device.map_or(KeyScope::Project, |device| KeyScope::Device(device.to_string()));

    KeyRecord {
        metadata: KeyMetadata {
            id: KeyId { scope, kind: KeyKind::AccessKey },
            epoch: None,
            origin,
            encoding: KeyEncoding::Hex,
            state: KeyState::Active,
            fingerprint: value.fingerprint(),
        },
        value,
        embedded_serial: None,
        password: None,
    }
}

fn decode_record(id: KeyId, epoch: Option<KeyEpoch>, stored: StoredKey) -> Result<KeyRecord, KeyStoreError> {
    if stored.kind != kind_name(id.kind) {
        return Err(KeyStoreError::Malformed(format!("key {:?} declares kind `{}`", id, stored.kind)));
    }

    let mut password = None;
    let (bytes, embedded_serial) = match stored.encoding {
        KeyEncoding::Hex => (decode_hex(&stored.value)?, None),
        KeyEncoding::KnxFdsk => {
            let decoded = parse_fdsk(&stored.value)?;
            (decoded.key().to_vec(), decoded.serial)
        }
        KeyEncoding::Binary => {
            return Err(KeyStoreError::Malformed("binary key encoding is not valid in plaintext TOML".into()));
        }
        KeyEncoding::Password => {
            let derived = derive_from_password(id.kind, &stored.value)?;
            password = Some(SecretBytes::new(stored.value.as_bytes().to_vec()));
            (derived.to_vec(), None)
        }
    };

    // The serial number is what the certificate is found by, so it has to be
    // the one that the certificate is for.
    if let KeyScope::SerialNumber(serial) = &id.scope
        && embedded_serial != Some(*serial)
    {
        return Err(KeyStoreError::Malformed(format!(
            "the certificate stored for serial number {} is not for it",
            format_serial(serial)
        )));
    }

    let value = SecretBytes::new(bytes);

    let expected = if id.kind == KeyKind::AccessKey { 4 } else { 16 };
    if value.as_slice().len() != expected {
        return Err(KeyStoreError::InvalidLength { expected, actual: value.as_slice().len() });
    }

    let fingerprint = value.fingerprint();

    Ok(KeyRecord {
        metadata: KeyMetadata {
            id,
            epoch,
            origin: stored.origin,
            encoding: stored.encoding,
            state: stored.state,
            fingerprint,
        },
        value,
        embedded_serial,
        password,
    })
}

/// The key a password stands for. Only the IP Secure device authentication
/// code and user passwords are spelled as passwords; each has its own
/// derivation.
fn derive_from_password(kind: KeyKind, password: &str) -> Result<[u8; 16], KeyStoreError> {
    if password.is_empty() {
        return Err(KeyStoreError::Malformed("a password key is empty".into()));
    }

    match kind {
        KeyKind::DeviceAuthenticationCode => Ok(derive_ip_device_authentication_code(password)),
        KeyKind::IpPasswordHash => Ok(derive_ip_user_password_hash(password)),
        other => Err(KeyStoreError::Malformed(format!("a {} cannot be spelled as a password", kind_name(other)))),
    }
}

fn parse_epoch(group: &str, value: &str) -> Result<u32, KeyStoreError> {
    value.parse().map_err(|_| KeyStoreError::Malformed(format!("group `{group}` has invalid epoch `{value}`")))
}

fn parse_ip_user_id(interface: &str, value: &str) -> Result<NonZeroU8, KeyStoreError> {
    let parsed = value.parse::<u8>().ok().and_then(NonZeroU8::new).ok_or_else(|| {
        KeyStoreError::Malformed(format!("IP interface `{interface}` has invalid password-hash user ID `{value}`"))
    })?;
    Ok(parsed)
}

fn record(
    id: KeyId,
    epoch: Option<KeyEpoch>,
    origin: KeyOrigin,
    encoding: KeyEncoding,
    state: KeyState,
    bytes: [u8; 16],
) -> KeyRecord {
    let value = SecretBytes::new(bytes);
    KeyRecord {
        metadata: KeyMetadata { id, epoch, origin, encoding, state, fingerprint: value.fingerprint() },
        value,
        embedded_serial: None,
        password: None,
    }
}

fn kind_name(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Fdsk => "fdsk",
        KeyKind::ToolKey => "tool_key",
        KeyKind::GroupKey => "group_key",
        KeyKind::DeviceAuthenticationCode => "device_authentication_code",
        KeyKind::BackboneKey => "backbone_key",
        KeyKind::IpPasswordHash => "ip_password_hash",
        KeyKind::TunnellingKey => "tunnelling_key",
        KeyKind::AccessKey => "access_key",
    }
}

fn encoding_name(encoding: KeyEncoding) -> &'static str {
    match encoding {
        KeyEncoding::Hex => "hex",
        KeyEncoding::KnxFdsk => "knx_fdsk",
        KeyEncoding::Binary => "binary",
        KeyEncoding::Password => "password",
    }
}

fn origin_name(origin: KeyOrigin) -> &'static str {
    match origin {
        KeyOrigin::Manual => "manual",
        KeyOrigin::Generated => "generated",
        KeyOrigin::Imported => "imported",
        KeyOrigin::DeviceLabel => "device_label",
    }
}

fn state_name(state: KeyState) -> &'static str {
    match state {
        KeyState::Pending => "pending",
        KeyState::Active => "active",
        KeyState::Retired => "retired",
    }
}

fn encode_record(record: &KeyRecord) -> Result<(KeyEncoding, String), KeyStoreError> {
    let hex = || record.value.as_slice().iter().map(|byte| format!("{byte:02X}")).collect();
    match (record.metadata.encoding, record.embedded_serial) {
        (KeyEncoding::KnxFdsk, Some(serial)) => {
            Ok((KeyEncoding::KnxFdsk, encode_fdsk_label(serial, record.value.key16()?)))
        }
        // Binary is an import vocabulary, not a valid plaintext spelling.
        // An FDSK without its label serial likewise cannot be reconstructed.
        (KeyEncoding::Binary | KeyEncoding::KnxFdsk, None) => Ok((KeyEncoding::Hex, hex())),
        (KeyEncoding::Hex, _) => Ok((KeyEncoding::Hex, hex())),
        (KeyEncoding::Binary, Some(_)) => Ok((KeyEncoding::Hex, hex())),
        // A key whose text is not known is kept as its bytes.
        (KeyEncoding::Password, _) => match &record.password {
            Some(password) => {
                let text = std::str::from_utf8(password.as_slice())
                    .map_err(|_| KeyStoreError::Malformed("a password key is not UTF-8".into()))?;
                Ok((KeyEncoding::Password, text.to_owned()))
            }
            None => Ok((KeyEncoding::Hex, hex())),
        },
    }
}

/// A serial number as the key of a table.
fn serial_digits(serial: &[u8; 6]) -> String {
    serial.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// The certificate of the device with `serial` and the factory key `key`, as
/// its label spells it. [`parse_fdsk`] reads it.
pub fn encode_fdsk_label(serial: [u8; 6], key: [u8; 16]) -> String {
    String::from_utf8(fdsk_string(&serial, &key).to_vec()).expect("FDSK labels are ASCII")
}

fn decode_hex(input: &str) -> Result<Vec<u8>, KeyStoreError> {
    if !input.len().is_multiple_of(2) || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(KeyStoreError::Malformed("hex key contains invalid characters or an odd number of digits".into()));
    }
    (0..input.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&input[index..index + 2], 16)
                .map_err(|_| KeyStoreError::Malformed("hex key contains invalid characters".into()))
        })
        .collect()
}

fn decode_fdsk_label(input: &str) -> Result<[u8; 23], KeyStoreError> {
    let symbols = input.bytes().filter(|byte| *byte != b'-' && !byte.is_ascii_whitespace());
    let symbols: Vec<u8> = symbols.map(decode_base32).collect::<Result<_, _>>()?;
    if symbols.len() != 36 {
        return Err(KeyStoreError::Malformed("FDSK must be 32 hex digits or the 36 characters of a KNX label".into()));
    }

    let mut decoded = [0; 23];

    for (symbol_index, symbol) in symbols.into_iter().enumerate() {
        for bit in 0..5 {
            if symbol & (1 << (4 - bit)) != 0 {
                let absolute = symbol_index * 5 + bit;
                decoded[absolute / 8] |= 1 << (7 - absolute % 8);
            }
        }
    }

    if fdsk_crc4(&decoded[..22]) != decoded[22] >> 4 {
        return Err(KeyStoreError::Malformed("FDSK label check digit does not match".into()));
    }

    Ok(decoded)
}

fn decode_base32(byte: u8) -> Result<u8, KeyStoreError> {
    match byte.to_ascii_uppercase() {
        b'A'..=b'Z' => Ok(byte.to_ascii_uppercase() - b'A'),
        b'2'..=b'7' => Ok(byte - b'2' + 26),
        _ => Err(KeyStoreError::Malformed("FDSK label contains a non-Base32 character".into())),
    }
}

fn parse_hex_array<const N: usize>(input: &str, what: &str) -> Result<[u8; N], KeyStoreError> {
    if input.len() != N * 2 || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(KeyStoreError::Malformed(format!("{what} must contain exactly {} hex digits", N * 2)));
    }

    let mut output = [0; N];

    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&input[index * 2..index * 2 + 2], 16)
            .map_err(|_| KeyStoreError::Malformed(format!("{what} contains invalid hex")))?;
    }

    Ok(output)
}

fn atomic_replace(path: &Path, contents: &str) -> Result<(), KeyStoreError> {
    let parent = path
        .parent()
        .ok_or_else(|| KeyStoreError::Persistence(format!("{} has no parent directory", path.display())))?;
    fs::create_dir_all(parent)
        .map_err(|error| KeyStoreError::Persistence(format!("cannot create {}: {error}", parent.display())))?;
    let mut suffix = [0; 8];
    getrandom::fill(&mut suffix).map_err(|error| KeyStoreError::Unavailable(format!("OS random source: {error}")))?;
    let temporary = parent.join(format!(".keys.{:016x}.tmp", u64::from_le_bytes(suffix)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(&temporary)
        .map_err(|error| KeyStoreError::Persistence(format!("cannot create {}: {error}", temporary.display())))?;
    // Until the rename, a failure leaves the old file as it was. The
    // temporary file then holds key material nobody will read, so it is
    // removed rather than left beside the store.
    let written = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("cannot write {}: {error}", temporary.display()))
        .and_then(|()| {
            fs::rename(&temporary, path).map_err(|error| format!("cannot replace {}: {error}", path.display()))
        });
    if let Err(message) = written {
        let _ = fs::remove_file(&temporary);
        return Err(KeyStoreError::Persistence(message));
    }

    // From here on the new file is in place. A failure no longer means
    // the old contents are still there, so it is reported as uncertain
    // rather than as a failed write.
    let uncertain = |error: KeyStoreError| {
        KeyStoreError::PersistenceUncertain(format!("{} was replaced, but {error}", path.display()))
    };
    enforce_private_permissions(path).map_err(uncertain)?;
    FileSync::sync_directory(parent)
        .map_err(|error| uncertain(KeyStoreError::Persistence(format!("cannot sync {}: {error}", parent.display()))))?;
    Ok(())
}

fn is_singleton_key(id: &KeyId) -> bool {
    matches!(
        (&id.scope, id.kind),
        (KeyScope::Device(_), KeyKind::Fdsk | KeyKind::ToolKey | KeyKind::AccessKey)
            | (KeyScope::SerialNumber(_), KeyKind::Fdsk)
            | (KeyScope::Project, KeyKind::AccessKey)
            | (KeyScope::IpBackbone, KeyKind::BackboneKey)
            | (KeyScope::IpInterface(_), KeyKind::DeviceAuthenticationCode)
            | (KeyScope::IpUser { .. }, KeyKind::IpPasswordHash)
    )
}

#[cfg(unix)]
fn enforce_private_permissions(path: &Path) -> Result<(), KeyStoreError> {
    let metadata = fs::metadata(path)
        .map_err(|error| KeyStoreError::Unavailable(format!("cannot inspect {}: {error}", path.display())))?;
    if !metadata.file_type().is_file() {
        return Err(KeyStoreError::Unavailable(format!("{} is not a regular key file", path.display())));
    }

    let mut permissions = metadata.permissions();

    if permissions.mode() & 0o777 != 0o600 {
        permissions.set_mode(0o600);
        fs::set_permissions(path, permissions)
            .map_err(|error| KeyStoreError::Persistence(format!("cannot protect {}: {error}", path.display())))?;
    }

    Ok(())
}

#[cfg(not(unix))]
fn enforce_private_permissions(_path: &Path) -> Result<(), KeyStoreError> {
    Ok(())
}

struct FileSync;

#[cfg(test)]
thread_local! {
    /// Makes the next directory sync on this thread fail, so that tests can
    /// reach the failure after a replacement, which no real file system
    /// produces on demand.
    static FAIL_NEXT_DIRECTORY_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl FileSync {
    fn sync_directory(path: &Path) -> std::io::Result<()> {
        #[cfg(test)]
        if FAIL_NEXT_DIRECTORY_SYNC.with(|fail| fail.replace(false)) {
            return Err(std::io::Error::other("injected directory sync failure"));
        }
        super::store::sync_directory(path)
    }
}

impl Clone for StoredKey {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind.clone(),
            encoding: self.encoding,
            value: self.value.clone(),
            origin: self.origin,
            state: self.state,
        }
    }
}

impl fmt::Debug for ProjectKeyStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("ProjectKeyStore").field("path", &self.path).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdsk_encoding_keeps_the_store_error_for_invalid_secret_width() {
        let value = SecretBytes::from([0x37; 15]);
        let record = KeyRecord {
            metadata: KeyMetadata {
                id: KeyId { scope: KeyScope::Device("button".into()), kind: KeyKind::Fdsk },
                epoch: None,
                origin: KeyOrigin::DeviceLabel,
                encoding: KeyEncoding::KnxFdsk,
                state: KeyState::Active,
                fingerprint: value.fingerprint(),
            },
            value,
            embedded_serial: Some([0; 6]),
            password: None,
        };

        let error = encode_record(&record).expect_err("FDSK labels require sixteen-byte keys");
        assert!(matches!(error, KeyStoreError::InvalidLength { expected: 16, actual: 15 }));
    }

    #[test]
    fn decoded_fdsk_debug_redacts_the_key() {
        let decoded = parse_fdsk("00112233445566778899AABBCCDDEEFF").expect("FDSK parses");
        let diagnostic = format!("{decoded:?}");
        assert!(!diagnostic.contains("00112233445566778899AABBCCDDEEFF"));
        assert!(diagnostic.contains("[REDACTED]"));
    }

    #[test]
    fn generated_tool_key_preserves_unrelated_comments() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "# keep me\nversion = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        let generated = store.generate_tool_key("button").expect("key is generated");
        assert_ne!(generated, [0; 16]);
        let rendered = fs::read_to_string(path).expect("key store reads");
        assert!(rendered.starts_with("# keep me\n"));
        assert!(rendered.contains("[device.button.tool_key]"));
        assert!(
            !format!("{store:?}").contains(&generated.iter().map(|byte| format!("{byte:02X}")).collect::<String>())
        );
    }

    #[test]
    fn a_certificate_without_a_device_is_stored_by_its_serial_number() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);

        let serial = [0x00, 0xFA, 0x12, 0x34, 0x56, 0x78];
        let (label, other) = (encode_fdsk_label(serial, [0x11; 16]), encode_fdsk_label(serial, [0x22; 16]));
        let id = KeyId { scope: KeyScope::SerialNumber(serial), kind: KeyKind::Fdsk };

        let mut put = |labels: &[&str]| store.put_certificates(labels.iter().copied(), KeyOrigin::DeviceLabel);

        put(&[&label]).expect("the label is valid");
        // The same one again is no change, but another one for the device is.
        put(&[&label]).expect("it is there already");
        assert!(matches!(put(&[&other]), Err(KeyStoreError::Conflict(conflict)) if conflict == id));
        // Digits do not say which device they are for, and then the one before
        // them is not stored either.
        let unstored = encode_fdsk_label([0x00, 0xFA, 0, 0, 0, 1], [0x33; 16]);
        assert!(put(&[&unstored, "00112233445566778899AABBCCDDEEFF"]).is_err());
        store.put_device_fdsk("button", "00112233445566778899AABBCCDDEEFF", KeyOrigin::Manual).expect("a device can");

        let reopened = ProjectKeyStore::open(&path).expect("what was written is valid");
        let read = reopened.read(&id, None).expect("the store is valid").expect("the certificate is there");
        assert_eq!(read.value.as_slice(), [0x11; 16]);
        assert!(reopened.list().expect("the store is valid").iter().any(|key| key.id == id));
        let listed = reopened.certificates().expect("the store is valid");
        let listed: Vec<_> = listed.into_iter().map(|certificate| (certificate.scope, certificate.serial)).collect();
        assert_eq!(listed, [(KeyScope::Device("button".into()), None), (id.scope.clone(), Some(serial))]);

        // One that is stored for another serial number would never be right.
        let wrong = fs::read_to_string(&path).expect("key store reads").replace("00FA12345678", "00FA12345679");
        let wrong_path = directory.path().join("wrong.toml");
        fs::write(&wrong_path, wrong).expect("fixture writes");
        assert!(ProjectKeyStore::open(&wrong_path).expect("the syntax is right").list().is_err());

        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        ProjectKeys::new(&mut document).remove(&id).expect("a certificate can go");
        assert_eq!(document.read(&id, None).expect("the store is valid"), None);
        assert!(!fs::read_to_string(&path).expect("key store reads").contains("00FA12345678"));
    }

    #[test]
    fn access_keys_are_four_bytes_per_device_or_for_the_project() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");

        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        store.put_access_key(Some("button"), "0000BEEF", KeyOrigin::Manual).expect("device key persists");
        store.put_access_key(None, "12345678", KeyOrigin::Manual).expect("project key persists");

        assert!(matches!(
            store.put_access_key(Some("button"), "0000BEEE", KeyOrigin::Manual),
            Err(KeyStoreError::Conflict(_))
        ));
        assert!(store.put_access_key(Some("relay"), "00112233445566778899AABBCCDDEEFF", KeyOrigin::Manual).is_err());

        store.replace_device_access_key("button", 0x0000_BEEE, KeyOrigin::Manual).expect("a granted key replaces");

        let reopened = ProjectKeyStore::open(&path).expect("written key store reopens");

        let device = KeyId { scope: KeyScope::Device("button".into()), kind: KeyKind::AccessKey };
        let project = KeyId { scope: KeyScope::Project, kind: KeyKind::AccessKey };
        let read = |id: &KeyId| reopened.read(id, None).expect("key reads").expect("key exists").value;
        assert_eq!(read(&device).as_slice(), [0x00, 0x00, 0xBE, 0xEE]);
        assert_eq!(read(&project).as_slice(), [0x12, 0x34, 0x56, 0x78]);

        let listed: Vec<_> = reopened.list().expect("keys list").into_iter().map(|key| key.id).collect();

        assert!(listed.contains(&device) && listed.contains(&project));

        let rendered = fs::read_to_string(path).expect("key file reads");
        assert!(rendered.contains("[device.button.access_key]") && rendered.contains("[project.access_key]"));
    }

    #[test]
    fn a_replaced_device_gets_a_new_tool_key_and_loses_its_predecessors_fdsk() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");

        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        store.put_device_fdsk("button", "00112233445566778899AABBCCDDEEFF", KeyOrigin::Manual).expect("FDSK persists");
        store
            .put_device_tool_key("button", "22222222222222222222222222222222", KeyOrigin::Manual)
            .expect("key persists");
        store.put_access_key(Some("button"), "0000BEEF", KeyOrigin::Manual).expect("access key persists");

        let key = store.replace_device("button").expect("the device is replaced");
        assert_ne!(key, [0x22; 16]);

        // The successor's certificate is taken without a conflict.
        store.put_device_fdsk("button", "FFEEDDCCBBAA99887766554433221100", KeyOrigin::Manual).expect("FDSK persists");

        let reopened = ProjectKeyStore::open(&path).expect("written key store reopens");
        let read = |kind| {
            reopened
                .read(&KeyId { scope: KeyScope::Device("button".into()), kind }, None)
                .expect("key reads")
                .map(|record| record.value)
        };

        assert_eq!(read(KeyKind::ToolKey).expect("a tool key").as_slice(), key);
        assert_eq!(read(KeyKind::Fdsk).expect("an FDSK").as_slice()[0], 0xFF);

        // What the device is locked with is the project's, not the device's.
        assert!(read(KeyKind::AccessKey).is_some());
    }

    #[test]
    fn optimistic_write_rejects_an_external_edit() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        fs::write(&path, "version = 1\nstate_id = \"different\"\n").expect("external edit writes");
        let error = store.generate_tool_key("button").expect_err("stale store is rejected");
        assert!(matches!(error, KeyStoreError::Persistence(_)));
    }

    #[test]
    fn fdsk_label_recovers_serial_and_checks_its_crc() {
        const LABEL: &str = "AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX";
        let decoded = parse_fdsk(LABEL).expect("known label decodes");
        assert_eq!(decoded.serial, Some([0x00, 0xFA, 0xDE, 0xAD, 0xBE, 0xEF]));
        assert_eq!(decoded.key(), &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
        ]);
        assert_eq!(encode_fdsk_label(decoded.serial.expect("label has serial"), *decoded.key()), LABEL);
        assert!(parse_fdsk("AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHA").is_err());
    }

    #[test]
    fn imported_binary_keys_are_persisted_as_valid_hex() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        let id = KeyId { scope: KeyScope::Device("button".into()), kind: KeyKind::ToolKey };
        let imported = record(id.clone(), None, KeyOrigin::Imported, KeyEncoding::Binary, KeyState::Active, [0x12; 16]);
        store.transaction(|transaction| transaction.put(imported)).expect("key persists");

        let reopened = ProjectKeyStore::open(&path).expect("written key store reopens");
        assert_eq!(
            reopened.read(&id, None).expect("key reads").expect("key exists").value.key16().expect("key16"),
            [0x12; 16]
        );
        assert!(fs::read_to_string(path).expect("key file reads").contains("encoding = \"hex\""));
    }

    #[test]
    fn active_group_epoch_must_point_at_an_active_key() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(
            &path,
            "version = 1\nstate_id = \"state\"\n\n[group.lighting]\nactive_epoch = 1\n\n[group.lighting.epochs.1]\nkind = \"group_key\"\nencoding = \"hex\"\nvalue = \"00112233445566778899AABBCCDDEEFF\"\norigin = \"manual\"\nstate = \"retired\"\n",
        )
        .expect("fixture writes");
        let store = ProjectKeyStore::open(path).expect("syntax opens");
        let id = KeyId { scope: KeyScope::Group("lighting".into()), kind: KeyKind::GroupKey };
        assert!(store.read(&id, None).is_err());
        assert!(store.read(&id, Some(KeyEpoch(1))).expect("historical key reads").is_some());
    }

    #[test]
    fn default_reads_reject_non_active_singleton_credentials() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        let mut document = ProjectKeyStore::create(&path, "state").expect("key store creates");
        let mut store = ProjectKeys::new(&mut document);
        let user_id = NonZeroU8::new(1).expect("user one is nonzero");
        let ids = [
            KeyId { scope: KeyScope::Device("router".into()), kind: KeyKind::Fdsk },
            KeyId { scope: KeyScope::Device("router".into()), kind: KeyKind::ToolKey },
            KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey },
            KeyId { scope: KeyScope::IpInterface("router".into()), kind: KeyKind::DeviceAuthenticationCode },
            KeyId { scope: KeyScope::IpUser { interface: "router".into(), user_id }, kind: KeyKind::IpPasswordHash },
        ];

        for (index, id) in ids.iter().cloned().enumerate() {
            let record = record(
                id,
                None,
                KeyOrigin::Manual,
                KeyEncoding::Hex,
                KeyState::Retired,
                [u8::try_from(index + 1).expect("fixture index fits"); 16],
            );
            store.transaction(|transaction| transaction.put(record)).expect("retired credential persists");
        }

        let reopened = ProjectKeyStore::open(path).expect("key store reopens");
        for id in ids {
            assert!(reopened.read(&id, None).is_err(), "a default read must not return non-active {id:?}");
        }
    }

    #[test]
    fn a_failure_after_the_replacement_is_uncertain_and_the_store_follows_the_file() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        let mut document = ProjectKeyStore::create(&path, "state").expect("key store creates");
        let mut store = ProjectKeys::new(&mut document);

        FAIL_NEXT_DIRECTORY_SYNC.with(|fail| fail.set(true));
        let outcome = store.put_device_tool_key("button", "00112233445566778899AABBCCDDEEFF", KeyOrigin::Manual);
        assert!(matches!(outcome, Err(KeyStoreError::PersistenceUncertain(_))), "{outcome:?}");

        // The file holds the new key, and the store agrees with it, so the
        // next write is accepted rather than refused as a concurrent change.
        assert!(fs::read_to_string(&path).expect("key file reads").contains("00112233445566778899AABBCCDDEEFF"));
        store
            .put_device_tool_key("dimmer", "FFEEDDCCBBAA99887766554433221100", KeyOrigin::Manual)
            .expect("the next write persists");

        // No temporary file is left beside the store.
        let names: Vec<_> = fs::read_dir(directory.path())
            .expect("directory lists")
            .map(|entry| entry.expect("entry reads").file_name())
            .collect();
        assert_eq!(names, ["keys.toml"]);
    }

    #[cfg(unix)]
    #[test]
    fn key_store_creation_and_replacement_are_private_but_open_is_read_only() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        let store = ProjectKeyStore::create(&path, "state").expect("key store creates");
        assert_eq!(fs::metadata(&path).expect("metadata reads").permissions().mode() & 0o777, 0o600);
        drop(store);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("fixture permissions change");
        let mut document = ProjectKeyStore::open(&path).expect("key store reopens");
        let mut reopened = ProjectKeys::new(&mut document);
        assert_eq!(fs::metadata(&path).expect("metadata reads").permissions().mode() & 0o777, 0o644);

        reopened
            .put_device_tool_key("button", "00112233445566778899AABBCCDDEEFF", KeyOrigin::Manual)
            .expect("replacement persists");
        assert_eq!(fs::metadata(path).expect("metadata reads").permissions().mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn opening_a_directory_does_not_remove_its_traverse_permission() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::create_dir(&path).expect("fixture directory creates");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("fixture permissions set");

        let error = ProjectKeyStore::open(&path).expect_err("directory is not a key file");

        assert!(matches!(error, KeyStoreError::Unavailable(_)));
        assert_eq!(fs::metadata(path).expect("metadata reads").permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn logical_key_identity_cannot_be_overwritten_with_different_bytes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        store
            .put_device_tool_key("button", "00112233445566778899AABBCCDDEEFF", KeyOrigin::Manual)
            .expect("first value persists");
        store
            .put_device_tool_key("button", "00112233445566778899AABBCCDDEEFF", KeyOrigin::Imported)
            .expect("equal value merges");
        let error = store
            .put_device_tool_key("button", "FFEEDDCCBBAA99887766554433221100", KeyOrigin::Manual)
            .expect_err("different value conflicts");
        assert!(matches!(error, KeyStoreError::Conflict(_)));
    }

    #[test]
    fn a_label_is_read_with_and_without_its_dashes() {
        let label = "AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX";
        let decoded = parse_fdsk(label).expect("the label is valid");

        for typed in [label.replace('-', ""), label.replace('-', " ").to_lowercase()] {
            assert_eq!(parse_fdsk(&typed).expect("the same label"), decoded, "{typed}");
        }
        assert!(parse_fdsk(&label[..40]).is_err(), "the last character is missing");
        assert!(parse_fdsk(&format!("{label}A")).is_err(), "there is one too many");
    }

    #[test]
    fn what_a_person_typed_is_replaced_and_removed_only_where_that_does_no_harm() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut store = ProjectKeyStore::create(directory.path().join("keys.toml"), "state").expect("store is made");
        let mut keys = ProjectKeys::new(&mut store);
        let of = |kind| KeyId { scope: KeyScope::Device("button".into()), kind };
        let label = "AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX";

        keys.enter(of(KeyKind::Fdsk), None, &"11".repeat(16), KeyOrigin::Manual, false).expect("nothing is there yet");
        let conflict = keys.enter(of(KeyKind::Fdsk), None, label, KeyOrigin::DeviceLabel, false);
        assert!(matches!(conflict, Err(KeyStoreError::Conflict(_))));
        keys.enter(of(KeyKind::Fdsk), None, label, KeyOrigin::DeviceLabel, true).expect("it is asked for");

        keys.enter(of(KeyKind::ToolKey), None, &"22".repeat(16), KeyOrigin::Manual, false).expect("nothing is there");
        assert!(keys.remove(&of(KeyKind::ToolKey)).is_err());

        let code = KeyId { scope: KeyScope::IpInterface("button".into()), kind: KeyKind::DeviceAuthenticationCode };
        keys.enter(code.clone(), None, "opensesame", KeyOrigin::Manual, false).expect("nothing is there yet");
        assert!(keys.enter(code.clone(), None, "Käse", KeyOrigin::Manual, true).is_err(), "not every tool can type it");
        let read = keys.read(&code, None).expect("it reads").expect("it is there");
        assert_eq!(read.value.key16_ref().expect("a key"), &derive_ip_device_authentication_code("opensesame"));

        let spelled = |store: &ProjectKeyStore, id: KeyId| {
            let credential = store.spelled([&id]).expect("the file reads").remove(0);
            credential.map(|credential| credential.text.as_str().expect("it is text").to_owned())
        };
        assert_eq!(spelled(&store, code).as_deref(), Some("opensesame"));
        assert_eq!(spelled(&store, of(KeyKind::Fdsk)).as_deref(), Some(label));

        ProjectKeys::new(&mut store).remove(&of(KeyKind::Fdsk)).expect("it can go");
        assert_eq!(spelled(&store, of(KeyKind::Fdsk)), None);
        assert_eq!(spelled(&store, of(KeyKind::ToolKey)), Some("22".repeat(16)), "the others stay");

        let before = fs::read_to_string(store.path()).expect("the file is there");
        ProjectKeys::new(&mut store).remove(&of(KeyKind::AccessKey)).expect("there is none");
        assert_eq!(fs::read_to_string(store.path()).expect("the file is there"), before);
    }

    #[test]
    fn a_replaced_tool_key_is_kept_until_the_device_has_the_new_one() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        let mut store = ProjectKeyStore::create(&path, "state").expect("store is made");
        let id = KeyId { scope: KeyScope::Device("button".into()), kind: KeyKind::ToolKey };
        let mut keys = ProjectKeys::new(&mut store);
        let enter = |keys: &mut ProjectKeys<'_>, digits: &str| {
            keys.enter(id.clone(), None, &digits.repeat(16), KeyOrigin::Manual, true).expect("a key can be changed")
        };
        let retired = |keys: &ProjectKeys<'_>| -> Vec<u8> {
            let retired = keys.retired(&id).expect("they read");
            assert!(retired.iter().all(|key| key.metadata.state == KeyState::Retired));
            retired.iter().map(|key| key.value.as_slice()[0]).collect()
        };

        enter(&mut keys, "11");
        assert!(retired(&keys).is_empty(), "there was none before it");
        enter(&mut keys, "11");
        assert!(retired(&keys).is_empty(), "it is the same one");
        enter(&mut keys, "22");
        enter(&mut keys, "33");
        assert_eq!(retired(&keys), [0x11, 0x22], "the device may hold either");
        enter(&mut keys, "11");
        assert_eq!(retired(&keys), [0x22, 0x33], "one that is used again is none");
        assert_eq!(keys.list().expect("they list").len(), 3);

        let mut store = ProjectKeyStore::open(&path).expect("the file opens again");
        assert_eq!(store.read(&id, None).expect("it reads").expect("it is there").value.as_slice()[0], 0x11);

        let mut keys = ProjectKeys::new(&mut store);
        assert!(keys.forget_retired(std::slice::from_ref(&id)).expect("they can go"));
        assert!(!keys.forget_retired(std::slice::from_ref(&id)).expect("there is none"));
        assert!(!fs::read_to_string(&path).expect("the file is there").contains("retired"));
        assert_eq!(keys.read(&id, None).expect("it reads").expect("it is there").value.as_slice()[0], 0x11);

        keys.enter(id.clone(), None, &"44".repeat(16), KeyOrigin::Manual, true).expect("a key can be changed");
        keys.replace_device("button").expect("another device takes its place");
        assert!(keys.retired(&id).expect("they read").is_empty(), "it never held them");
    }

    #[test]
    fn a_replaced_backbone_key_is_kept_until_every_router_has_the_new_one() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        let mut store = ProjectKeyStore::create(&path, "state").expect("store is made");
        let id = KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey };
        let mut keys = ProjectKeys::new(&mut store);
        let retired = |keys: &ProjectKeys<'_>| -> Vec<u8> {
            keys.retired(&id).expect("they read").iter().map(|key| key.value.as_slice()[0]).collect()
        };

        for digits in ["11", "22", "33", "11"] {
            keys.enter(id.clone(), None, &digits.repeat(16), KeyOrigin::Manual, true).expect("a key can be changed");
        }
        assert_eq!(retired(&keys), [0x22, 0x33], "the first one is in use again");
        assert_eq!(keys.replaced().expect("they read"), std::slice::from_ref(&id));
        assert_eq!(keys.list().expect("they read").len(), 3);

        // What was written reads the same.
        let mut store = ProjectKeyStore::open(&path).expect("the file is there");
        let mut keys = ProjectKeys::new(&mut store);
        assert_eq!(retired(&keys), [0x22, 0x33]);

        assert!(keys.forget_retired(std::slice::from_ref(&id)).expect("they can go"));
        assert!(!fs::read_to_string(&path).expect("the file is there").contains("retired"));
        assert_eq!(keys.read(&id, None).expect("it reads").expect("it is there").value.as_slice()[0], 0x11);
    }

    #[test]
    fn a_replaced_group_key_takes_the_next_epoch() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut store = ProjectKeyStore::create(directory.path().join("keys.toml"), "state").expect("store is made");
        let id = KeyId { scope: KeyScope::Group("lighting".into()), kind: KeyKind::GroupKey };
        let mut keys = ProjectKeys::new(&mut store);
        let enter = |keys: &mut ProjectKeys<'_>, digits: &str| {
            // Whoever enters it need not know which epoch is next.
            keys.enter(id.clone(), Some(KeyEpoch(1)), &digits.repeat(16), KeyOrigin::Manual, true)
                .expect("a key can be changed")
        };
        let state = |keys: &ProjectKeys<'_>| {
            let active = keys.read(&id, None).expect("it reads").expect("it is there");
            let retired = keys.retired(&id).expect("they read");
            let epoch = |key: &KeyRecord| key.metadata.epoch.expect("a group key has one").0;

            (epoch(&active), active.value.as_slice()[0], retired.iter().map(epoch).collect::<Vec<_>>())
        };

        enter(&mut keys, "11");
        assert_eq!(state(&keys), (1, 0x11, vec![]), "there was none before it");
        enter(&mut keys, "11");
        assert_eq!(state(&keys), (1, 0x11, vec![]), "it is the same one");
        enter(&mut keys, "22");
        assert_eq!(state(&keys), (2, 0x22, vec![1]));
        enter(&mut keys, "11");
        assert_eq!(state(&keys), (1, 0x11, vec![2]), "it is the one that the devices still have");

        for _ in 3..=10 {
            keys.renew_group_keys(["lighting"]).expect("a key can be made anew");
        }
        assert_eq!((state(&keys).0, state(&keys).2), (10, (1..10).collect()));

        assert!(keys.forget_retired(std::slice::from_ref(&id)).expect("they can go"));
        assert_eq!((state(&keys).0, state(&keys).2), (10, vec![]));
        keys.renew_group_keys(["lighting", "heating"]).expect("a key can be made anew");
        assert_eq!((state(&keys).0, state(&keys).2), (11, vec![10]));
        assert_eq!(keys.replaced().expect("they read"), std::slice::from_ref(&id), "the other one had no key before");
        assert_eq!(keys.materialize_group_keys(["heating"]).expect("nothing to do"), 0);
    }

    #[test]
    fn convenience_api_persists_fdsk_and_active_group_epoch() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        store
            .put_device_fdsk("button", "AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX", KeyOrigin::DeviceLabel)
            .expect("FDSK persists");
        store
            .put_group_key("lighting", KeyEpoch(1), "00112233445566778899AABBCCDDEEFF", KeyOrigin::Manual, true)
            .expect("group key persists");

        let fdsk = store
            .read(&KeyId { scope: KeyScope::Device("button".into()), kind: KeyKind::Fdsk }, None)
            .expect("FDSK reads")
            .expect("FDSK exists");
        assert_eq!(fdsk.embedded_serial, Some([0x00, 0xFA, 0xDE, 0xAD, 0xBE, 0xEF]));
        let group = store
            .read(&KeyId { scope: KeyScope::Group("lighting".into()), kind: KeyKind::GroupKey }, None)
            .expect("group key reads")
            .expect("group key exists");
        assert_eq!(group.metadata.epoch, Some(KeyEpoch(1)));
    }

    #[test]
    fn group_key_materialization_is_generated_once_and_remains_stable() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);

        assert_eq!(store.materialize_group_keys(["lighting", "lighting"]).expect("missing group key materializes"), 1);
        let id = KeyId { scope: KeyScope::Group("lighting".into()), kind: KeyKind::GroupKey };
        let first = store.read(&id, None).expect("group key reads").expect("group key exists");
        assert_eq!(first.metadata.epoch, Some(KeyEpoch(1)));
        assert_eq!(first.metadata.origin, KeyOrigin::Generated);
        assert_eq!(first.metadata.state, KeyState::Active);

        assert_eq!(store.materialize_group_keys(["lighting"]).expect("existing group key is retained"), 0);
        let second = ProjectKeyStore::open(&path)
            .expect("persisted key store opens")
            .read(&id, None)
            .expect("persisted group key reads")
            .expect("persisted group key exists");
        assert_eq!(second.metadata.fingerprint, first.metadata.fingerprint);
        assert_eq!(second.metadata.epoch, first.metadata.epoch);
    }

    #[test]
    fn group_key_materialization_advances_past_retained_epochs() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(
            &path,
            "version = 1\nstate_id = \"state\"\n\n[group.lighting]\nactive_epoch = 9\n\n\
             [group.lighting.epochs.4]\nkind = \"group_key\"\nencoding = \"hex\"\n\
             value = \"00112233445566778899AABBCCDDEEFF\"\norigin = \"manual\"\nstate = \"retired\"\n",
        )
        .expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);

        assert_eq!(store.materialize_group_keys(["lighting"]).expect("new epoch materializes"), 1);
        let active = store
            .read(&KeyId { scope: KeyScope::Group("lighting".into()), kind: KeyKind::GroupKey }, None)
            .expect("active key reads")
            .expect("active key exists");
        assert_eq!(active.metadata.epoch, Some(KeyEpoch(5)));
    }

    /// Generated IP Secure credentials are kept as passwords, from which
    /// their keys are derived on every read. One that exists, in whatever
    /// spelling, is kept.
    #[test]
    fn generated_ip_secure_passwords_are_kept_as_texts_and_derive_their_keys() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        let user = |id| NonZeroU8::new(id).expect("nonzero");

        store
            .put_ip_password_hash("interface", user(2), "33333333333333333333333333333333", KeyOrigin::Manual)
            .expect("password hash persists");
        let generated =
            store.materialize_ip_secure_passwords([("interface", vec![user(1), user(2)])]).expect("passwords generate");

        // The code and user 1; user 2 had a hash already.
        assert_eq!(generated, 2);
        assert_eq!(
            store.materialize_ip_secure_passwords([("interface", vec![user(1), user(2)])]).expect("nothing to do"),
            0
        );

        let reopened = ProjectKeyStore::open(&path).expect("written store reopens");
        let read = |id: KeyId| reopened.read(&id, None).expect("key reads").expect("key exists");

        let code =
            read(KeyId { scope: KeyScope::IpInterface("interface".into()), kind: KeyKind::DeviceAuthenticationCode });
        let code_text = String::from_utf8(code.password.as_ref().expect("a password").as_slice().to_vec())
            .expect("a password is UTF-8");
        assert_eq!(code.metadata.encoding, KeyEncoding::Password);
        assert_eq!(code_text.len(), PASSWORD_LENGTH);
        assert!(code_text.bytes().all(|byte| PASSWORD_ALPHABET.contains(&byte)));
        assert_eq!(code.value.as_slice(), derive_ip_device_authentication_code(&code_text));

        let first = read(KeyId {
            scope: KeyScope::IpUser { interface: "interface".into(), user_id: user(1) },
            kind: KeyKind::IpPasswordHash,
        });
        let first_text = String::from_utf8(first.password.as_ref().expect("a password").as_slice().to_vec())
            .expect("a password is UTF-8");
        assert_eq!(first.value.as_slice(), derive_ip_user_password_hash(&first_text));

        let second = read(KeyId {
            scope: KeyScope::IpUser { interface: "interface".into(), user_id: user(2) },
            kind: KeyKind::IpPasswordHash,
        });
        assert_eq!(second.metadata.encoding, KeyEncoding::Hex);
        assert!(second.password.is_none());

        let rendered = fs::read_to_string(&path).expect("key file reads");
        assert!(rendered.contains("encoding = \"password\""));
        assert!(rendered.contains(&format!("value = \"{first_text}\"")));
    }

    /// Only the IP Secure credentials a person types can be spelled as a
    /// password.
    #[test]
    fn a_tool_key_is_no_password() {
        assert!(derive_from_password(KeyKind::ToolKey, "secret").is_err());
        assert!(derive_from_password(KeyKind::IpPasswordHash, "").is_err());
    }

    #[test]
    fn ip_secure_credentials_have_typed_non_colliding_scopes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("keys.toml");
        fs::write(&path, "version = 1\nstate_id = \"state\"\n").expect("fixture writes");
        let mut document = ProjectKeyStore::open(&path).expect("key store opens");
        let mut store = ProjectKeys::new(&mut document);
        let user = NonZeroU8::new(1).expect("user one is nonzero");

        store
            .put_ip_backbone_key("11111111111111111111111111111111", KeyOrigin::Manual)
            .expect("backbone key persists");
        store
            .put_ip_device_authentication_code("router", "22222222222222222222222222222222", KeyOrigin::Manual)
            .expect("DAC persists");
        store
            .put_ip_password_hash("router", user, "33333333333333333333333333333333", KeyOrigin::Manual)
            .expect("password hash persists");

        let reopened = ProjectKeyStore::open(&path).expect("written store reopens");
        let records = reopened.list().expect("records list");
        assert_eq!(records.len(), 3);
        assert!(
            reopened
                .read(&KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey }, None)
                .expect("backbone reads")
                .is_some()
        );
        assert!(
            reopened
                .read(
                    &KeyId { scope: KeyScope::IpInterface("router".into()), kind: KeyKind::DeviceAuthenticationCode },
                    None,
                )
                .expect("DAC reads")
                .is_some()
        );
        assert!(
            reopened
                .read(
                    &KeyId {
                        scope: KeyScope::IpUser { interface: "router".into(), user_id: user },
                        kind: KeyKind::IpPasswordHash,
                    },
                    None,
                )
                .expect("hash reads")
                .is_some()
        );

        let rendered = fs::read_to_string(path).expect("key file reads");
        assert!(rendered.contains("[ip_backbone.backbone_key]"));
        assert!(rendered.contains("[ip_interface.router.device_authentication_code]"));
        assert!(rendered.contains("[ip_interface.router.password_hash.1]"));
    }
}
