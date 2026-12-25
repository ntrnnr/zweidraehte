//! Key identity and provenance shared by configuration and deployment evidence.
//!
//! These values carry no filesystem authority. Credential access, transactions
//! and persistence errors belong to `storage`.

use std::num::NonZeroU8;

use serde::{Deserialize, Serialize};
use zweidraehte_proto::dpt::KNXSerialNumber;
use zweidraehte_util::secret::SecretBytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    Fdsk,
    ToolKey,
    GroupKey,
    DeviceAuthenticationCode,
    BackboneKey,
    IpPasswordHash,
    TunnellingKey,
    /// The 4-byte key a BCU grants an access level for. A device's own key
    /// wins over the project's.
    AccessKey,
}

impl KeyKind {
    /// Whether another credential can take the place of a stored one.
    ///
    /// A certificate or an access key only says what a device has, so a wrong
    /// one is put right. An IP Secure password is written by the next load. So
    /// is a tool key, but the device only takes it from whoever knows the one
    /// it holds, so the old one stays in the project as [`KeyState::Retired`]
    /// until then. A group key is in use between devices, which understand each
    /// other again when all of them are loaded with the new one. The new one is
    /// another epoch, and the record of each device says which epoch it has.
    // TODO: changing the backbone key of loaded routers, which needs an order in
    // which all of them are loaded.
    pub const fn is_replaceable(self) -> bool {
        matches!(
            self,
            Self::Fdsk
                | Self::ToolKey
                | Self::GroupKey
                | Self::AccessKey
                | Self::DeviceAuthenticationCode
                | Self::IpPasswordHash
        )
    }

    /// Whether a stored one can be forgotten. What saving a project generates
    /// where it is missing would only come back as another one.
    pub const fn is_removable(self) -> bool {
        matches!(self, Self::Fdsk | Self::AccessKey)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum KeyScope {
    Project,
    Device(String),
    /// A device that the project knows by its serial number only: it has the
    /// certificate and does not say yet which of its devices this is.
    SerialNumber([u8; 6]),
    Group(String),
    IpBackbone,
    IpInterface(String),
    IpUser {
        interface: String,
        user_id: NonZeroU8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyId {
    pub scope: KeyScope,
    pub kind: KeyKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyEpoch(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyOrigin {
    Manual,
    Generated,
    Imported,
    DeviceLabel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyEncoding {
    Hex,
    KnxFdsk,
    Binary,
    /// The text a person types, from which the key is derived: an IP
    /// Secure device authentication code or user password. The record
    /// keeps the text ([`KeyRecord::password`]) so it can be handed on.
    Password,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    Pending,
    Active,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMetadata {
    pub id: KeyId,
    pub epoch: Option<KeyEpoch>,
    pub origin: KeyOrigin,
    pub encoding: KeyEncoding,
    pub state: KeyState,
    pub fingerprint: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    pub metadata: KeyMetadata,
    pub value: SecretBytes,
    /// Serial embedded in a KNX FDSK label, when that spelling was used.
    pub embedded_serial: Option<[u8; 6]>,
    /// The text `value` was derived from, when the key is spelled as a
    /// password ([`KeyEncoding::Password`]).
    pub password: Option<SecretBytes>,
}

pub fn format_serial(serial: &[u8; 6]) -> String {
    KNXSerialNumber::from(*serial).to_string()
}
