//! Mutable project facts and the events that update them.
//!
//! The state records sequence observations, recovery facts, and exact evidence
//! from completed commissioning. Programming indicators are derived by comparing
//! that evidence with a freshly compiled desired manifest and are never stored.
//! Filesystem persistence and journal replay belong to the `storage` module.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SenderIdentity {
    ManagedSerial(String),
    UnmanagedAddress(String),
}

// JSON requires object keys to be strings. Sender identities occur both as
// event values and as keys in the compact snapshot's SIAT maps, so one stable
// tagged string representation must serve both places.
impl Serialize for SenderIdentity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::ManagedSerial(serial) => serializer.serialize_str(&format!("serial:{serial}")),
            Self::UnmanagedAddress(address) => serializer.serialize_str(&format!("ia:{address}")),
        }
    }
}

impl<'de> Deserialize<'de> for SenderIdentity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        if let Some(serial) = encoded.strip_prefix("serial:") {
            return Ok(Self::ManagedSerial(serial.to_string()));
        }

        if let Some(address) = encoded.strip_prefix("ia:") {
            return Ok(Self::UnmanagedAddress(address.to_string()));
        }

        Err(de::Error::custom("sender identity needs a serial: or ia: prefix"))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSequenceObservation {
    /// The device's next outgoing secure sequence number (PID 59).
    pub outgoing_next: u64,
    /// Last-valid values observed in the device's live SIAT, keyed by sender.
    pub siat_last_valid: BTreeMap<SenderIdentity, u64>,
}

/// Derived view for the five programming columns ETS exposes per device.
///
/// This is deliberately not durable state. The client creates it by comparing
/// the compiler's current manifest with successfully established evidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeviceProgrammingStatus {
    pub individual_address: bool,
    pub application_program: bool,
    pub parameters: bool,
    pub group_communication: bool,
    pub medium_configuration: bool,
}

impl DeviceProgrammingStatus {
    pub const ALL: Self = Self {
        individual_address: true,
        application_program: true,
        parameters: true,
        group_communication: true,
        medium_configuration: true,
    };

    pub const NONE: Self = Self {
        individual_address: false,
        application_program: false,
        parameters: false,
        group_communication: false,
        medium_configuration: false,
    };

    pub const fn is_complete(self) -> bool {
        self.individual_address
            && self.application_program
            && self.parameters
            && self.group_communication
            && self.medium_configuration
    }
}

/// Compiler-owned sections which ETS exposes as programming state.
mod credentials;
pub use credentials::{CredentialCommitment, semantic_fingerprint};

/// What a device holds after its last load, as the load task recorded it.
///
/// Updates are staged by operation: a failed load still records what it
/// established before failing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProgrammingRecord {
    pub individual_address_loaded: bool,
    pub medium_config_loaded: bool,
    pub application_program_loaded: bool,
    pub parameters_loaded: bool,
    pub communication_part_loaded: bool,
    pub serial_number: Option<[u8; 6]>,
    pub used_max_apdu: Option<u16>,
    pub loaded_key: LoadedKeyRecord,
    /// The association table row width the device reported (System B).
    #[serde(default)]
    pub association_entry_size: Option<u8>,
    /// The individual address the device was given, while it holds one.
    #[serde(default)]
    pub individual_address: Option<[u8; 2]>,
    /// For each loaded part, the SHA-256 of the build that last loaded it,
    /// as an offline build of the project computes it. A part that changes
    /// the bytes a download writes changes its hash. A part missing here was
    /// never loaded by the load task, or was unloaded.
    #[serde(default)]
    pub loaded_builds: BTreeMap<LoadedPart, [u8; 32]>,
    /// The project credentials the loaded builds carried (tool key, group
    /// keys), by identity and commitment. A device with a group key of an
    /// earlier epoch does not understand those with the present one.
    #[serde(default)]
    pub loaded_credentials: Vec<CredentialCommitment>,
    /// What the last download that loaded parameters recorded for the next
    /// partial one to build on, where the device's mask keeps a download
    /// stamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub differential: Option<DifferentialRecord>,
    /// When the last load that went through ended, whatever part it loaded,
    /// in seconds since the Unix epoch (UTC). A load that fails and an unload
    /// leave it as it is. Nothing is decided by it, it is for the user only.
    /// Records made before it existed do not have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_at: Option<i64>,
    /// The record is what the file said that the project was imported from.
    /// Another tool loaded the device, and this project has not since. Its
    /// first load or unload here makes the record one of its own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_imported: bool,
}

/// A download's stamp and where the image that goes with it is kept.
///
/// The image may hold key material, so it stays out of the journal: its
/// bytes are in image files beside the state (Intel HEX, one per memory
/// area), and the record names each file by the SHA-256 of its text. A
/// file that is missing or does not hash to its record makes the whole
/// record void.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialRecord {
    pub stamp: Vec<StampedObjectRecord>,
    /// The image files by name, such as `object-3` or `memory`.
    pub images: BTreeMap<String, ImageFileRecord>,
}

/// The segments of one interface object's memory control block table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampedObjectRecord {
    pub object: u8,
    pub segments: Vec<StampedSegmentRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampedSegmentRecord {
    /// Whether the device protects the segment by a checksum.
    pub protected: bool,
    pub checksum: u16,
}

/// One image file of a differential record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageFileRecord {
    /// The SHA-256 of the file's text, in hex.
    pub sha256: String,
    /// The image's segments in this area, as `(start, size)`. The file
    /// holds the bytes the image owns; the rest of a segment is not the
    /// image's.
    pub segments: Vec<(u32, u32)>,
    /// The bytes of the file the image owns only some bits of, as
    /// `(address, mask)` with the mask in hex: a set bit is the image's.
    /// The file holds such a byte whole; this says which of its bits count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partial: Vec<(u32, String)>,
}

impl DeviceProgrammingRecord {
    /// Stands in [`Self::loaded_builds`] for a build that nobody can make
    /// again: another tool loaded the application, and the project has changed
    /// since. It is no hash of a build, so it never equals one.
    pub const UNKNOWN_BUILD: [u8; 32] = [0; 32];

    /// Whether the device holds its address and a completely loaded
    /// application with a known build. A record of nothing loaded does not
    /// count: a load that failed early records the same.
    pub fn is_completely_loaded(&self) -> bool {
        self.individual_address_loaded
            && self.application_program_loaded
            && self.parameters_loaded
            && self.communication_part_loaded
            && self.loaded_builds.contains_key(&LoadedPart::Application)
    }
}

/// A part of a device's configuration that a download loads on its own,
/// as the build for its download options covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadedPart {
    /// Everything a full application download writes.
    Application,
    Parameters,
    GroupCommunication,
    MediumConfiguration,
}

/// The Data Secure tool key a device was left with. The key itself stays
/// in the key store; the record names it by its fingerprint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LoadedKeyRecord {
    #[default]
    Unknown,
    /// Security is off; no tool key is active.
    None,
    Key {
        fingerprint: [u8; 32],
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutableProjectState {
    pub version: u32,
    pub state_id: String,
    /// Set while sequence state is being reconstructed from receivers. A
    /// project in this state may inspect the bus but must not originate a
    /// secure telegram until recovery is completed explicitly.
    #[serde(default)]
    pub recovery_required: bool,
    /// One sending counter for every secure telegram emitted by this client.
    pub client_next: u64,
    #[serde(default)]
    pub sender_floors: BTreeMap<SenderIdentity, u64>,
    #[serde(default)]
    pub devices: BTreeMap<String, DeviceSequenceObservation>,
    /// The programming state of each device the load task programmed.
    #[serde(default)]
    pub programming: BTreeMap<String, DeviceProgrammingRecord>,
    #[serde(default)]
    pub inconsistent_devices: Vec<String>,
    /// How long an APDU each coupler passes on, by project device, as the
    /// coupler last reported: when it was loaded, or when it was asked on
    /// the way to a device behind it. A task that passes a coupler listed
    /// here does not ask it again.
    ///
    /// Kept beside the programming records and not in them: a coupler
    /// that was only asked has no record, and a record with nothing loaded
    /// would say something about it that nobody found out.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub routing_apdu_lengths: BTreeMap<String, u16>,
    /// The width of each device's association table entries as the device
    /// last said it when asked without being loaded: by a comparison. A
    /// load records it in its record instead, which takes precedence.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub association_entry_sizes: BTreeMap<String, u8>,
    /// The width the user chose for a device's offline builds, which serves
    /// only until the device itself said one. Only the device can say it
    /// (03/05/01 §4.3.23: the type of its `PID_TABLE`), and a tool asks
    /// only where it reads or writes the table.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub chosen_association_entry_sizes: BTreeMap<String, u8>,
}

impl MutableProjectState {
    pub fn new(state_id: String) -> Self {
        Self {
            version: 2,
            state_id,
            recovery_required: false,
            client_next: 1,
            sender_floors: BTreeMap::new(),
            devices: BTreeMap::new(),
            programming: BTreeMap::new(),
            inconsistent_devices: Vec::new(),
            routing_apdu_lengths: BTreeMap::new(),
            association_entry_sizes: BTreeMap::new(),
            chosen_association_entry_sizes: BTreeMap::new(),
        }
    }

    /// The number of the last secured telegram that `sender` is known to have
    /// sent, whoever saw it: the project itself, or a receiver whose table was
    /// read and may be ahead of that.
    pub fn last_sent(&self, sender: &SenderIdentity) -> Option<u64> {
        let own = match sender {
            SenderIdentity::ManagedSerial(serial) => self.devices.get(serial),
            SenderIdentity::UnmanagedAddress(_) => None,
        };
        let own = own.map(|observed| observed.outgoing_next.saturating_sub(1));
        let received = self.devices.values().filter_map(|observed| observed.siat_last_valid.get(sender).copied());

        own.into_iter().chain(self.sender_floors.get(sender).copied()).chain(received).max().filter(|last| *last > 0)
    }

    pub fn programming(&self, device: &str) -> Option<&DeviceProgrammingRecord> {
        self.programming.get(device)
    }

    /// The width of `device`'s association table entries for its offline
    /// builds: what the device said ([`Self::said_association_entry_size`]),
    /// else what the user chose. `None` leaves a build the narrow rows,
    /// which the project shows as assumed.
    pub fn association_entry_size(&self, device: &str) -> Option<u8> {
        self.said_association_entry_size(device).or_else(|| self.chosen_association_entry_sizes.get(device).copied())
    }

    /// The width `device` itself said: in its last load's record, else
    /// when it was last compared.
    pub fn said_association_entry_size(&self, device: &str) -> Option<u8> {
        self.programming(device)
            .and_then(|record| record.association_entry_size)
            .or_else(|| self.association_entry_sizes.get(device).copied())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProjectEvent {
    AdvanceClient {
        next: u64,
    },
    ObserveSender {
        sender: SenderIdentity,
        last_valid: u64,
    },
    ObserveDeviceOutgoing {
        serial: String,
        next: u64,
    },
    ObserveDeviceSiat {
        serial: String,
        sender: SenderIdentity,
        last_valid: u64,
    },
    /// A legacy commissioner's outcome. Journals written before the load
    /// task may hold it; replay ignores it, and nothing writes it.
    #[serde(skip_serializing)]
    RecordCommissioningOutcome,
    /// Replace a device's programming state with what a load left.
    RecordProgrammingState {
        device: String,
        record: DeviceProgrammingRecord,
    },
    MarkInconsistent {
        devices: Vec<String>,
    },
    /// The coupler `device` reported how long an APDU it passes on. The
    /// last report stands: a coupler may be replaced by one that passes
    /// on less.
    ObserveRoutingApduLength {
        device: String,
        length: u16,
    },
    /// `device` said how wide its association table entries are, when it
    /// was compared.
    ObserveAssociationEntrySize {
        device: String,
        size: u8,
    },
    /// The user chose how wide `device`'s association table entries are,
    /// 2 or 4 octets, for its offline builds until the device says it.
    ChooseAssociationEntrySize {
        device: String,
        size: u8,
    },
    /// The project deleted `device`: what was recorded under its name goes.
    /// A device given the name later starts with nothing recorded. The
    /// sequence counters observed by serial number stay; they belong to the
    /// hardware, wherever it is next used.
    ForgetDevice {
        device: String,
    },
    BeginRecovery,
    CompleteRecovery,
}

#[cfg(test)]
mod v2_tests {
    use super::*;

    #[test]
    fn sender_identities_are_valid_json_map_keys() {
        let state = MutableProjectState {
            sender_floors: BTreeMap::from([
                (SenderIdentity::ManagedSerial("00FA:00000001".into()), 12),
                (SenderIdentity::UnmanagedAddress("1.1.250".into()), 34),
            ]),
            ..MutableProjectState::new("test-state".into())
        };

        let encoded = serde_json::to_string(&state).expect("state serializes");
        let decoded: MutableProjectState = serde_json::from_str(&encoded).expect("state deserializes");

        assert_eq!(decoded, state);
        assert_eq!(decoded.version, 2);
    }

    #[test]
    fn the_last_sent_number_is_the_highest_that_anybody_saw() {
        let button = SenderIdentity::ManagedSerial("00FA:00000001".into());
        let observed = |outgoing_next, received| DeviceSequenceObservation {
            outgoing_next,
            siat_last_valid: BTreeMap::from([(button.clone(), received)]),
        };
        let mut state = MutableProjectState::new("test-state".into());
        assert_eq!(state.last_sent(&button), None);

        // The next number of the button is 12, so it sent 11.
        state.devices.insert("00FA:00000001".into(), observed(12, 0));
        assert_eq!(state.last_sent(&button), Some(11));

        state.devices.insert("00FA:00000002".into(), observed(90, 20));
        assert_eq!(state.last_sent(&button), Some(20), "a receiver saw a later one");
    }

    #[test]
    fn sender_identity_rejects_object_form() {
        let encoded = r#"{"kind":"managed_serial","value":"00FA:00000001"}"#;
        assert!(serde_json::from_str::<SenderIdentity>(encoded).is_err());
    }
}
