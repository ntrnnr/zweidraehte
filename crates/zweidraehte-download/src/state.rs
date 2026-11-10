//! Recorded device state used to plan subsequent programming tasks.
//!
//! The load task reads and updates this state; the project persists it per
//! device. Updates are staged by operation, not atomic for a whole request:
//! a successful connection already shows the individual address is loaded,
//! while the application flags change only when the procedure completes.

use zweidraehte_util::secret::SecretBytes;

/// One device's programming state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceProgrammingState {
    pub individual_address_loaded: bool,
    /// Medium configuration (IP, RF, PL) as the last completed download set
    /// it.
    pub medium_config_loaded: bool,
    pub application_program_loaded: bool,
    pub parameters_loaded: bool,
    pub communication_part_loaded: bool,
    /// The serial number the device last reported.
    pub serial_number: Option<[u8; 6]>,
    /// The largest APDU the last connection to the device carried.
    pub used_max_apdu: Option<u16>,
    /// Last tool key known to be active on the device.
    pub loaded_key: LoadedKey,
    /// The association table row width (2 or 4) the device reported, where
    /// its mask leaves the width to the device (System B).
    pub association_entry_size: Option<u8>,
    /// The last secure sequence number the device is known to have sent,
    /// as its receivers' replay protection knows it. Commissioning Data
    /// Secure raises the device's sending sequence number above it.
    pub last_valid_sequence: Option<u64>,
    // TODO: the saved image and differential stamp, the device's own
    // maximum APDU, MAC and routing APDU and the last download time, as
    // later stages read them.
}

/// Recorded state of the device's Data Secure tool key.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum LoadedKey {
    /// Never established, or forgotten after the device was replaced.
    #[default]
    Unknown,
    /// The device runs without an active tool key: security is off.
    None,
    Key(SecretBytes),
}

impl LoadedKey {
    /// The key, when one is known to be active.
    pub fn key(&self) -> Option<&[u8; 16]> {
        match self {
            Self::Key(key) => key.key16_ref().ok(),
            Self::Unknown | Self::None => None,
        }
    }
}

impl std::fmt::Debug for LoadedKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => formatter.write_str("Unknown"),
            Self::None => formatter.write_str("None"),
            Self::Key(_) => formatter.write_str("Key([REDACTED])"),
        }
    }
}

// ================================================================================
// Persistence
// ================================================================================

impl DeviceProgrammingState {
    /// The project's record of this state. The loaded key is recorded by
    /// its fingerprint; the key itself belongs in the key store.
    pub fn to_record(&self) -> zweidraehte_project::DeviceProgrammingRecord {
        let mut record = zweidraehte_project::DeviceProgrammingRecord::default();
        self.update_record(&mut record);

        record
    }

    /// Bring `record` up to this state. What only the project records (the
    /// address and the loaded builds) is left for the caller.
    pub fn update_record(&self, record: &mut zweidraehte_project::DeviceProgrammingRecord) {
        use zweidraehte_project::LoadedKeyRecord;
        record.individual_address_loaded = self.individual_address_loaded;
        record.medium_config_loaded = self.medium_config_loaded;
        record.application_program_loaded = self.application_program_loaded;
        record.parameters_loaded = self.parameters_loaded;
        record.communication_part_loaded = self.communication_part_loaded;
        record.serial_number = self.serial_number;
        record.used_max_apdu = self.used_max_apdu;
        record.association_entry_size = self.association_entry_size;
        record.loaded_key = match &self.loaded_key {
            LoadedKey::Unknown => LoadedKeyRecord::Unknown,
            LoadedKey::None => LoadedKeyRecord::None,
            LoadedKey::Key(key) => LoadedKeyRecord::Key { fingerprint: key.fingerprint() },
        };
    }

    /// The state a record describes. `resolve` finds a key by fingerprint;
    /// a key it no longer finds is unknown again, so the next load tries
    /// every candidate.
    pub fn from_record(
        record: &zweidraehte_project::DeviceProgrammingRecord,
        resolve: impl FnOnce(&[u8; 32]) -> Option<SecretBytes>,
    ) -> Self {
        use zweidraehte_project::LoadedKeyRecord;
        Self {
            individual_address_loaded: record.individual_address_loaded,
            medium_config_loaded: record.medium_config_loaded,
            application_program_loaded: record.application_program_loaded,
            parameters_loaded: record.parameters_loaded,
            communication_part_loaded: record.communication_part_loaded,
            serial_number: record.serial_number,
            used_max_apdu: record.used_max_apdu,
            association_entry_size: record.association_entry_size,
            // Sequence observations live beside the record, not in it.
            last_valid_sequence: None,
            loaded_key: match record.loaded_key {
                LoadedKeyRecord::Unknown => LoadedKey::Unknown,
                LoadedKeyRecord::None => LoadedKey::None,
                LoadedKeyRecord::Key { fingerprint } => {
                    resolve(&fingerprint).map_or(LoadedKey::Unknown, LoadedKey::Key)
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_name_keys_by_fingerprint_and_forget_unresolvable_ones() {
        let key = SecretBytes::from([0x42u8; 16]);
        let state = DeviceProgrammingState {
            application_program_loaded: true,
            serial_number: Some([0, 0xFA, 0, 0, 0, 1]),
            loaded_key: LoadedKey::Key(key.clone()),
            ..Default::default()
        };
        let record = state.to_record();
        assert_eq!(record.loaded_key, zweidraehte_project::LoadedKeyRecord::Key { fingerprint: key.fingerprint() });

        // The serialized record carries no key bytes.
        let json = serde_json::to_string(&record).expect("records serialize");
        assert!(!json.contains("66,66,66"));

        assert_eq!(DeviceProgrammingState::from_record(&record, |_| Some(key.clone())), state);

        let forgotten = DeviceProgrammingState::from_record(&record, |_| None);
        assert_eq!(forgotten.loaded_key, LoadedKey::Unknown);
        assert!(forgotten.application_program_loaded);
    }
}
