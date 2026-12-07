//! Programming state established by the current task.
//!
//! Stages update the record as they complete, so a failed task can report which
//! changes took effect before the error.
//!
//! A stage does not set flags. It says what it proved
//! ([`Record::address_loaded`], [`Record::holds_key`],
//! [`Record::application_loaded`]), and the record knows what that means
//! for the state the project keeps. So each proof has one meaning, however
//! many stages make it.

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_util::secret::SecretBytes;

use super::differential::DifferentialRecord;
use super::security::DeviceKeys;
use super::{LoadError, LoadWarning, TaskOutcome};
use crate::options::DownloadOptions;
use crate::state::{DeviceProgrammingState, LoadedKey};

/// State and observations accumulated during a device task.
pub struct Record {
    state: DeviceProgrammingState,
    warnings: Vec<LoadWarning>,
    supplied_access_key: Option<u32>,
    supplied_fdsk: Option<SecretBytes>,
    /// The keys of a device that replaces the one the project loaded, once
    /// the caller accepted it: they stand for the project's for the rest
    /// of the task.
    replaced: Option<DeviceKeys>,
    /// Routing APDU limits collected by the device link and transferred to the
    /// record at task completion.
    coupler_lengths: Vec<(IndividualAddress, u16)>,
    /// Whether the application stages began for a device with no serial
    /// number on record. What they read of it is for their own use until
    /// they complete; the number the address stage found the device by is
    /// on record before they begin.
    serial_unrecorded: bool,
    /// The device's quirks. Every part of the task that may act on one
    /// gets a clone, and they share the log of those acted on.
    quirks: crate::QuirkSet,
}

// ================================================================================
// From the first state to the outcome
// ================================================================================

impl Record {
    pub(super) fn starting_from(state: DeviceProgrammingState, quirks: crate::QuirkSet) -> Self {
        Self {
            state,
            warnings: Vec::new(),
            supplied_access_key: None,
            supplied_fdsk: None,
            replaced: None,
            coupler_lengths: Vec::new(),
            serial_unrecorded: false,
            quirks,
        }
    }

    /// The outcome of a task that ended with `result`.
    ///
    /// A load that fails in its application stages records no serial
    /// number for a device that had none on record: the device was not
    /// loaded, and the number belongs to the record of a loaded device. A
    /// number that replaced a recorded one stays, since the caller
    /// confirmed the replacement.
    // TODO: a device without device security whose serial number differs
    // from the recorded one has the new one recorded by a failed load too.
    pub(super) fn ended<T>(mut self, result: Result<T, LoadError>) -> TaskOutcome<T> {
        if result.is_err() && self.serial_unrecorded {
            self.state.serial_number = None;
        }

        TaskOutcome {
            state: self.state,
            warnings: self.warnings,
            supplied_access_key: self.supplied_access_key,
            supplied_fdsk: self.supplied_fdsk,
            coupler_lengths: self.coupler_lengths,
            result,
        }
    }
}

// ================================================================================
// What is on record
// ================================================================================

impl Record {
    /// Device state confirmed so far.
    pub(super) fn state(&self) -> &DeviceProgrammingState {
        &self.state
    }

    /// Recorded device serial number, excluding the all-zero value used when a
    /// device has no serial number.
    pub(super) fn known_serial(&self) -> Option<[u8; 6]> {
        self.state.serial_number.filter(|serial| *serial != [0; 6])
    }

    /// The device's quirks, sharing the task's log of those acted on.
    pub(super) fn quirks(&self) -> &crate::QuirkSet {
        &self.quirks
    }

    /// Credentials assigned to a replacement device.
    pub(super) fn replaced(&self) -> Option<DeviceKeys> {
        self.replaced
    }
}

// ================================================================================
// Address and medium
// ================================================================================

impl Record {
    /// The device answers at the configured address.
    pub(super) fn address_loaded(&mut self) {
        self.state.individual_address_loaded = true;
    }

    /// With its address, its domain and whatever else of it the task
    /// loaded, the device holds its medium configuration.
    pub(super) fn medium_configuration_loaded(&mut self) {
        self.state.medium_config_loaded = true;
    }

    /// The task's connection to the device carried APDUs of `max_apdu`.
    pub(super) fn connection_carried(&mut self, max_apdu: u16) {
        self.state.used_max_apdu = Some(max_apdu);
    }

    /// Record the reported routing APDU limits.
    pub(super) fn couplers_reported(&mut self, lengths: Vec<(IndividualAddress, u16)>) {
        self.coupler_lengths = lengths;
    }
}

// ================================================================================
// Identity
// ================================================================================

impl Record {
    /// The device reported `serial`.
    pub(super) fn serial_reported(&mut self, serial: [u8; 6]) {
        self.state.serial_number = Some(serial);
    }

    /// The device now at the address is the one `serial` names, or one
    /// that names itself by none: the reading replaces the record.
    pub(super) fn serial_on_record(&mut self, serial: Option<[u8; 6]>) {
        self.state.serial_number = serial;
    }

    /// The device said how wide its association table entries are.
    pub(super) fn association_entries(&mut self, size: u8) {
        self.state.association_entry_size = Some(size);
    }

    /// The device answering with serial number `current` replaces the one
    /// the project loaded. What the project recorded of the predecessor is
    /// forgotten: the key it was left with and everything it had loaded,
    /// which the replacement holds none of.
    pub(super) fn replaced_by(&mut self, current: [u8; 6]) {
        self.state.loaded_key = LoadedKey::Unknown;
        self.state.individual_address_loaded = false;
        self.state.medium_config_loaded = false;
        self.state.application_program_loaded = false;
        self.state.parameters_loaded = false;
        self.state.communication_part_loaded = false;
        self.state.serial_number = Some(current);
    }

    /// The keys of the replacement stand for the project's from here on.
    pub(super) fn replacement_keys(&mut self, keys: DeviceKeys) {
        self.replaced = Some(keys);
    }
}

// ================================================================================
// Security and access
// ================================================================================

impl Record {
    /// The device runs without an active tool key: its security is off.
    pub(super) fn runs_plainly(&mut self) {
        self.state.loaded_key = LoadedKey::None;
    }

    /// The device answers under `key`, which is its tool key now.
    pub(super) fn holds_key(&mut self, key: [u8; 16]) {
        self.state.loaded_key = LoadedKey::Key(SecretBytes::from(key));
    }

    /// The key the device was left with is no longer known to be its key.
    pub(super) fn key_unknown(&mut self) {
        self.state.loaded_key = LoadedKey::Unknown;
    }

    /// The device's sending sequence number was raised: `last_valid` is
    /// the last one its receivers may take it to have sent.
    pub(super) fn sequence_raised(&mut self, last_valid: u64) {
        self.state.last_valid_sequence = Some(last_valid);
    }

    /// The device answered under `fdsk`, which the caller handed over: it
    /// is the device's for good, and the caller's to keep.
    pub(super) fn fdsk_supplied(&mut self, fdsk: [u8; 16]) {
        self.supplied_fdsk = Some(fdsk.into());
    }

    /// Access key supplied by the caller and accepted by the device, if any.
    pub(super) fn access_key_supplied(&mut self, key: Option<u32>) {
        self.supplied_access_key = key;
    }
}

// ================================================================================
// The application
// ================================================================================

impl Record {
    /// The product is configured some other way than over the bus, so
    /// nothing of the project is pending for its device: it counts as
    /// loaded in full.
    pub(super) fn nothing_to_load(&mut self) {
        self.state.individual_address_loaded = true;
        self.state.medium_config_loaded = true;
        self.state.application_program_loaded = true;
        self.state.parameters_loaded = true;
        self.state.communication_part_loaded = true;
    }

    /// The application stages begin. What they read of a device that has
    /// no serial number on record is theirs until they complete.
    pub(super) fn application_stages_begin(&mut self) {
        self.serial_unrecorded = self.state.serial_number.is_none();
    }

    /// Mark the selected parts as loaded after successful completion of `options`.
    pub(super) fn application_loaded(&mut self, options: DownloadOptions) {
        self.state.medium_config_loaded = true;

        if options.intersects(
            DownloadOptions::FULL_APPLICATION | DownloadOptions::PARAMETERS | DownloadOptions::GROUP_COMMUNICATION,
        ) {
            self.state.application_program_loaded = true;
        }

        if options.contains(DownloadOptions::PARAMETERS) {
            self.state.parameters_loaded = true;
        }

        if options.contains(DownloadOptions::GROUP_COMMUNICATION) {
            self.state.communication_part_loaded = true;
        }
    }

    /// Differential image from the last parameter download, if one is available for
    /// reuse.
    pub(super) fn differential(&mut self, recorded: Option<DifferentialRecord>) {
        self.state.differential = recorded;
    }

    /// Mark the application as unloaded and discard its differential image.
    pub(super) fn application_unloaded(&mut self) {
        self.state.application_program_loaded = false;
        self.state.parameters_loaded = false;
        self.state.communication_part_loaded = false;
        self.state.differential = None;
    }

    /// The device is back at its unloaded address. The slot is free for
    /// any device: the next one loaded there is not a replacement of this
    /// one.
    pub(super) fn network_configuration_unloaded(&mut self) {
        self.state.individual_address_loaded = false;
        self.state.medium_config_loaded = false;
        self.state.serial_number = None;
    }
}

// ================================================================================
// Warnings
// ================================================================================

impl Record {
    pub(super) fn warn(&mut self, warning: LoadWarning) {
        self.warnings.push(warning);
    }

    pub(super) fn warn_all(&mut self, warnings: impl IntoIterator<Item = LoadWarning>) {
        self.warnings.extend(warnings);
    }

    /// Report each applied quirk as a warning when a task that modifies the device
    /// finishes, including on failure. Read-only tasks omit these warnings.
    pub(super) fn report_quirks(&mut self) {
        let applied = self.quirks.applied();

        self.warnings.extend(applied.into_iter().map(LoadWarning::QuirkApplied));
    }
}
