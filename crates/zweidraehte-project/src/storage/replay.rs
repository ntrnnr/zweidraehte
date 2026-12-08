//! Journal validation and replay belong to the writer. Shared snapshots and
//! evidence retain their serialization without exposing mutation operations.

use crate::keys::KeyKind;
use crate::state::{CredentialCommitment, MutableProjectState, ProjectEvent};

impl MutableProjectState {
    /// Refuse a programming record whose credential commitments are
    /// malformed, or whose group key differs from one any device was loaded
    /// with: key rotation is not supported. Refuse a chosen entry width
    /// other than the two a device can have.
    pub(super) fn validate_event(&self, event: &ProjectEvent) -> Result<(), String> {
        if let ProjectEvent::ChooseAssociationEntrySize { size, .. } = event
            && !matches!(size, 2 | 4)
        {
            return Err(format!("association table entries are 2 or 4 octets wide, not {size}"));
        }

        let ProjectEvent::RecordProgrammingState { record, .. } = event else { return Ok(()) };

        let proofs = &record.loaded_credentials;
        CredentialCommitment::validate_set(proofs)?;

        for proof in proofs.iter().filter(|proof| proof.id.kind == KeyKind::GroupKey) {
            if self
                .programming
                .values()
                .flat_map(|record| &record.loaded_credentials)
                .any(|old| old.id == proof.id && old != proof)
            {
                return Err("conflicting deployed group-key commitments; key rotation is unsupported".into());
            }
        }

        Ok(())
    }

    pub(super) fn apply(&mut self, event: &ProjectEvent) {
        match event {
            ProjectEvent::AdvanceClient { next } => self.client_next = self.client_next.max(*next),
            ProjectEvent::ObserveSender { sender, last_valid } => {
                self.sender_floors
                    .entry(sender.clone())
                    .and_modify(|old| *old = (*old).max(*last_valid))
                    .or_insert(*last_valid);
            }
            ProjectEvent::ObserveDeviceOutgoing { serial, next } => {
                self.devices.entry(serial.clone()).or_default().outgoing_next =
                    self.devices.get(serial).map_or(*next, |old| old.outgoing_next.max(*next));
            }
            ProjectEvent::ObserveDeviceSiat { serial, sender, last_valid } => {
                let table = &mut self.devices.entry(serial.clone()).or_default().siat_last_valid;
                table.entry(sender.clone()).and_modify(|old| *old = (*old).max(*last_valid)).or_insert(*last_valid);
            }
            // Superseded by the load task's programming records.
            ProjectEvent::RecordCommissioningOutcome => {}
            ProjectEvent::RecordProgrammingState { device, record } => {
                // A device whose last load completed is no longer in doubt
                // from an earlier batch.
                if record.is_completely_loaded() {
                    self.inconsistent_devices.retain(|candidate| candidate != device);
                }

                self.programming.insert(device.clone(), record.clone());
            }
            ProjectEvent::MarkInconsistent { devices } => {
                for device in devices {
                    if !self.inconsistent_devices.contains(device) {
                        self.inconsistent_devices.push(device.clone());
                    }
                }

                self.inconsistent_devices.sort();
            }
            ProjectEvent::ObserveRoutingApduLength { device, length } => {
                self.routing_apdu_lengths.insert(device.clone(), *length);
            }
            ProjectEvent::ObserveAssociationEntrySize { device, size } => {
                self.association_entry_sizes.insert(device.clone(), *size);
            }
            ProjectEvent::ChooseAssociationEntrySize { device, size } => {
                self.chosen_association_entry_sizes.insert(device.clone(), *size);
            }
            ProjectEvent::ForgetDevice { device } => {
                self.association_entry_sizes.remove(device);
                self.chosen_association_entry_sizes.remove(device);
                self.programming.remove(device);
                self.inconsistent_devices.retain(|candidate| candidate != device);
                self.routing_apdu_lengths.remove(device);
            }
            ProjectEvent::BeginRecovery => self.recovery_required = true,
            ProjectEvent::CompleteRecovery => self.recovery_required = false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KeyId, KeyScope};
    use crate::state::DeviceProgrammingRecord;

    fn group_key(commitment: u8) -> CredentialCommitment {
        CredentialCommitment {
            id: KeyId { kind: KeyKind::GroupKey, scope: KeyScope::Group("floor:light".into()) },
            epoch: None,
            commitment: [commitment; 32],
        }
    }

    fn record(credentials: Vec<CredentialCommitment>) -> ProjectEvent {
        ProjectEvent::RecordProgrammingState {
            device: "relay".into(),
            record: DeviceProgrammingRecord { loaded_credentials: credentials, ..Default::default() },
        }
    }

    #[test]
    fn an_observed_entry_width_serves_until_a_load_records_one() {
        let mut state = MutableProjectState::new("state".into());

        assert_eq!(state.association_entry_size("relay"), None);

        state.apply(&ProjectEvent::ObserveAssociationEntrySize { device: "relay".into(), size: 4 });

        assert_eq!(state.association_entry_size("relay"), Some(4), "a comparison's answer serves");

        let loaded = DeviceProgrammingRecord { association_entry_size: Some(2), ..Default::default() };
        state.apply(&ProjectEvent::RecordProgrammingState { device: "relay".into(), record: loaded });

        assert_eq!(state.association_entry_size("relay"), Some(2), "a load's record takes precedence");

        state.apply(&ProjectEvent::ForgetDevice { device: "relay".into() });

        assert_eq!(state.association_entry_size("relay"), None);
        assert!(state.association_entry_sizes.is_empty());
    }

    #[test]
    fn a_chosen_entry_width_serves_until_the_device_says_one() {
        let mut state = MutableProjectState::new("state".into());
        let chosen = ProjectEvent::ChooseAssociationEntrySize { device: "relay".into(), size: 4 };
        assert!(state.validate_event(&chosen).is_ok());

        state.apply(&chosen);

        assert_eq!(state.association_entry_size("relay"), Some(4), "the choice serves offline builds");
        assert_eq!(state.said_association_entry_size("relay"), None, "a choice is not what the device said");

        state.apply(&ProjectEvent::ObserveAssociationEntrySize { device: "relay".into(), size: 2 });

        assert_eq!(state.association_entry_size("relay"), Some(2), "what the device said takes precedence");

        state.apply(&ProjectEvent::ForgetDevice { device: "relay".into() });

        assert!(state.chosen_association_entry_sizes.is_empty());

        let odd = ProjectEvent::ChooseAssociationEntrySize { device: "relay".into(), size: 3 };
        assert!(state.validate_event(&odd).is_err(), "no device has 3-octet entries");
    }

    #[test]
    fn a_changed_group_key_cannot_be_recorded() {
        let mut state = MutableProjectState::new("state".into());
        state.apply(&record(vec![group_key(7)]));

        assert!(state.validate_event(&record(vec![group_key(7)])).is_ok());
        assert!(state.validate_event(&record(vec![group_key(8)])).is_err());
    }

    #[test]
    fn a_couplers_last_report_of_what_it_passes_on_stands() {
        let mut state = MutableProjectState::new("state".into());
        let observe = |length| ProjectEvent::ObserveRoutingApduLength { device: "coupler".into(), length };
        state.apply(&observe(254));
        state.apply(&observe(55));

        assert_eq!(state.routing_apdu_lengths.get("coupler"), Some(&55));

        // It makes no programming record: nothing is known to be loaded
        // into a coupler that was only asked.
        assert!(state.programming("coupler").is_none());

        // A state written before couplers were remembered has none.
        let mut encoded = serde_json::to_value(MutableProjectState::new("old".into())).expect("state serializes");
        assert!(encoded.get("routing_apdu_lengths").is_none());

        encoded.as_object_mut().expect("a state is an object").remove("routing_apdu_lengths");

        let decoded: MutableProjectState = serde_json::from_value(encoded).expect("an older state reads");

        assert!(decoded.routing_apdu_lengths.is_empty());

        // And the event reads back as it is journaled.
        let journaled = serde_json::to_string(&observe(55)).expect("the event serializes");
        assert_eq!(journaled, r#"{"event":"observe_routing_apdu_length","device":"coupler","length":55}"#);
        assert_eq!(serde_json::from_str::<ProjectEvent>(&journaled).expect("the event reads"), observe(55));
    }

    #[test]
    fn a_complete_load_clears_an_earlier_inconsistency() {
        let mut state = MutableProjectState::new("state".into());
        state.apply(&ProjectEvent::MarkInconsistent { devices: vec!["relay".into()] });

        let partial = DeviceProgrammingRecord { individual_address_loaded: true, ..Default::default() };
        state.apply(&ProjectEvent::RecordProgrammingState { device: "relay".into(), record: partial });

        assert_eq!(state.inconsistent_devices, ["relay"]);

        let loaded = DeviceProgrammingRecord {
            individual_address_loaded: true,
            application_program_loaded: true,
            parameters_loaded: true,
            communication_part_loaded: true,
            loaded_builds: [(crate::state::LoadedPart::Application, [1; 32])].into(),
            ..Default::default()
        };
        state.apply(&ProjectEvent::RecordProgrammingState { device: "relay".into(), record: loaded });

        assert!(state.inconsistent_devices.is_empty());

        // A record of nothing loaded may come from a load that failed early.
        state.apply(&ProjectEvent::MarkInconsistent { devices: vec!["relay".into()] });

        let nothing = DeviceProgrammingRecord::default();
        state.apply(&ProjectEvent::RecordProgrammingState { device: "relay".into(), record: nothing });

        assert_eq!(state.inconsistent_devices, ["relay"]);
    }

    #[test]
    fn legacy_commissioning_outcomes_are_read_and_ignored() {
        let line = r#"{"event":"record_commissioning_outcome","device":"relay","outcome":{"kind":"unloaded","preserve_network_configuration":true,"serial":null}}"#;
        let event: ProjectEvent = serde_json::from_str(line).expect("a legacy outcome still parses");

        assert_eq!(event, ProjectEvent::RecordCommissioningOutcome);

        let mut state = MutableProjectState::new("state".into());
        let before = state.clone();
        state.apply(&event);

        assert_eq!(state, before);
    }
}
