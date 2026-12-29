//! What came of bringing the stored sequence numbers of devices up to date.
//!
//! Each device keeps its result, so that one that failed among many is found,
//! and still there after the next one was asked.

use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_client::IndividualAddress;
use zweidraehte_editor::monitor::{Inspection, InspectionState, SequenceBehind, SynchronizedSequences};

#[derive(Default)]
pub struct Synchronization {
    /// The devices with a key.
    secured: BTreeSet<IndividualAddress>,
    outcomes: BTreeMap<IndividualAddress, Outcome>,
}

/// What a device last said about its sequence numbers.
pub enum Outcome {
    Synchronized(SynchronizedSequences),
    Behind(SequenceBehind),
    Failed(String),
}

impl Synchronization {
    /// Take over which devices have a key. With other ones it is another project,
    /// whose devices can have the same addresses.
    pub fn know(&mut self, secured: BTreeSet<IndividualAddress>) {
        if self.secured != secured {
            self.outcomes.clear();
            self.secured = secured;
        }
    }

    pub fn outcome(&self, device: IndividualAddress) -> Option<&Outcome> {
        self.outcomes.get(&device)
    }

    /// Take what became of a request to `device`. Any of them can fail because
    /// the number of the device is too low.
    pub fn take(&mut self, device: IndividualAddress, inspection: &Inspection, is_synchronizing: bool) {
        let outcome = match (&inspection.state, inspection.behind, inspection.sequences) {
            (InspectionState::Failed(_), Some(behind), _) => Outcome::Behind(behind),
            (InspectionState::Failed(reason), None, _) if is_synchronizing => Outcome::Failed(reason.clone()),
            (InspectionState::Done, _, Some(sequences)) => Outcome::Synchronized(sequences),
            _ => return,
        };

        self.outcomes.insert(device, outcome);
    }

    /// Whether `device` takes nothing until its lower number is accepted.
    pub fn is_behind(&self, device: IndividualAddress) -> bool {
        matches!(self.outcomes.get(&device), Some(Outcome::Behind(_)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(behind: Option<SequenceBehind>) -> Inspection {
        let mut inspection = Inspection::default();
        inspection.state = InspectionState::Failed("nothing answers".to_owned());
        inspection.behind = behind;

        inspection
    }

    #[test]
    fn a_device_keeps_its_outcome_while_others_are_asked() {
        let [button, actuator, sensor] = [1, 2, 3].map(|last| IndividualAddress::new(1, 1, last));
        let behind = SequenceBehind { serial: [0, 0xFA, 0, 0, 0, 1], reported: 5 };
        let mut synchronization = Synchronization::default();
        synchronization.know([button, actuator, sensor].into());

        synchronization.take(button, &failed(None), true);
        // Any request finds out about the lower number.
        synchronization.take(actuator, &failed(Some(behind)), false);
        // This says nothing about the numbers.
        synchronization.take(sensor, &failed(None), false);
        assert!(matches!(&synchronization.outcomes[&button], Outcome::Failed(reason) if reason == "nothing answers"));
        assert!(synchronization.is_behind(actuator));
        assert!(!synchronization.outcomes.contains_key(&sensor));

        synchronization.know([button, actuator, sensor].into());
        assert!(synchronization.is_behind(actuator), "nothing changed");
        synchronization.know([actuator].into());
        assert!(!synchronization.is_behind(actuator), "it can be a device of another project");
    }
}
