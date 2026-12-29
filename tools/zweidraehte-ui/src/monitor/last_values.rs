//! What was last sent to each group address.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use zweidraehte_client::GroupAddress;
use zweidraehte_dissect::{Destination, Dissector, Severity, Value};
use zweidraehte_editor::monitor::{Event, Openings, Recording};

/// The last value of each group address since the recording was cleared, also
/// if its telegram was dropped.
///
/// They are kept as they were sent, since what they mean changes with the
/// project.
#[derive(Default)]
pub struct LastValues {
    values: BTreeMap<GroupAddress, Value>,
    /// The first entry that is still to be looked at.
    next: u64,
    revision: u64,
}

impl LastValues {
    pub fn clear(&mut self) {
        self.values.clear();
        self.next = 0;
        self.revision += 1;
    }

    /// Go through the recording again, whose telegrams may be readable now.
    pub fn restart(&mut self) {
        self.next = 0;
    }

    /// Look at what was recorded since, for about `limit` at the most. Returns
    /// whether that is done.
    pub fn follow(&mut self, recording: &Recording, openings: &Openings, limit: Duration) -> bool {
        self.next = self.next.max(recording.dropped());

        let start = Instant::now();
        while openings.has_reached(self.next) {
            let index = (self.next - recording.dropped()) as usize;
            let Some(entry) = recording.get(index) else { return true };

            if let Event::Frame(telegram) = &entry.event {
                let dissection = telegram.dissect(Dissector::default().with_opening(openings.get(self.next)));

                // A damaged one says nothing, and neither does one that the
                // devices ignore, such as a repeated one of Data Secure.
                let is_valid = dissection.findings.iter().all(|finding| finding.kind.severity() <= Severity::Note);
                if let (true, Some(Destination::Group(group)), Some(value)) =
                    (is_valid, dissection.summary.destination, dissection.summary.value)
                {
                    self.values.insert(group, value);
                    self.revision += 1;
                }
            }
            self.next += 1;

            if start.elapsed() >= limit {
                return false;
            }
        }

        true
    }

    pub fn get(&self, group: GroupAddress) -> Option<&Value> {
        self.values.get(&group)
    }

    /// Counts up whenever there may be other values.
    pub fn revision(&self) -> u64 {
        self.revision
    }
}
