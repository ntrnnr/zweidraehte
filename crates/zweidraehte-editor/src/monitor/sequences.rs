//! Sequence numbers for the telegrams that the monitor secures.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use zweidraehte_client::IndividualAddress;
use zweidraehte_client::security::SeqNumberStore;
use zweidraehte_commissioning::{ProjectCommissioningSession, ProjectSeqStore};
use zweidraehte_project::ProjectStore;

use super::lock;
use crate::Result;

/// The counters of the project that the monitor belongs to at the time.
///
/// There is one counter for all that this program sends (03/03/07 §5.3.1). With
/// a second one, a device that heard the higher numbers would ignore the
/// others. So there are none without a project.
///
/// The project is locked for each number alone. The monitor goes on for hours,
/// and the project has to be saved and programmed meanwhile.
#[derive(Clone, Default)]
pub(super) struct ProjectSequences(Arc<Mutex<Option<PathBuf>>>);

impl ProjectSequences {
    pub(super) fn set_project(&self, path: Option<&Path>) {
        let mut project = lock(&self.0);

        if project.as_deref() != path {
            *project = path.map(Path::to_owned);
        }
    }

    fn with<T>(&self, operation: impl FnOnce(&mut ProjectSeqStore) -> std::io::Result<T>) -> std::io::Result<T> {
        let project = lock(&self.0).clone();
        let project = project.ok_or_else(|| std::io::Error::other("no project is open"))?;
        let open = || -> Result<_> { Ok(ProjectCommissioningSession::begin(ProjectStore::open(project)?)?) };
        let session = open().map_err(std::io::Error::other)?;

        operation(&mut session.sequence_store())
    }

    /// The next number for what we send, and the next one that is taken from the
    /// device with `serial`, to show them.
    pub(super) fn next(&self, serial: Option<&[u8; 6]>) -> std::io::Result<(u64, Option<u64>)> {
        self.with(|store| Ok((store.load_client_seq(), serial.map(|serial| store.load_device_seq(serial)))))
    }

    /// What is only looked at. Nothing is accepted or sent because of it, as
    /// the reservation that follows fails as well.
    fn look(&self, operation: impl FnOnce(&ProjectSeqStore) -> u64) -> u64 {
        self.with(|store| Ok(operation(store))).unwrap_or_else(|error| {
            log::warn!("The sequence numbers of the project cannot be read: {error}");

            1
        })
    }
}

impl SeqNumberStore for ProjectSequences {
    fn load_client_seq(&self) -> u64 {
        self.look(SeqNumberStore::load_client_seq)
    }

    fn save_client_seq(&mut self, next: u64) -> std::io::Result<()> {
        self.with(|store| store.save_client_seq(next))
    }

    fn reserve_client_seq(&mut self, floor: u64) -> std::io::Result<u64> {
        self.with(|store| store.reserve_client_seq(floor))
    }

    fn reserve_management_client_seq(&mut self, floor: u64) -> std::io::Result<u64> {
        self.with(|store| store.reserve_management_client_seq(floor))
    }

    fn load_device_seq(&self, serial: &[u8; 6]) -> u64 {
        self.look(|store| store.load_device_seq(serial))
    }

    fn save_device_seq(&mut self, serial: &[u8; 6], next: u64) -> std::io::Result<()> {
        self.with(|store| store.save_device_seq(serial, next))
    }

    fn load_sender_seq(&self, ia: IndividualAddress) -> u64 {
        self.look(|store| store.load_sender_seq(ia))
    }

    fn save_sender_seq(&mut self, ia: IndividualAddress, next: u64) -> std::io::Result<()> {
        self.with(|store| store.save_sender_seq(ia, next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::bench;

    #[test]
    fn a_number_is_taken_from_the_project_that_is_open_then() {
        let (_directory, editor) = bench();
        let sequences = ProjectSequences::default();
        let mut store = sequences.clone();
        assert!(store.reserve_client_seq(1).is_err(), "there is no project");

        sequences.set_project(Some(editor.path()));
        assert_eq!(store.reserve_client_seq(500).expect("the project has a counter"), 500);
        assert_eq!(store.reserve_client_seq(1).expect("the project has a counter"), 501);

        // Programming has the project for itself, and goes on with the next.
        let open = || ProjectStore::open(editor.path()).expect("it opens");
        let session = ProjectCommissioningSession::begin(open()).expect("the project is free in between");
        assert!(store.reserve_client_seq(1).is_err());
        assert_eq!(session.sequence_store().reserve_client_seq(1).expect("it has the project"), 502);
        drop(session);
        assert_eq!(store.reserve_client_seq(1).expect("it is free again"), 503);

        sequences.set_project(None);
        assert!(store.reserve_client_seq(1).is_err());
    }
}
