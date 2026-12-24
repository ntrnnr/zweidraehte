//! Asking for the programming status of the draft and taking the answer.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::mpsc::{Receiver, TryRecvError};

use zweidraehte_client::cli::SecurityArgs;
use zweidraehte_project::ProjectDeviceId;

use super::ProjectEditor;
use crate::error_message;
use crate::status::{StatusCalculation, StatusJob, StatusMessage, spawn};
use crate::worker::{ProgrammingOperation, ProgrammingScope};

/// What a calculation needs besides the project.
#[derive(Clone, Copy, Default)]
pub struct StatusInputs<'a> {
    pub security: Option<&'a SecurityArgs>,
    /// Master Data for products that bring none.
    pub master_data: Option<&'a Path>,
}

/// What [`ProjectEditor::poll_status`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusPoll {
    Unchanged,
    Progress,
    /// The status of `devices` devices is there, of which `unbuildable`
    /// could not be built offline.
    Calculated {
        devices: usize,
        unbuildable: usize,
    },
    /// [`StatusCalculation::error`] says why.
    Failed,
}

impl ProjectEditor {
    /// The running calculation, or the one that failed last.
    pub fn status(&self) -> Option<&StatusCalculation> {
        self.status.as_ref()
    }

    /// Calculate the status of the draft on another thread, and what a
    /// download of each of the devices in `planned` would do. An answer to an
    /// earlier request is not waited for any more.
    pub fn refresh_status(&mut self, inputs: StatusInputs<'_>, planned: &BTreeSet<ProjectDeviceId>) {
        let total = self.draft.devices.values().filter(|device| device.active).count() + 1;
        let messages = spawn(StatusJob {
            project_path: self.path.clone(),
            security: inputs.security.cloned(),
            master_data: inputs.master_data.map(Path::to_owned),
            draft: (self.draft.clone(), self.saved.clone()),
            cache: self.cache.clone(),
            planned: planned.clone(),
        });

        self.await_status(messages, total);
    }

    /// Wait for the answer of a calculation in `total` steps.
    ///
    /// The receiver belongs to this one request: what a calculation of an
    /// older draft still sends has nowhere to arrive.
    pub(super) fn await_status(&mut self, messages: Receiver<StatusMessage>, total: usize) {
        self.invalidate_status();
        self.status = Some(StatusCalculation {
            current: "Opening project status inputs".into(),
            completed: 0,
            total,
            error: None,
            messages,
        });
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn await_fixture_status(&mut self, messages: Receiver<StatusMessage>, total: usize) {
        self.await_status(messages, total);
    }

    /// Forget any calculation of the status. The last one that was calculated
    /// is only kept as such.
    pub fn invalidate_status(&mut self) {
        self.outdated = self.snapshot.take().or(self.outdated.take());
        self.plans.clear();
        self.status = None;
    }

    /// Put away a calculation that failed.
    pub fn dismiss_status(&mut self) {
        if self.status.as_ref().is_some_and(|status| status.error.is_some()) {
            self.status = None;
        }
    }

    /// Take what the calculation has sent since the last call.
    pub fn poll_status(&mut self) -> StatusPoll {
        let Some(status) = &mut self.status else { return StatusPoll::Unchanged };

        if status.error.is_some() {
            return StatusPoll::Unchanged;
        }

        let mut poll = StatusPoll::Unchanged;

        let result = loop {
            match status.messages.try_recv() {
                Ok(StatusMessage::Progress { label, completed, total }) => {
                    status.current = label;
                    status.completed = completed;
                    status.total = total;
                    poll = StatusPoll::Progress;
                }
                Ok(StatusMessage::Planned { plans, cache, loaded_at, imported }) => {
                    self.plans = plans;
                    self.loaded_at = loaded_at;
                    self.imported = imported;
                    self.cache = cache;
                    poll = StatusPoll::Progress;
                }
                Ok(StatusMessage::Done(result)) => break result,
                Err(TryRecvError::Empty) => return poll,
                Err(TryRecvError::Disconnected) => {
                    break Err("programming-status worker stopped without returning a result".into());
                }
            }
        };

        // The files may have changed while their status was calculated.
        let result = result.and_then(|outcome| {
            outcome.snapshot.verify_current().map_err(|error| error_message(&error))?;

            Ok(outcome)
        });

        match result {
            Ok(outcome) => {
                let view = outcome.snapshot.view();
                let poll = StatusPoll::Calculated { devices: view.statuses.len(), unbuildable: view.unbuildable.len() };

                self.cache = outcome.cache;
                self.snapshot = Some(outcome.snapshot);
                self.outdated = None;
                self.secured = outcome.secured;
                self.status = None;

                poll
            }
            Err(error) => {
                status.error = Some(error);
                self.outdated = None;

                StatusPoll::Failed
            }
        }
    }

    /// What `operation` would change, as a line for the operator before it
    /// is started. The parts of a device are named as its status names them.
    pub fn programming_effect(&self, operation: ProgrammingOperation, scope: &ProgrammingScope) -> String {
        const UNKNOWN: &str = "Programming status is not available yet";

        match operation {
            ProgrammingOperation::All => return "Will update: Adr Prg Par Grp Cfg".into(),
            ProgrammingOperation::Application => return "Will update: Prg Par Grp Cfg".into(),
            ProgrammingOperation::IndividualAddress => return "Will update: Adr".into(),
            ProgrammingOperation::OverwriteIndividualAddress => {
                return "Will update: Adr; secure consumers become Grp-stale".into();
            }
            ProgrammingOperation::Partial => {}
        }

        let devices: Vec<_> = match scope {
            ProgrammingScope::Device(device) => vec![device],
            ProgrammingScope::Affected => {
                self.draft.devices.values().filter(|device| device.is_on_bus()).map(|device| &device.id).collect()
            }
        };

        // One unknown device makes the whole answer unknown.
        let Some(statuses) =
            devices.into_iter().map(|device| self.programming_status(device)).collect::<Option<Vec<_>>>()
        else {
            return UNKNOWN.into();
        };

        let stale: Vec<_> = [
            ("Adr", statuses.iter().any(|status| !status.individual_address)),
            ("Prg", statuses.iter().any(|status| !status.application_program)),
            ("Par", statuses.iter().any(|status| !status.parameters)),
            ("Grp", statuses.iter().any(|status| !status.group_communication)),
            ("Cfg", statuses.iter().any(|status| !status.medium_configuration)),
        ]
        .into_iter()
        .filter_map(|(label, is_stale)| is_stale.then_some(label))
        .collect();

        if stale.is_empty() {
            return "No stale project data is currently known".into();
        }

        format!("Will update stale: {}", stale.join(" "))
    }
}
