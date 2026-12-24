//! The programming status of a project's devices, calculated on a thread
//! of its own: it loads every product and compiles every download.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use zweidraehte_client::cli::SecurityArgs;
use zweidraehte_commissioning::{ProgrammingSnapshot, ProjectStatusCache, ProjectStatusRequest};
use zweidraehte_project::{AuthoredProject, LoadedKeyRecord, ProjectDeviceId};

use crate::error_message;
use crate::product::{DownloadPlan, recorded_image};

pub(crate) struct StatusJob {
    pub project_path: PathBuf,
    pub master_data: Option<PathBuf>,
    pub security: Option<SecurityArgs>,
    /// The edited project, and the saved source it started from.
    pub draft: (AuthoredProject, String),
    pub cache: ProjectStatusCache,
    /// The devices shown, whose downloads are planned from the same inputs
    /// as the statuses.
    pub planned: BTreeSet<ProjectDeviceId>,
}

/// A calculation of the programming status, while it runs or after it
/// failed.
pub struct StatusCalculation {
    /// What is being done.
    pub current: String,
    pub completed: usize,
    pub total: usize,
    pub error: Option<String>,
    pub(crate) messages: Receiver<StatusMessage>,
}

impl StatusCalculation {
    /// How far the calculation is, in percent.
    pub fn percent(&self) -> u16 {
        if self.total == 0 {
            return 0;
        }

        ((self.completed as f64 / self.total as f64) * 100.0).clamp(0.0, 100.0) as u16
    }
}

pub struct StatusOutcome {
    pub snapshot: ProgrammingSnapshot,
    pub cache: ProjectStatusCache,
    /// Devices whose last successful programming established Data Secure.
    pub secured: BTreeSet<ProjectDeviceId>,
}

/// What the thread of a calculation reports.
pub enum StatusMessage {
    Progress {
        label: String,
        completed: usize,
        total: usize,
    },
    /// The downloads of the devices that were asked for. The products read
    /// for them come along, so that a status that fails after this does not
    /// have the next calculation read them again.
    Planned {
        plans: BTreeMap<ProjectDeviceId, Arc<DownloadPlan>>,
        cache: ProjectStatusCache,
        /// When each device was last loaded, as its record says it. This does
        /// not wait for the status either.
        loaded_at: BTreeMap<ProjectDeviceId, i64>,
        /// The devices whose record is of the project they were imported from.
        imported: BTreeSet<ProjectDeviceId>,
    },
    Done(Result<Box<StatusOutcome>, String>),
}

pub(crate) fn spawn(mut job: StatusJob) -> Receiver<StatusMessage> {
    let (tx, rx) = channel();

    std::thread::spawn(move || {
        let result = calculate(&mut job, &tx);
        let _ = tx.send(StatusMessage::Done(result.map(Box::new)));
    });

    rx
}

fn calculate(job: &mut StatusJob, tx: &Sender<StatusMessage>) -> Result<StatusOutcome, String> {
    let mut request = ProjectStatusRequest::new(&job.project_path);
    request.draft = Some((&job.draft.0, &job.draft.1));
    request.master_data = job.master_data.as_deref();
    request.keyring_path = job.security.as_ref().and_then(SecurityArgs::keyring_path);

    let inputs = job
        .cache
        .load(
            request,
            || job.security.as_ref().map_or(Ok(None), SecurityArgs::load_keyring).map_err(Into::into),
            |id, completed, total| {
                let _ = tx.send(StatusMessage::Progress {
                    label: format!("Loading product for {id}"),
                    completed,
                    total: total + 1,
                });
            },
        )
        .map_err(|error| error_message(&error))?;
    // The editor's own preview device has no project keys, secure peers or
    // topology, so it cannot know the desired security mode. Plan the
    // downloads here, from the inputs a download uses. A failure is shown in
    // place of the plan, and is never a failed status calculation.
    //
    // The plans are sent ahead of the status, which fails as a whole where
    // one device lacks a key. That says nothing about the others.
    let mut plans = BTreeMap::new();
    for id in &job.planned {
        let _ = tx.send(StatusMessage::Progress {
            label: format!("Planning the download of {id}"),
            completed: inputs.products().len(),
            total: inputs.products().len() + 1,
        });

        let builds = inputs.device_builds(id).map_err(|error| error_message(&error));
        let plan = DownloadPlan::new(builds, recorded_image(inputs.store(), id).as_ref());
        plans.insert(id.clone(), Arc::new(plan));
    }
    let records = || inputs.store().state().into_iter().flat_map(|state| &state.programming);
    let loaded_at = records()
        .filter_map(|(id, record)| Some((ProjectDeviceId::new(id.as_str()).ok()?, record.loaded_at?)))
        .collect();
    let imported = records()
        .filter(|(_, record)| record.is_imported)
        .filter_map(|(id, _)| ProjectDeviceId::new(id.as_str()).ok())
        .collect();

    // Each edit starts a calculation, and the answer to an older one is not
    // waited for. The compilation below is most of the work, so it is not
    // done for nobody.
    if tx.send(StatusMessage::Planned { plans, cache: job.cache.clone(), loaded_at, imported }).is_err() {
        return Err("nobody waits for this status any more".into());
    }

    let _ = tx.send(StatusMessage::Progress {
        label: "Comparing desired and programmed data".into(),
        completed: inputs.products().len(),
        total: inputs.products().len() + 1,
    });
    let snapshot = inputs.snapshot().map_err(|error| error_message(&error))?;

    // Only a programming record says what the device runs. The project's
    // `data_secure` line is intent and may not have been programmed yet; a
    // device left with a tool key runs Data Secure.
    let secured = records()
        .filter(|(_, record)| matches!(record.loaded_key, LoadedKeyRecord::Key { .. }))
        .filter_map(|(id, _)| ProjectDeviceId::new(id.as_str()).ok())
        .collect();

    Ok(StatusOutcome { snapshot, cache: std::mem::take(&mut job.cache), secured })
}
