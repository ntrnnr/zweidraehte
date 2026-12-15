//! Manage the project lock, programming queue, and final journal updates for a
//! batch.
//!
//! Cancellation is cooperative: callers must await the operation to receive its
//! physical and persistence outcomes. Dropping the future only provides the bus
//! actor's best-effort shutdown; it cannot complete asynchronous finalization.

use super::{
    ProgrammingBatchPlan, ProjectBatchFailure, ProjectBatchFailureStage, ProjectBatchReport,
    ProjectCommissioningSession, ProjectProgrammingInputs,
};
use super::{ProgrammingObserver, ProjectTask};
use crate::error::{Error, Result};
use std::future::Future;
use zweidraehte_client::security::{Keyring, SecurityStore};
use zweidraehte_client::{BusResult, KnxBus};
use zweidraehte_download::DownloadOptions;
use zweidraehte_project::ProjectDeviceId;

/// Run the exact selected queue, retaining all effects and cleanup failures.
///
/// Missing Tool Keys are persisted first when the plan's policy asks for it,
/// so a generated key is durable before any device can receive it.
pub(crate) async fn execute_batch<Connect, Connecting>(
    session: ProjectCommissioningSession,
    mut plan: ProgrammingBatchPlan,
    connect: Connect,
    inputs: ProjectProgrammingInputs<'_>,
    observer: &mut impl ProgrammingObserver,
) -> Result<ProjectBatchReport>
where
    Connect: FnOnce(SecurityStore) -> Connecting,
    Connecting: Future<Output = BusResult<KnxBus>>,
{
    if let Err(error) = ensure_not_cancelled(observer) {
        return Err(setup_failure(session, error));
    }

    if plan.policy().generate_missing_tool_keys
        && let Err(error) = session.materialize_tool_keys(&mut plan)
    {
        return Err(setup_failure(session, error));
    }

    let operation = ProjectOperation::connect(session, inputs.keyring, connect).await?;
    operation.program(plan, inputs, observer).await
}

/// A batch cancelled before its first device fails with no physical effect.
pub(super) fn ensure_not_cancelled(observer: &impl ProgrammingObserver) -> Result<()> {
    if observer.cancelled() {
        return Err(Error::Cancelled);
    }

    Ok(())
}

/// Owns the bus and the project writer until explicit async finalization.
#[must_use = "await an operation or finish to collect outcomes and finalize"]
pub struct ProjectOperation {
    session: ProjectCommissioningSession,
    bus: KnxBus,
}

impl std::fmt::Debug for ProjectOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectOperation").finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectFinalizationFailure {
    #[error("persisting serial for `{device}`: {source}")]
    AuthoredSerial {
        device: ProjectDeviceId,
        #[source]
        source: Error,
    },
    #[error("disconnecting the bus: {0}")]
    Disconnect(#[source] Error),
    #[error("compacting project state: {0}")]
    Compact(#[source] Error),
    #[error("completing project recovery: {0}")]
    Recovery(#[source] Error),
}

impl ProjectOperation {
    /// Prepare security and connect. Setup failure still compacts the journal.
    pub async fn connect<C, Fut>(
        session: ProjectCommissioningSession,
        keyring: Option<&Keyring>,
        connect: C,
    ) -> Result<Self>
    where
        C: FnOnce(SecurityStore) -> Fut,
        Fut: Future<Output = BusResult<KnxBus>>,
    {
        let security = match session.security_store(keyring) {
            Ok(security) => security,
            Err(error) => return Err(setup_failure(session, error)),
        };
        match connect(security).await {
            Ok(bus) => Ok(Self { session, bus }),
            Err(error) => Err(setup_failure(session, error.into())),
        }
    }

    pub fn bus(&self) -> &KnxBus {
        &self.bus
    }
    pub fn session(&self) -> &ProjectCommissioningSession {
        &self.session
    }

    pub(crate) async fn program(
        self,
        plan: ProgrammingBatchPlan,
        inputs: ProjectProgrammingInputs<'_>,
        observer: &mut impl ProgrammingObserver,
    ) -> Result<ProjectBatchReport> {
        let result = self.session.program_queued(&self.bus, plan, inputs, observer).await;
        self.finish(result).await
    }

    /// Reconcile authored identities, disconnect, then compact. Every phase is
    /// attempted even when an earlier phase fails; physical reports survive.
    ///
    /// Programming never completes recovery; only synchronization does.
    pub(crate) async fn finish(self, result: Result<ProjectBatchReport>) -> Result<ProjectBatchReport> {
        let mut outcome = capture(result);
        let mut failures = reconcile_serials(&self.session, &self.bus, &mut outcome).await;
        failures.extend(self.close(false).await);
        finish_result(outcome, failures)
    }

    /// Programming and raw management share ordered cleanup and retain every
    /// failure. Their reports remain separate because they describe different
    /// evidence: configuration effects versus diagnostic observations.
    pub(super) async fn close(self, complete_recovery: bool) -> Vec<ProjectFinalizationFailure> {
        let mut failures = Vec::new();
        if let Err(error) = self.bus.disconnect().await {
            failures.push(ProjectFinalizationFailure::Disconnect(error.into()));
        }
        // Recovery completion and compaction are separate: a failed completion
        // must not suppress the attempt to preserve already-observed evidence.
        if complete_recovery && let Err(error) = self.session.complete_recovery() {
            failures.push(ProjectFinalizationFailure::Recovery(error));
        }
        if let Err(error) = self.session.finish() {
            failures.push(ProjectFinalizationFailure::Compact(error));
        }
        failures
    }
}

type Outcome = std::result::Result<ProjectBatchReport, Box<ProjectBatchFailure>>;

fn capture(result: Result<ProjectBatchReport>) -> Outcome {
    result.map_err(|error| match error {
        Error::ProjectBatch(failure) => failure,
        source => Box::new(ProjectBatchFailure {
            device: None,
            stage: ProjectBatchFailureStage::Preparation,
            report: ProjectBatchReport::default(),
            source: Some(Box::new(source)),
            state_errors: Vec::new(),
            finalization: vec![],
        }),
    })
}

impl ProjectBatchFailure {
    /// A failure at `stage` that retains `report`, for frontends that replay
    /// or simulate a batch outcome.
    pub fn new(stage: crate::ProjectBatchFailureStage, report: ProjectBatchReport) -> Self {
        Self { device: None, stage, report, source: None, state_errors: Vec::new(), finalization: Vec::new() }
    }
}

fn report_mut(outcome: &mut Outcome) -> &mut ProjectBatchReport {
    match outcome {
        Ok(report) => report,
        Err(failure) => &mut failure.report,
    }
}

/// Update project serial numbers from batch results. Record a serial number
/// discovered during a load and clear the association after a device is reset to its
/// unloaded address.
async fn reconcile_serials(
    session: &ProjectCommissioningSession,
    _bus: &KnxBus,
    outcome: &mut Outcome,
) -> Vec<ProjectFinalizationFailure> {
    let report = report_mut(outcome);
    let mut updates = std::collections::BTreeMap::new();
    for device in &report.devices {
        let serial = match device.task {
            ProjectTask::Unload(options) if options.intersects(DownloadOptions::NETWORK_CONFIGURATION) => None,
            ProjectTask::Unload(_)
            | ProjectTask::Reset
            | ProjectTask::ProgrammingMode(_)
            | ProjectTask::Compare
            | ProjectTask::Info
            | ProjectTask::Read => continue,
            ProjectTask::Update | ProjectTask::Load(_) => {
                let Some(serial) = device.state.serial_number.filter(|serial| *serial != [0; 6]) else { continue };

                Some(serial)
            }
        };

        updates.insert(device.id.clone(), serial);
    }

    let mut failures = Vec::new();
    for (device, serial) in updates {
        match session.persist_serial(&device, serial) {
            Ok(true) => {
                report.serial_updates.insert(device, serial);
            }
            Ok(false) => {}
            Err(source) => failures.push(ProjectFinalizationFailure::AuthoredSerial { device, source }),
        }
    }

    failures
}

fn setup_failure(session: ProjectCommissioningSession, source: Error) -> Error {
    let mut failure = ProjectBatchFailure {
        device: None,
        stage: ProjectBatchFailureStage::Preparation,
        report: ProjectBatchReport::default(),
        source: Some(Box::new(source)),
        state_errors: Vec::new(),
        finalization: vec![],
    };
    if let Err(error) = session.finish() {
        failure.finalization.push(ProjectFinalizationFailure::Compact(error));
    }
    Error::ProjectBatch(Box::new(failure))
}

pub(super) fn finish_result(outcome: Outcome, failures: Vec<ProjectFinalizationFailure>) -> Result<ProjectBatchReport> {
    match outcome {
        Ok(report) if failures.is_empty() => Ok(report),
        Ok(report) => Err(Error::ProjectBatch(Box::new(ProjectBatchFailure {
            device: None,
            stage: ProjectBatchFailureStage::Finalization,
            report,
            source: None,
            state_errors: Vec::new(),
            finalization: failures,
        }))),
        Err(mut failure) => {
            failure.finalization.extend(failures);
            Err(Error::ProjectBatch(failure))
        }
    }
}
