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
use crate::restart::{RestartedDevice, connect_after};
use std::future::Future;
use zweidraehte_client::security::{Keyring, SecurityStore};
use zweidraehte_client::{BusResult, KnxBus};
use zweidraehte_download::DownloadOptions;
use zweidraehte_project::ProjectDeviceId;

/// Run the exact selected queue, retaining all effects and cleanup failures.
/// The devices of each leg share one connection, and the legs follow each
/// other in one project session.
///
/// Missing Tool Keys are persisted first when the plan's policy asks for it,
/// so a generated key is durable before any device can receive it.
pub(crate) async fn execute_batch<Way, Connect, Connecting>(
    session: ProjectCommissioningSession,
    mut plan: ProgrammingBatchPlan,
    legs: Vec<(Way, Vec<ProjectDeviceId>)>,
    mut connect: Connect,
    inputs: ProjectProgrammingInputs<'_>,
    observer: &mut impl ProgrammingObserver,
) -> Result<ProjectBatchReport>
where
    Way: Clone,
    Connect: FnMut(Way, SecurityStore) -> Connecting,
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

    // Whatever keeps a later leg from being planned is found before the first
    // device is touched.
    let legs = match split_plan(plan, legs) {
        Ok(legs) => legs,
        Err(error) => return Err(setup_failure(session, error)),
    };
    for (_, plan) in &legs {
        if let Err(error) = session.check_queue(plan, &inputs) {
            return Err(finish_batch(session, Err(error), Vec::new()).expect_err("the batch failed"));
        }
    }

    let mut done = Vec::new();
    let mut failures = Vec::new();
    let mut failed = None;
    let mut restarted: Option<RestartedDevice> = None;

    for (way, mut plan) in legs {
        let result = async {
            // The device whose restart ended the connection before.
            let mut missing: Option<RestartedDevice> = None;

            loop {
                // A queue with nothing left to do is done and not cancelled.
                if observer.cancelled() {
                    return if plan.devices.is_empty() {
                        Ok(ProjectBatchReport::default())
                    } else {
                        Err(Error::Cancelled)
                    };
                }

                let retry_until = match (&missing, &restarted) {
                    (Some(device), _) => Some(device.may_return_until()),
                    (None, Some(device)) => Some(device.may_interrupt_until()),
                    (None, None) => None,
                };

                // The security is read anew for each connection: the one before
                // has moved the sequence numbers on.
                let opened = connect_after(
                    retry_until,
                    || observer.cancelled(),
                    || Ok(connect(way.clone(), session.security_store(inputs.keyring)?)),
                )
                .await;

                let bus = match (opened, &missing) {
                    (Ok(bus), _) => bus,
                    // Everything is programmed. That the interface is not back
                    // changes nothing about it.
                    (Err(error), Some(device)) if plan.devices.is_empty() => {
                        log::warn!("no connection after the restart of `{}`: {error}", device.id);

                        return Ok(ProjectBatchReport::default());
                    }
                    (Err(Error::Cancelled), _) => return Err(Error::Cancelled),
                    (Err(error), Some(device)) => {
                        return Err(Error::InterfaceGone { device: device.id.clone(), source: Box::new(error) });
                    }
                    (Err(error), None) => return Err(error),
                };

                if let Some(device) = missing.take()
                    && !device.is_back(&bus, observer).await
                {
                    log::warn!("`{}` has not answered since its restart", device.id);
                }

                let run = session.program_queued(&bus, plan, inputs, observer).await;
                // A connection that is gone cannot be closed, either.
                let is_broken = matches!(&run, Ok(run) if run.missing.is_some());

                match bus.disconnect().await {
                    Err(error) if is_broken => log::debug!("leaving the connection that is gone: {error}"),
                    Err(error) => failures.push(ProjectFinalizationFailure::Disconnect(error.into())),
                    Ok(()) => {}
                }

                let run = run?;
                if run.restarted.is_some() {
                    restarted = run.restarted;
                }

                let Some(device) = run.missing else { return Ok(run.report) };
                done.extend(run.report.devices);
                missing = Some(device);
                plan = run.left;
            }
        }
        .await;

        match capture(result) {
            Ok(report) => done.extend(report.devices),
            Err(mut failure) => {
                // What the legs before did is part of the report.
                done.append(&mut failure.report.devices);
                failed = Some(failure);
                break;
            }
        }
    }

    let result = match failed {
        None => Ok(ProjectBatchReport { devices: done, ..Default::default() }),
        Some(mut failure) => {
            failure.report.devices = done;
            Err(Error::ProjectBatch(failure))
        }
    };

    finish_batch(session, result, failures)
}

/// Divide the queue of `plan` among `legs`, each in the order of the queue.
fn split_plan<Way>(
    plan: ProgrammingBatchPlan,
    legs: Vec<(Way, Vec<ProjectDeviceId>)>,
) -> Result<Vec<(Way, ProgrammingBatchPlan)>> {
    let mut left = plan.devices;
    let mut split = Vec::with_capacity(legs.len());

    for (way, ids) in legs {
        if let Some(id) = ids.iter().find(|id| !left.iter().any(|device| device.id == **id)) {
            return Err(Error::NotPlanned(id.clone()));
        }

        let (devices, others) = left.into_iter().partition(|device| ids.contains(&device.id));
        left = others;
        split.push((way, ProgrammingBatchPlan { impact: plan.impact.clone(), devices, policy: plan.policy }));
    }

    // Leaving a device out would look as if it had been programmed.
    match left.first() {
        Some(device) => Err(Error::NoConnectionPlanned(device.id.clone())),
        None => Ok(split),
    }
}

/// Reconcile authored identities, then compact. Every phase is attempted even
/// when an earlier phase fails; physical reports survive.
///
/// Programming never completes recovery; only synchronization does.
fn finish_batch(
    session: ProjectCommissioningSession,
    result: Result<ProjectBatchReport>,
    mut failures: Vec<ProjectFinalizationFailure>,
) -> Result<ProjectBatchReport> {
    let mut outcome = capture(result);
    failures.extend(reconcile_serials(&session, &mut outcome));

    if let Err(error) = session.finish() {
        failures.push(ProjectFinalizationFailure::Compact(error));
    }

    finish_result(outcome, failures)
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

    /// Disconnect, then compact, and retain every failure.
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
fn reconcile_serials(session: &ProjectCommissioningSession, outcome: &mut Outcome) -> Vec<ProjectFinalizationFailure> {
    let report = report_mut(outcome);
    let mut updates = std::collections::BTreeMap::new();
    for device in &report.devices {
        let serial = match device.task {
            ProjectTask::Unload(options) if options.intersects(DownloadOptions::NETWORK_CONFIGURATION) => None,
            ProjectTask::Unload(_)
            | ProjectTask::Reset
            | ProjectTask::ProgrammingMode(_)
            | ProjectTask::Compare
            | ProjectTask::CompareAll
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

#[cfg(test)]
mod tests;
