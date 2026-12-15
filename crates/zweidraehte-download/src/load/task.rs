//! Common execution lifecycle for device tasks.
//!
//! [`DeviceLink::perform`] checks the request, prepares the route, runs the task and
//! closes any connection left open. It returns a [`TaskOutcome`] even when the task
//! fails after making progress.
//!
//! A [`TaskRequest`] identifies the target and route. [`DeviceTask`] supplies the
//! operation: [`Load`](super::Load), [`Unload`](super::Unload),
//! [`Compare`](super::Compare), [`Info`](super::Info), [`Read`](super::Read),
//! [`Reset`](super::Reset), or [`ProgrammingMode`](super::ProgrammingMode).

use zweidraehte_ets_files::MasterData;
use zweidraehte_proto::address::IndividualAddress;

use super::link::DeviceLink;
use super::record::Record;
use super::{LoadError, LoadWarning};
use crate::access::{Tool, ToolAccess};
use crate::build::BuildError;
use crate::path::{CommunicationPath, Domain};
use crate::provider::Device;
use crate::state::DeviceProgrammingState;

// ================================================================================
// The request
// ================================================================================

/// The device a task works on, and how the tool reaches it.
///
/// What only one kind of task needs (the parts a load loads, say) belongs
/// to that task.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct TaskRequest<'a> {
    /// The configured device, from the provider.
    pub device: &'a Device,
    /// The Master Data the device's mask is looked up in.
    pub master_data: &'a MasterData,
    /// The couplers between the tool's interface and the device.
    pub path: &'a CommunicationPath,
    /// The medium and domain of the tool's interface, where the caller
    /// knows them ([`Self::with_interface`]). Without them a device on RF
    /// is never taken to be reached by radio, and the tool is on RF only
    /// where the path first passes a coupler upwards from RF. A load
    /// takes an interface it is not told about for one on twisted pair.
    pub local: Option<Domain>,
    /// The device's access key, where the project knows it
    /// ([`Self::with_access_key`]): tried before the unprotected key, and
    /// the key a locking download sets.
    pub access_key: Option<u32>,
}

impl<'a> TaskRequest<'a> {
    pub fn new(device: &'a Device, master_data: &'a MasterData, path: &'a CommunicationPath) -> Self {
        Self { device, master_data, path, local: None, access_key: None }
    }

    /// The same request from a tool whose interface is on `local`.
    #[must_use]
    pub fn with_interface(mut self, local: Domain) -> Self {
        self.local = Some(local);
        self
    }

    /// The same request with the access key the project holds for the
    /// device, where it holds one.
    #[must_use]
    pub fn with_access_key(mut self, access_key: Option<u32>) -> Self {
        self.access_key = access_key;
        self
    }

    /// Whether the task holds an access key to authorize its connections
    /// with.
    ///
    /// What a load only asks of a device (its security mode, a coupler's
    /// type) it asks connectionlessly. An access level belongs to a
    /// connection, though: a load that holds a key opens a
    /// connection-oriented connection there instead, and authorizes it as
    /// it does every other ([`crate::interp::authorize_connection`]).
    pub(super) fn authorizes(&self) -> bool {
        self.access_key.is_some_and(|key| key != crate::interp::NO_ACCESS_KEY)
    }

    /// Why no task can reach the device over the bus, where none can.
    pub(super) fn unreachable(&self) -> Option<LoadError> {
        let reason = self.device.programmability.unreachable()?;

        Some(BuildError::Unprogrammable(reason).into())
    }
}

// ================================================================================
// The task
// ================================================================================

/// One kind of work on one device, run by [`DeviceLink::perform`].
///
/// The trait is sealed: a task works through the link and the record,
/// whose operations are this crate's own.
#[allow(async_fn_in_trait)]
pub trait DeviceTask: sealed::Sealed + Sized {
    /// Type of the task's findings. Tasks that only change device state use `()`.
    type Output;

    /// Optional outcome from preflight checks. Return `None` to continue with bus
    /// access.
    ///
    /// Every task ends so for a device no task can reach. One that has
    /// more to check says so here, in the order it checks.
    fn before_bus(&self, request: &TaskRequest<'_>, _record: &mut Record) -> Option<Result<Self::Output, LoadError>> {
        request.unreachable().map(Err)
    }

    /// Initialize the link with task-specific interface settings before opening its
    /// first connection.
    ///
    /// A task other than a load does not search, so how the tool sends a
    /// search does not matter to it.
    fn prepare<D: ToolAccess>(&self, link: &mut DeviceLink<'_, D>) {
        let request = link.request();

        link.use_tool(Tool::of(request.local, &request.path.couplers));
    }

    /// Execute the task and record confirmed progress in `record`, including
    /// progress before an error.
    async fn perform<D: ToolAccess>(
        self,
        link: &mut DeviceLink<'_, D>,
        record: &mut Record,
    ) -> Result<Self::Output, LoadError>;
}

pub(super) mod sealed {
    pub trait Sealed {}
}

impl<'a, D: ToolAccess> DeviceLink<'a, D> {
    /// Run `task` using the project's recorded device state as its starting point.
    ///
    /// The connection a failed task left open is closed, as a completed
    /// task leaves none.
    pub async fn perform<T: DeviceTask>(mut self, task: T, state: DeviceProgrammingState) -> TaskOutcome<T::Output> {
        let request = self.request();

        let mut record = Record::starting_from(state, request.device.product_quirks());

        if let Some(ended) = task.before_bus(&request, &mut record) {
            return record.ended(ended);
        }

        self.prepare_bus(record.quirks()).await;
        task.prepare(&mut self);

        let result = task.perform(&mut self, &mut record).await;

        self.close_after(result.is_err()).await;
        record.couplers_reported(self.take_reported());

        record.ended(result)
    }
}

// ================================================================================
// The outcome
// ================================================================================

/// Task result and the device state established during execution.
///
/// An error preserves earlier progress. Compare, info, read and restart tasks
/// preserve the programming state, apart from an association-entry width observed
/// during the task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskOutcome<T> {
    pub state: DeviceProgrammingState,
    pub warnings: Vec<LoadWarning>,
    /// The access key the caller supplied through
    /// [`LoadCallbacks::access_key`](super::LoadCallbacks::access_key) that
    /// authorized the device. A load locks the device with it, so the
    /// caller keeps it.
    pub supplied_access_key: Option<u32>,
    /// The FDSK the caller supplied through
    /// [`LoadCallbacks::device_certificate`](super::LoadCallbacks::device_certificate)
    /// that the device answered under. It is the device's for good, so
    /// the caller keeps it, also where the load failed afterwards.
    pub supplied_fdsk: Option<zweidraehte_util::secret::SecretBytes>,
    /// Reported routing APDU limits by coupler address, including the target if it
    /// is a coupler. Pass these observations back in
    /// [`crate::path::PathCoupler::routing_apdu`] to avoid repeat queries.
    /// Unanswered reads are omitted.
    pub coupler_lengths: Vec<(IndividualAddress, u16)>,
    pub result: Result<T, LoadError>,
}

/// Outcome type for load, unload and restart, which produce no readback data.
pub type LoadOutcome = TaskOutcome<()>;

impl<T> TaskOutcome<T> {
    /// Split the programming outcome from its task-specific findings so the caller
    /// can persist the state and report the findings separately.
    pub fn split(self) -> (LoadOutcome, Option<T>) {
        let (result, found) = match self.result {
            Ok(found) => (Ok(()), Some(found)),
            Err(error) => (Err(error), None),
        };

        let outcome = TaskOutcome {
            state: self.state,
            warnings: self.warnings,
            supplied_access_key: self.supplied_access_key,
            supplied_fdsk: self.supplied_fdsk,
            coupler_lengths: self.coupler_lengths,
            result,
        };

        (outcome, found)
    }
}
