//! Plan and execute a batch of device operations from a frontend.
//!
//! [`ProjectProgramming`] owns the inputs it was planned from, so a plan can
//! never execute against products, Master Data or keys loaded for another
//! request. Execution opens the project session and the bus itself and always
//! awaits finalization before returning.

use super::inputs::{ProjectOperationInputs, ProjectSetupRequirement};
use super::operation::execute_batch;
use super::{ProgrammingBatchPlan, ProjectBatchReport};
use crate::error::Result;
use std::future::Future;
use std::time::Duration;
use zweidraehte_client::security::SecurityStore;
use zweidraehte_client::{BusResult, KnxBus};
use zweidraehte_download::{DownloadOptions, LoadStage, PROGRAMMING_MODE_WAIT, ProgrammingModeWait};
use zweidraehte_project::ProjectDeviceId;
use zweidraehte_proto::address::IndividualAddress;

/// Choices that cannot be inferred from the project.
///
/// A value bag: start from [`ProgrammingPolicy::default`] and assign the
/// fields that differ.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProgrammingPolicy {
    /// Generate and persist a Tool Key for every planned device that needs one,
    /// before the bus is opened.
    pub generate_missing_tool_keys: bool,
}

/// Receive batch events and supply operator decisions. By default, events are
/// ignored, programming continues, and requests for approval are declined.
#[allow(async_fn_in_trait)]
pub trait ProgrammingObserver {
    /// `device`'s load or unload starts with `options`.
    fn started(&mut self, _device: &ProjectDeviceId, _options: DownloadOptions) {}

    /// `device`'s load or unload reached `stage`.
    fn progress(&mut self, _device: &ProjectDeviceId, _stage: LoadStage) {}

    /// `device` was restarted at the end of its task, and the batch waits until
    /// it answers again.
    fn awaiting_restart(&mut self, _device: &ProjectDeviceId) {}

    /// Whether the batch stops before its next device. A device already
    /// being programmed finishes.
    fn cancelled(&self) -> bool {
        false
    }

    /// The load waits for `device`'s programming button to give it
    /// `address`, and has waited `waited` so far; asked about once a second,
    /// starting at zero. The default waits [`PROGRAMMING_MODE_WAIT`].
    async fn awaiting_programming_mode(
        &mut self,
        _device: &ProjectDeviceId,
        _address: IndividualAddress,
        waited: Duration,
    ) -> ProgrammingModeWait {
        ProgrammingModeWait::until(waited, PROGRAMMING_MODE_WAIT)
    }

    /// An access key for `device`, whose authorization without one grants
    /// only `level`; `None` gives up.
    async fn access_key(&mut self, _device: &ProjectDeviceId, _level: u8) -> Option<u32> {
        None
    }

    /// Whether a full download may replace the partial download `device`'s
    /// product prefers, now that the device does not hold the configured
    /// program.
    async fn confirm_full_download(&mut self, _device: &ProjectDeviceId) -> bool {
        false
    }

    /// Whether the device answering with serial number `current` may be
    /// programmed as `device`, which was `previous` before.
    async fn confirm_replacement(&mut self, _device: &ProjectDeviceId, _previous: [u8; 6], _current: [u8; 6]) -> bool {
        false
    }

    /// Decide whether to proceed when a device authenticates with a different key
    /// from the one recorded after its last load. Approval installs the project's
    /// tool key and performs a full download.
    async fn confirm_unexpected_key(&mut self, _device: &ProjectDeviceId) -> bool {
        false
    }

    /// Decide whether to go on with a device that holds the right key but
    /// continues at a lower sequence number than it has already sent, as after
    /// a factory reset. `serial` is its serial number.
    ///
    /// Approval gives up part of the replay protection for as long as the bus
    /// is open: telegrams recorded from the device earlier could be accepted
    /// again. KNX 03/03/07 §5.3.2 therefore leaves it to the user. The default
    /// declines, and the task ends with the error that says so.
    async fn confirm_lower_sequence_number(&mut self, _device: &ProjectDeviceId, _serial: [u8; 6]) -> bool {
        false
    }

    /// Request the FDSK from the certificate for serial number `serial`. This
    /// callback runs when secure programming requires a factory key, the project has
    /// none for the device and no certificate for `serial`, and its other keys failed.
    /// The project stores a key that authenticates successfully. The default supplies
    /// no key.
    async fn device_certificate(&mut self, _device: &ProjectDeviceId, _serial: [u8; 6]) -> Option<[u8; 16]> {
        None
    }

    /// Decide whether to program the address of a missing device. `answers_at` is
    /// the current address discovered using its recorded serial number, if
    /// available. Approval starts device selection by programming button or serial
    /// number. The default declines.
    async fn load_address(
        &mut self,
        _device: &ProjectDeviceId,
        _address: IndividualAddress,
        _answers_at: Option<IndividualAddress>,
    ) -> zweidraehte_download::AddressLoad {
        zweidraehte_download::AddressLoad::Declined
    }

    /// Ask permission to unload the device currently occupying `address` so that
    /// `device` can use it.
    async fn unload_conflicting_device(&mut self, _device: &ProjectDeviceId, _address: IndividualAddress) -> bool {
        false
    }
}

/// Default observer. Ignore events and decline operator decisions.
impl ProgrammingObserver for () {}

/// A planned batch bound to the inputs it was evaluated from.
///
/// Created by [`ProjectOperationInputs::into_programming`]. Inspect the plan,
/// adjust policy and physical targets, authorize initialization, then
/// [`execute`](Self::execute).
pub struct ProjectProgramming {
    inputs: ProjectOperationInputs,
    plan: ProgrammingBatchPlan,
}

impl std::fmt::Debug for ProjectProgramming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectProgramming")
            .field("inputs", &self.inputs)
            .field("device_count", &self.plan.devices().len())
            .field("policy", &self.plan.policy())
            .finish()
    }
}

impl ProjectProgramming {
    pub(super) fn new(inputs: ProjectOperationInputs, plan: ProgrammingBatchPlan) -> Self {
        Self { inputs, plan }
    }

    pub fn inputs(&self) -> &ProjectOperationInputs {
        &self.inputs
    }

    pub fn plan(&self) -> &ProgrammingBatchPlan {
        &self.plan
    }

    /// Replace the policy.
    pub fn set_policy(&mut self, policy: ProgrammingPolicy) {
        self.plan.set_policy(policy);
    }

    /// Find `device` by its programming button even where its serial number
    /// is known. The planned task stays.
    pub fn use_programming_button(&mut self, device: &ProjectDeviceId, button: bool) -> Result<()> {
        self.plan.use_programming_button(device, button)
    }

    /// `device` answers at `address` now rather than at its configured
    /// address: it is readdressed by the serial number it reports there.
    /// `None` forgets an address set before.
    pub fn set_current_address(&mut self, device: &ProjectDeviceId, address: Option<IndividualAddress>) -> Result<()> {
        self.plan.set_current_address(device, address)
    }

    /// Setup still needed before [`execute`](Self::execute), including the
    /// programming buttons to press.
    pub fn requirements(&self) -> Vec<ProjectSetupRequirement> {
        self.inputs.requirements(&self.plan)
    }

    /// Explicitly authorize empty-project initialization. Never performed by
    /// loading, planning, or execution.
    pub fn initialize(&mut self) -> Result<()> {
        self.inputs.initialize()
    }

    /// Open the project session and the bus, program the queue, and finalize.
    ///
    /// The connector factory keeps transport and executor choices with the
    /// caller. It is asked again if a device takes the connection with it when
    /// it restarts. The observer hears every device's progress, makes the load
    /// task's decisions and is polled for cancellation between devices.
    /// Every physical effect and cleanup failure is retained in the result.
    pub async fn execute<Connect, Connecting>(
        self,
        mut connect: Connect,
        observer: &mut impl ProgrammingObserver,
    ) -> Result<ProjectBatchReport>
    where
        Connect: FnMut(SecurityStore) -> Connecting,
        Connecting: Future<Output = BusResult<KnxBus>>,
    {
        let devices = self.plan.devices().iter().map(|device| device.id().clone()).collect();

        self.execute_over(vec![((), devices)], |(), security| connect(security), observer).await
    }

    /// Program the queue over several connections, one after the other: each
    /// of `legs` has the devices that `connect` reaches for it. Together they
    /// have to be the devices of the plan.
    ///
    /// The first failure ends all legs, as it ends the queue of
    /// [`Self::execute`]. The report then has the devices of the legs before.
    pub async fn execute_over<Way, Connect, Connecting>(
        self,
        legs: Vec<(Way, Vec<ProjectDeviceId>)>,
        connect: Connect,
        observer: &mut impl ProgrammingObserver,
    ) -> Result<ProjectBatchReport>
    where
        Way: Clone,
        Connect: FnMut(Way, SecurityStore) -> Connecting,
        Connecting: Future<Output = BusResult<KnxBus>>,
    {
        let Self { inputs, plan } = self;
        let session = inputs.begin_session()?;

        execute_batch(session, plan, legs, connect, inputs.programming_inputs(), observer).await
    }
}
