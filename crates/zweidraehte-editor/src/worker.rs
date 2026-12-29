//! The operations that reach the bus, each on a thread of its own.
//!
//! A worker opens the saved project itself and reports over a channel, so
//! a front end that redraws in its own rhythm never waits for the bus. The
//! operator's answers go back over a second channel.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use zweidraehte_client::cli::SecurityArgs;
use zweidraehte_client::security::Keyring;
use zweidraehte_client::{BusTarget, IndividualAddress, InterfaceAccess, KnxBus, UsbIdentification, local_networks};
use zweidraehte_commissioning::interface::InterfaceKnowledge;
use zweidraehte_commissioning::report::{comparison_lines, info_lines, read_lines};
use zweidraehte_commissioning::{
    BatchSelection, ProgrammingObserver, ProgrammingPolicy, ProjectBatchReport, ProjectInputRequest,
    ProjectOperationInputs, ProjectProgramming, ProjectSetupRequirement, ProjectTask, Result as ProjectResult,
};
use zweidraehte_download::{AddressLoad, DownloadOptions, LoadStage, ProgrammingModeWait};
use zweidraehte_project::{
    KeyId, KeyKind, KeyMaterialSource, KeyScope, ProjectDeviceId, ProjectStore, format_serial, project_keyring,
};

use self::direct::{DirectDevice, needs_interface};
use self::interface::{InterfaceChooser, Leg};
use crate::error_message;
use crate::interface::usb::UsbIdentities;
use crate::interface::{
    Credentials, InterfaceSearch, PinnedInterface, RoutingSelection, SearchPlan, search, target_for,
};
use crate::monitor::OwnTraffic;

mod direct;
mod interface;

pub use self::direct::{DirectAccess, NotDirect};
pub use self::interface::{ChosenInterface, InterfaceRequest, InterfaceUse};

/// How long a load waits for the programming button.
const PROGRAMMING_MODE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// The programming operations a device can be given. One vocabulary for
/// every front end keeps a menu entry from acquiring a subtly different
/// meaning than the operation the worker performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgrammingOperation {
    All,
    Partial,
    IndividualAddress,
    OverwriteIndividualAddress,
    Application,
}

impl ProgrammingOperation {
    pub const ALL: [Self; 5] =
        [Self::All, Self::Partial, Self::IndividualAddress, Self::OverwriteIndividualAddress, Self::Application];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "IA & application",
            Self::Partial => "Partial download",
            Self::IndividualAddress => "Individual address",
            Self::OverwriteIndividualAddress => "Overwrite individual address",
            Self::Application => "Application",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::All => "Download all project data and commission the IA when needed.",
            Self::Partial => "Download only project data whose programming status is stale.",
            Self::IndividualAddress => "Assign the configured IA by serial number or programming mode.",
            Self::OverwriteIndividualAddress => "Replace an entered current IA; retain Security Mode and Tool Key.",
            Self::Application => "Download the application while retaining the configured IA.",
        }
    }

    pub const fn supports_affected_target(self) -> bool {
        matches!(self, Self::All | Self::Partial)
    }

    fn task(self) -> ProjectTask {
        let application = DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION;

        match self {
            // A current address is left out by the planner.
            Self::All => ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS | application),
            Self::Partial => ProjectTask::Update,
            Self::IndividualAddress | Self::OverwriteIndividualAddress => {
                ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS)
            }
            Self::Application => ProjectTask::Load(application),
        }
    }
}

/// How much of a device an unload takes away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnloadScope {
    Application,
    All,
}

impl UnloadScope {
    pub const ALL: [Self; 2] = [Self::Application, Self::All];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Application => "Application only",
            Self::All => "All",
        }
    }

    fn task(self) -> ProjectTask {
        match self {
            Self::Application => ProjectTask::Unload(DownloadOptions::APPLICATION),
            Self::All => ProjectTask::Unload(DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION),
        }
    }
}

/// What a device can be asked or told without anything being loaded into
/// it. Those that only read come first: they are the ones reached for
/// without a second thought.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTask {
    Compare,
    /// Also the memory that belongs to the program itself.
    CompareAll,
    Info,
    Read,
    Restart,
}

impl DeviceTask {
    pub const ALL: [Self; 5] = [Self::Compare, Self::CompareAll, Self::Info, Self::Read, Self::Restart];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Compare => "Compare with the project",
            Self::CompareAll => "Compare all of the memory",
            Self::Info => "Device info",
            Self::Read => "Read adjusted parameters",
            Self::Restart => "Restart",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Compare => "Reads the device back and says where it differs from the project. Nothing is written.",
            Self::CompareAll => {
                "As the comparison with the project, and reads the memory of the program itself. That can take \
                 minutes. Nothing is written."
            }
            Self::Info => "Asks the device what it holds and shows what it says. Nothing is written.",
            Self::Read => {
                "Reads the parameters that can be changed on the device itself and shows them. Nothing is written, \
                 to the device or to the project."
            }
            Self::Restart => "Restarts the device. It keeps everything it holds; its application starts anew.",
        }
    }

    fn task(self) -> ProjectTask {
        match self {
            Self::Compare => ProjectTask::Compare,
            Self::CompareAll => ProjectTask::CompareAll,
            Self::Info => ProjectTask::Info,
            Self::Read => ProjectTask::Read,
            Self::Restart => ProjectTask::Reset,
        }
    }
}

/// Which devices a programming operation is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgrammingScope {
    Device(ProjectDeviceId),
    /// Every active device whose programming no longer matches the project.
    Affected,
}

/// One operation on the bus.
///
/// Exhaustive by design: a front end tells the operator which one runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationRequest {
    Program {
        operation: ProgrammingOperation,
        scope: ProgrammingScope,
        /// The address the device has now, which
        /// [`ProgrammingOperation::OverwriteIndividualAddress`] needs and no
        /// other operation reads. The project's history cannot tell it
        /// safely, so the operator names it.
        current_address: Option<IndividualAddress>,
    },
    Unload {
        device: ProjectDeviceId,
        scope: UnloadScope,
    },
    /// A task that loads nothing.
    Task {
        device: ProjectDeviceId,
        task: DeviceTask,
    },
}

impl OperationRequest {
    /// The device the operation is for; `None` where the planner chooses
    /// the devices.
    pub fn device(&self) -> Option<&ProjectDeviceId> {
        match self {
            Self::Program { scope: ProgrammingScope::Device(device), .. }
            | Self::Unload { device, .. }
            | Self::Task { device, .. } => Some(device),
            Self::Program { scope: ProgrammingScope::Affected, .. } => None,
        }
    }
}

/// What a worker reports.
///
/// Exhaustive by design: a worker waits for the answer to what it asks, so
/// whoever reads its messages has to know every one of them.
#[derive(Debug)]
pub enum WorkerMessage {
    /// What is being done, and of a load procedure how many controls are
    /// done out of how many; `0` of `0` while there is no procedure yet.
    Task(String, usize, usize),
    /// Octets done and in total within the current step.
    Data(u64, u64),
    /// The devices the operation is for, in the order of their turn.
    Devices(Vec<ProjectDeviceId>),
    /// It is the turn of this device.
    Started(ProjectDeviceId),
    Phase(Phase),
    /// The load waits for the programming button of `device`, to give it
    /// `address`.
    AwaitingProgrammingMode {
        device: ProjectDeviceId,
        address: IndividualAddress,
        serial_number: Option<[u8; 6]>,
        /// The bus runs through a USB interface, which the operator may
        /// have put into programming mode in place of a button.
        interface: bool,
    },
    /// The load asks for `device`'s access key: without one the device
    /// grants only `level`. Answer with [`Answer::AccessKey`].
    AccessKeyRequest {
        device: ProjectDeviceId,
        level: u8,
    },
    /// The load asks for the certificate of `device`, whose serial number
    /// is `serial`: it answers none of the project's keys, and the project
    /// has no FDSK for it. Answer with [`Answer::Certificate`].
    CertificateRequest {
        device: ProjectDeviceId,
        serial: [u8; 6],
    },
    /// The load asks `question` about `device` and waits. Answer with
    /// [`Answer::Answer`].
    Question {
        device: ProjectDeviceId,
        question: LoadQuestion,
    },
    /// No interface can be used without asking. Answer with
    /// [`Answer::Interface`].
    InterfaceRequest(InterfaceRequest),
    /// An interface that was chosen by itself or by the operator. Sent for each
    /// one the operation uses.
    Interface(Box<InterfaceUse>),
    /// Whether a KNX IP device of the operation is reached over a connection to
    /// itself. Sent for each such device, before anything is said of an
    /// interface.
    Direct(DirectAccess),
    Done(Result<WorkerOutcome, String>),
}

/// What an operation is doing with a device, for whoever wants to know how far
/// it is and not each step of it.
///
/// Exhaustive by design: a front end has a word for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Reading the project and finding a way to the device.
    Preparing,
    Connecting,
    Checking,
    /// Bringing the keys of the device to those of the project.
    Securing,
    Addressing,
    /// Doing what the operation is for: writing, erasing, reading or
    /// comparing. This is the only phase whose extent is known.
    Executing,
    /// Waiting for the device to answer after the restart that ends a load.
    Restarting,
}

impl Phase {
    fn of(stage: LoadStage) -> Self {
        match stage {
            LoadStage::Addressing | LoadStage::ResettingAddress => Self::Addressing,
            LoadStage::Security => Self::Securing,
            LoadStage::Connecting => Self::Connecting,
            LoadStage::Checking | LoadStage::Building => Self::Checking,
            _ => Self::Executing,
        }
    }
}

/// What the operator tells a worker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    UseSerialNumber,
    /// Put the USB interface into programming mode, for an interface
    /// without a programming button.
    SwitchInterface,
    Cancel,
    /// The operator's answer to an access-key request; `None` declines.
    AccessKey(Option<u32>),
    /// The FDSK of the certificate the operator entered for a
    /// certificate request; `None` declines.
    Certificate(Option<[u8; 16]>),
    /// The operator's answer to a [`LoadQuestion`]; `true` goes on.
    Answer(bool),
    /// Try the device again that did not answer.
    Retry,
    /// The interface to use, for an interface request.
    Interface(Box<ChosenInterface>),
}

/// A yes-or-no decision a load leaves to the operator. Declining stops the
/// device's load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadQuestion {
    /// The device does not hold the configured program, so the partial
    /// download its product prefers would become a full one.
    FullDownload,
    /// The device answering has serial number `current`, where the project
    /// last loaded `previous`.
    Replacement { previous: [u8; 6], current: [u8; 6] },
    /// The device answers under another key than the one its last load
    /// left it with. Going on writes the project's tool key and downloads
    /// in full.
    UnexpectedKey,
    /// The device with serial number `serial` holds the right key, but goes on
    /// with a lower sequence number than it has already sent. Going on accepts
    /// that number for this operation, and with it telegrams that were
    /// recorded from the device before.
    LowerSequenceNumber { serial: [u8; 6] },
    /// Another device answers at `address`, which the device is to get.
    /// Going on gives that other device the address of a device without
    /// one, by its serial number; it keeps everything else it holds.
    ConflictingDevice { address: IndividualAddress },
    /// Nothing answers at `address`, the device's address, where the load
    /// was not to load it: the device was reset to its factory state, or
    /// moved. `answers_at` is where its serial number answers. Going on
    /// loads the address: by its programming button, or its serial number.
    AbsentDevice { address: IndividualAddress, answers_at: Option<IndividualAddress> },
}

impl LoadQuestion {
    /// What the operator is told before the question.
    pub fn finding(self, device: &ProjectDeviceId) -> String {
        match self {
            Self::FullDownload => format!("{device} does not hold the configured program."),
            Self::Replacement { previous, current } => {
                format!("{device} was {}; {} answers in its place.", format_serial(&previous), format_serial(&current))
            }
            Self::UnexpectedKey => {
                format!("{device} answers under another key than the one last loaded (factory reset?).")
            }
            Self::LowerSequenceNumber { serial } => format!(
                "{device} ({}) goes on with a lower sequence number than it already used (factory reset?).",
                format_serial(&serial)
            ),
            Self::ConflictingDevice { address } => {
                format!("Another device answers at {address}, the address of {device}.")
            }
            Self::AbsentDevice { address, answers_at: Some(at) } => {
                format!("Nothing answers at {address}, the address of {device}; its serial number answers at {at}.")
            }
            Self::AbsentDevice { address, answers_at: None } => {
                format!("Nothing answers at {address}, the address of {device} (factory reset?).")
            }
        }
    }

    /// The question, answered by yes or no.
    pub fn text(self) -> &'static str {
        match self {
            Self::FullDownload => "Load it completely?",
            Self::Replacement { .. } => "Program the answering device as its replacement?",
            Self::UnexpectedKey => "Write the project's tool key and load it completely?",
            Self::LowerSequenceNumber { .. } => "Accept the lower number, and with it old recorded telegrams?",
            Self::ConflictingDevice { .. } => "Take the address from the other device?",
            // Two ways lead on, so the question names neither.
            Self::AbsentDevice { answers_at: Some(_), .. } => "Load its address?",
            Self::AbsentDevice { answers_at: None, .. } => "Load its address by its programming button?",
        }
    }

    /// Whether [`Answer::UseSerialNumber`] answers the question too: the
    /// device was found by its serial number, so its address can be loaded
    /// by that instead of by the programming button.
    pub fn takes_serial_number(self) -> bool {
        matches!(self, Self::AbsentDevice { answers_at: Some(_), .. })
    }

    /// Whether [`Answer::Retry`] answers the question too: nothing speaks
    /// against the load but that the device did not answer.
    pub fn can_retry(self) -> bool {
        matches!(self, Self::AbsentDevice { .. })
    }

    /// The progress line once the operator agreed.
    pub fn accepted(self, device: &ProjectDeviceId) -> String {
        match self {
            Self::FullDownload => format!("{device}: loading completely"),
            Self::Replacement { .. } => format!("{device}: programming the replacement"),
            Self::UnexpectedKey => format!("{device}: writing the project's tool key"),
            Self::LowerSequenceNumber { .. } => format!("{device}: accepting its lower sequence number"),
            Self::ConflictingDevice { address } => format!("{device}: freeing {address}"),
            Self::AbsentDevice { address, .. } => format!("{device}: loading its address {address}"),
        }
    }
}

/// How an operation ended that got as far as the bus.
#[derive(Debug)]
pub struct WorkerOutcome {
    pub summary: String,
    pub execution: ProjectResult<ProjectBatchReport>,
    /// Exact product/dependency closure whose persisted evidence may have
    /// changed during this operation.
    pub status_scope: BTreeSet<ProjectDeviceId>,
}

/// What a job reaches the bus through. A KNX IP device is reached over a
/// connection to itself where that works, whatever this says.
#[derive(Debug, Clone)]
pub enum JobTarget {
    /// The interface chosen before the job.
    Fixed(BusTarget),
    /// An interface chosen by hand, which has to be found first.
    Pinned(PinnedInterface),
    /// KNXnet/IP routing, on a network that is looked up by its name.
    Routing(RoutingSelection),
    /// The interface the project's topology, what is known of interfaces and
    /// a search choose for the job's devices, once they are planned.
    Automatic,
}

/// What opens the routing of `selection` now.
fn routing_target(
    selection: &RoutingSelection,
    store: &ProjectStore,
    security: &SecurityArgs,
) -> Result<BusTarget, String> {
    let present = local_networks().map_err(|error| format!("listing this machine's networks: {error}"))?;

    // A keyring stands in for the keys of the project. Otherwise only this key
    // is read: that another one is missing is no reason against routing.
    let key = || {
        if security.keyring_path().is_some() {
            let keyring = security.load_keyring().map_err(|error| error_message(&error))?;

            return keyring
                .and_then(|keyring| keyring.backbone.as_ref()?.key().copied())
                .ok_or_else(|| "the keyring has none".to_owned());
        }

        let id = KeyId { scope: KeyScope::IpBackbone, kind: KeyKind::BackboneKey };
        let keys = store.keys().ok_or("the project has no keys")?;
        let record = keys.read(&id, None).map_err(|error| error_message(&error))?.ok_or("the project has none")?;

        record.value.key16().map_err(|error| error.to_string())
    };

    let target = selection.target(store.authored(), &present, key).map_err(|error| error.to_string())?;

    Ok(BusTarget::IpRouting(target))
}

/// One operation with everything a worker needs for it.
pub struct Job {
    pub request: OperationRequest,
    /// What is queued behind it. If the queue will need an interface, it is
    /// settled before the first device is touched.
    pub upcoming: Vec<OperationRequest>,
    pub project_path: PathBuf,
    pub target: JobTarget,
    /// Where this computer's networks are searched for interfaces.
    pub networks: Vec<Ipv4Addr>,
    pub knowledge: InterfaceKnowledge,
    pub master_data: Option<PathBuf>,
    pub security: SecurityArgs,
    /// Where to record what goes over the bus.
    pub traffic: Option<OwnTraffic>,
}

/// One connection of a job, and the devices it reaches.
struct Route {
    target: BusTarget,
    devices: Vec<ProjectDeviceId>,
}

/// The two channels to a running worker.
pub struct Worker {
    /// What it reports. [`WorkerMessage::Done`] is the last message.
    pub messages: Receiver<WorkerMessage>,
    pub answers: UnboundedSender<Answer>,
    /// Set to end the operation before its next device. This is no
    /// [`Answer`], since those are only read while a question is open.
    pub stop: Arc<AtomicBool>,
}

/// Start `job`. The project file has to hold what the operation is to work
/// with: the worker reads it from disk.
pub fn spawn(job: Job) -> Worker {
    let (tx, messages) = channel();
    let (answers, mut control) = unbounded_channel();
    let stop = Arc::new(AtomicBool::new(false));
    let is_stopped = Arc::clone(&stop);

    std::thread::spawn(move || {
        let outcome = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime.block_on(run(&job, &tx, &mut control, &is_stopped)),
            Err(error) => Err(format!("starting the async runtime: {error}")),
        };

        let _ = tx.send(WorkerMessage::Done(outcome));
    });

    Worker { messages, answers, stop }
}

async fn run(
    job: &Job,
    tx: &Sender<WorkerMessage>,
    control: &mut UnboundedReceiver<Answer>,
    stop: &AtomicBool,
) -> Result<WorkerOutcome, String> {
    match &job.request {
        OperationRequest::Program { operation, scope, current_address } => {
            program(job, *operation, scope, *current_address, tx, control, stop).await
        }
        OperationRequest::Unload { device, scope } => unload(job, device, *scope, tx, control, stop).await,
        OperationRequest::Task { device, task } => run_task(job, device, *task, tx, control, stop).await,
    }
}

impl Job {
    fn load(
        &self,
        selected: &[ProjectDeviceId],
        selection: BatchSelection,
        task: ProjectTask,
    ) -> Result<ProjectOperationInputs, String> {
        let store = ProjectStore::open(&self.project_path).map_err(|error| format!("opening project: {error}"))?;

        let mut request = ProjectInputRequest::new(selected, selection, task);
        request.sources.master_data = self.master_data.as_deref();
        request.sources.keyring_path = self.security.keyring_path();

        ProjectOperationInputs::load(store, request, || self.security.load_keyring().map_err(Into::into))
            .map_err(|error| format!("loading project inputs: {}", error_message(&error)))
    }

    /// What reaches the devices of `programming`: connections to the devices
    /// themselves, and for all others what [`Self::target`] says.
    async fn routes(
        &self,
        programming: &ProjectProgramming,
        tx: &Sender<WorkerMessage>,
        control: &mut UnboundedReceiver<Answer>,
    ) -> Result<Vec<Route>, String> {
        let store = ProjectStore::open(&self.project_path).map_err(|error| format!("opening project: {error}"))?;
        let is_direct_already = matches!(self.target, JobTarget::Fixed(BusTarget::IpDeviceManagement(_)));

        // One search does for everything.
        let mut found = None;
        let mut direct = Vec::new();
        let mut others = Vec::new();

        for planned in programming.plan().devices() {
            let Some(device) = DirectDevice::of(planned, store.authored()).filter(|_| !is_direct_already) else {
                others.push(planned.id().clone());
                continue;
            };

            let result = self.direct_target(&device, &store, &mut found, tx).await;
            let refusal = result.as_ref().err().cloned();
            let _ = tx.send(WorkerMessage::Direct(DirectAccess { device: device.id.clone(), refusal }));

            match result {
                Ok(target) => direct.push(Route { target, devices: vec![device.id] }),
                Err(_) => others.push(device.id),
            }
        }

        let mut routes = Vec::new();

        match &self.target {
            JobTarget::Fixed(target) => routes.push(Route { target: target.clone(), devices: others }),
            JobTarget::Pinned(pinned) if !others.is_empty() => {
                let target = self.pinned_target(pinned, found, tx).await?;

                routes.push(Route { target, devices: others });
            }
            JobTarget::Routing(selection) if !others.is_empty() => {
                routes.push(Route { target: routing_target(selection, &store, &self.security)?, devices: others });
            }
            JobTarget::Pinned(_) | JobTarget::Routing(_) => {}
            JobTarget::Automatic => {
                let is_ahead = others.is_empty();
                if is_ahead && self.upcoming.is_empty() {
                    return Ok(direct);
                }

                let found = match found {
                    Some(found) => found,
                    None => self.search(tx).await,
                };
                let found = self.identify(found, tx).await;

                // An interface is good for every device of the project, so
                // once one is settled for this job the queue has one too. Only
                // where this job needs none is it looked for ahead.
                if is_ahead {
                    let upcoming = self.upcoming.iter();
                    others = upcoming
                        .filter_map(|request| needs_interface(request, store.authored(), &found.found))
                        .collect();
                }
                if !others.is_empty() {
                    let legs = self.legs(&others, &store, &found, tx, control).await?;
                    if !is_ahead {
                        let is_partial = legs.len() > 1 || !direct.is_empty();
                        for Leg { interface, target, devices } in legs {
                            let used = InterfaceUse { interface, devices: devices.clone(), is_partial };
                            let _ = tx.send(WorkerMessage::Interface(Box::new(used)));
                            routes.push(Route { target, devices });
                        }
                    }
                }
            }
        }

        // An IP device may be the interface of the other ones, and restarts at
        // the end of its load. Its turn is therefore last.
        routes.retain(|route| !route.devices.is_empty());
        routes.extend(direct);

        Ok(routes)
    }

    /// Run `programming` over `routes`. The connections before this only try
    /// whether there is a way, and are not recorded.
    async fn execute(
        &self,
        programming: ProjectProgramming,
        routes: Vec<Route>,
        progress: &mut WorkerProgress<'_>,
    ) -> ProjectResult<ProjectBatchReport> {
        stage(progress.tx, "Connecting to the bus");

        let legs = routes.into_iter().map(|route| (route.target, route.devices)).collect();
        let connect = |target: BusTarget, security| {
            let mut builder = KnxBus::builder().with_security(security);
            if let Some(traffic) = self.traffic.clone() {
                builder = builder.with_tap(move |direction, cemi, medium| traffic.record(direction, cemi, medium));
            }

            async move { builder.connect(&target).await }
        };

        programming.execute_over(legs, connect, progress).await
    }

    /// Ask the USB interfaces among `search` what they are. One of them is
    /// about to be used, so they may be set up for it.
    async fn identify(&self, mut search: InterfaceSearch, tx: &Sender<WorkerMessage>) -> InterfaceSearch {
        if search.found.iter().any(|found| matches!(found.access, InterfaceAccess::Usb { .. })) {
            stage(tx, "Asking the USB interfaces what they are");
        }
        UsbIdentities::default().complete(&mut search.found, UsbIdentification::BringUp).await;

        search
    }

    async fn search(&self, tx: &Sender<WorkerMessage>) -> InterfaceSearch {
        stage(tx, "Searching for interfaces");

        search(SearchPlan { addresses: self.networks.clone(), server: None, notes: Vec::new() }).await
    }

    /// What opens the interface that was chosen by hand, as it is there now.
    /// `found` is what a search for the devices themselves came back with.
    async fn pinned_target(
        &self,
        pinned: &PinnedInterface,
        found: Option<InterfaceSearch>,
        tx: &Sender<WorkerMessage>,
    ) -> Result<BusTarget, String> {
        stage(tx, &format!("Looking for the interface {}", pinned.label()));

        let search = async || {
            let found = match found {
                Some(found) => found,
                None => self.search(tx).await,
            };

            self.identify(found, tx).await
        };
        let found = pinned.find(search).await.map_err(|error| error.to_string())?;
        let credentials = Credentials {
            security: &self.security,
            project_path: Some(&self.project_path),
            knowledge: &self.knowledge,
        };

        target_for(&found, credentials).map_err(|error| error.to_string())
    }

    /// The keys of secured interfaces, except for those that were entered: of
    /// the ETS keyring, or else of the project.
    fn keyring(&self, store: &ProjectStore) -> Result<Option<Keyring>, String> {
        match self.security.keyring_path() {
            Some(_) => self.security.load_keyring().map_err(|error| format!("loading the keyring: {error}")),
            None => Ok(project_keyring(store).ok()),
        }
    }

    /// A connection to `device` itself. The search for it is left in `found`.
    async fn direct_target(
        &self,
        device: &DirectDevice,
        store: &ProjectStore,
        found: &mut Option<InterfaceSearch>,
        tx: &Sender<WorkerMessage>,
    ) -> Result<BusTarget, NotDirect> {
        if let Some(refusal) = device.ruled_out() {
            return Err(refusal);
        }

        let keyring = self.keyring(store).map_err(NotDirect::Credentials)?;
        let found = match found {
            Some(found) => found,
            None => found.insert(self.search(tx).await),
        };

        // As with an interface, the operation opens its own connection, with
        // the keys of its device. The device takes one at a time.
        let connect = async |target: &BusTarget| {
            stage(tx, &format!("Connecting directly to {}", device.id));

            let bus = KnxBus::connect(target).await.map_err(|error| error.to_string())?;
            let serial = bus.local_interface().and_then(|local| local.serial);
            bus.disconnect().await.map_err(|error| error.to_string())?;

            Ok(serial)
        };

        device.target(store.authored(), &found.found, &self.knowledge, keyring.as_ref(), connect).await
    }

    /// The interfaces of those `found` that reach `devices` best. A secured
    /// tunnel takes its credentials from what the operator entered, the
    /// keyring, or else from the project's own keys.
    async fn legs(
        &self,
        devices: &[ProjectDeviceId],
        store: &ProjectStore,
        found: &InterfaceSearch,
        tx: &Sender<WorkerMessage>,
        control: &mut UnboundedReceiver<Answer>,
    ) -> Result<Vec<Leg>, String> {
        let keyring = self.keyring(store)?;
        let chooser = InterfaceChooser { project: store.authored(), devices, keyring: keyring.as_ref() };

        // An interface is only known to have a free tunnel once one is open.
        // It is closed again, as the operation opens its own with the keys of
        // its devices.
        let connect = async |target: &BusTarget| {
            let bus = KnxBus::connect(target).await.map_err(|error| error.to_string())?;

            bus.disconnect().await.map_err(|error| error.to_string())
        };
        let ask = async |request| {
            let _ = tx.send(WorkerMessage::InterfaceRequest(request));

            loop {
                match control.recv().await {
                    Some(Answer::Interface(chosen)) => return Some(*chosen),
                    Some(Answer::Cancel) | None => return None,
                    // Left over from an earlier prompt.
                    Some(_) => {}
                }
            }
        };
        let stage = |text: &str| stage(tx, text);
        let choice = chooser.choose(found, self.knowledge.clone(), &connect, ask, stage).await?;

        chooser.split(choice, &found.found, &connect, stage).await
    }
}

fn stage(tx: &Sender<WorkerMessage>, text: &str) {
    let _ = tx.send(WorkerMessage::Task(text.to_owned(), 0, 0));
}

/// Run one task that loads nothing, and word what it found for the result
/// view. A device that differs from the project is a result, not a
/// failure: the task did what it was asked.
async fn run_task(
    job: &Job,
    device: &ProjectDeviceId,
    task: DeviceTask,
    tx: &Sender<WorkerMessage>,
    control: &mut UnboundedReceiver<Answer>,
    stop: &AtomicBool,
) -> Result<WorkerOutcome, String> {
    stage(tx, "Opening project");

    let inputs = job.load(std::slice::from_ref(device), BatchSelection::Selected, task.task())?;
    let programming =
        inputs.into_programming().map_err(|error| format!("resolving project device: {}", error_message(&error)))?;
    if programming.plan().devices().len() != 1 {
        return Err("the task did not resolve exactly one device".into());
    }

    let routes = job.routes(&programming, tx, control).await?;
    let mut progress = WorkerProgress { tx, control: Some(control), stop, serial_number: None, interface: false };
    let execution = job.execute(programming, routes, &mut progress).await;

    let summary = match &execution {
        Ok(report) => device_task_summary(task, device, report),
        // The failure is shown in its place.
        Err(_) => String::new(),
    };

    Ok(WorkerOutcome {
        summary,
        execution,
        // Nothing was written, to the device or to its record.
        status_scope: BTreeSet::new(),
    })
}

/// What `task` found on `device`, as the lines the result view shows.
fn device_task_summary(task: DeviceTask, device: &ProjectDeviceId, report: &ProjectBatchReport) -> String {
    let found = report.devices.first();

    let mut lines = Vec::new();

    match task {
        DeviceTask::Restart => lines.push(format!("Restarted {device}")),
        DeviceTask::Compare | DeviceTask::CompareAll => match found.and_then(|found| found.comparison.as_ref()) {
            Some(comparison) => {
                lines.push(if comparison.is_equal() {
                    format!("{device} holds what the project configures")
                } else {
                    format!("{device} differs from the project")
                });
                lines.push(String::new());
                lines.extend(comparison_lines(comparison));
            }
            None => lines.push(format!("{device} was not compared")),
        },
        DeviceTask::Info => match found.and_then(|found| found.info.as_ref()) {
            Some(info) => {
                lines.push(format!("{device} says:"));
                lines.push(String::new());
                lines.extend(info_lines(info));
            }
            None => lines.push(format!("{device} said nothing")),
        },
        DeviceTask::Read => match found.and_then(|found| found.adjusted.as_deref()) {
            Some(read) => {
                lines.push(format!("{device} holds:"));
                lines.push(String::new());
                lines.extend(read_lines(read));
            }
            None => lines.push(format!("{device} was not read")),
        },
    }

    lines.join("\n")
}

async fn program(
    job: &Job,
    operation: ProgrammingOperation,
    scope: &ProgrammingScope,
    current_address: Option<IndividualAddress>,
    tx: &Sender<WorkerMessage>,
    control: &mut UnboundedReceiver<Answer>,
    stop: &AtomicBool,
) -> Result<WorkerOutcome, String> {
    stage(tx, "Opening project");

    let affected_only = *scope == ProgrammingScope::Affected;
    if operation == ProgrammingOperation::OverwriteIndividualAddress && affected_only {
        return Err("overwrite IA requires one selected device".into());
    }

    // An operation with nothing to do ends well, and names no device whose
    // record it could have changed.
    let nothing_to_do = |summary: &str| WorkerOutcome {
        summary: summary.to_owned(),
        execution: Ok(Default::default()),
        status_scope: BTreeSet::new(),
    };

    let inputs = job.load(selected(scope), programming_batch_selection(scope), operation.task())?;
    let product_scope = inputs.product_scope().clone();

    let mut programming =
        inputs.into_programming().map_err(|error| format!("planning project download: {}", error_message(&error)))?;
    if operation == ProgrammingOperation::Partial
        && !affected_only
        && programming.plan().devices().iter().all(|device| device.status().is_complete())
    {
        return Ok(nothing_to_do("Selected device has no stale project data"));
    }

    if programming.plan().devices().is_empty() {
        return Ok(nothing_to_do("No affected devices"));
    }

    let requirements = programming.requirements();
    if operation == ProgrammingOperation::Application
        && let Some(ProjectSetupRequirement::GenerateToolKey { device }) = requirements
            .iter()
            .find(|requirement| matches!(requirement, ProjectSetupRequirement::GenerateToolKey { .. }))
    {
        return Err(format!("{device} has no Tool Key; commission its address first"));
    }

    if requirements.contains(&ProjectSetupRequirement::RecoverProject) {
        return Err("project keys/state require recovery; use knx-loader recover-state".into());
    }

    let mut policy = ProgrammingPolicy::default();

    // Overwriting a known IA retains the device's Security Mode and Tool Key.
    policy.generate_missing_tool_keys = operation != ProgrammingOperation::OverwriteIndividualAddress;
    programming.set_policy(policy);

    let plan = programming.plan();
    let address_targets = plan
        .devices()
        .iter()
        .filter(|device| plan.impact().selected.contains(device.id()) && device.mutates_address())
        .map(|device| device.id().clone())
        .collect::<Vec<_>>();
    let needs_programming_button =
        address_targets.iter().any(|device| plan.device(device).expect("planned device").serial_target().is_none());

    let _ = tx.send(WorkerMessage::Devices(plan.devices().iter().map(|device| device.id().clone()).collect()));

    let target_label = if affected_only { "Affected devices" } else { "Selected device" };

    stage(
        tx,
        &format!(
            "{target_label}: {}",
            plan.devices().iter().map(|device| device.id().to_string()).collect::<Vec<_>>().join(", ")
        ),
    );

    let interactive_assignment =
        !affected_only && operation != ProgrammingOperation::OverwriteIndividualAddress && address_targets.len() == 1;

    // The serial number the operator may switch to while the load waits for
    // the button.
    let mut assignment_serial = None;

    match operation {
        ProgrammingOperation::OverwriteIndividualAddress => {
            let current = current_address.ok_or_else(|| "overwrite IA requires the current address".to_string())?;
            let device =
                address_targets.first().ok_or_else(|| "overwrite IA requires one address target".to_string())?;
            programming.set_current_address(device, Some(current)).map_err(|error| error.to_string())?;
        }
        _ if interactive_assignment => {
            // The load waits for the button first; the prompt
            // offers the serial number while it waits.
            let device = &address_targets[0];
            let planned = programming.plan().device(device).expect("address target comes from the plan");
            assignment_serial = planned.serial_target();
            programming.use_programming_button(device, true).map_err(|error| error.to_string())?;
        }
        _ if needs_programming_button && (affected_only || address_targets.len() != 1) => {
            return Err(
                "multiple selected devices require physical programming mode; commission them one at a time".into()
            );
        }
        _ => {}
    }

    if programming.inputs().state_requirement() == Some(ProjectSetupRequirement::InitializeProject) {
        programming.initialize().map_err(|error| format!("initializing project state: {error}"))?;
    }

    let routes = job.routes(&programming, tx, control).await?;

    // Only a USB interface is reached through local management while the
    // load runs over the bus behind it; a device management connection
    // loads its device without a wait.
    let interface = matches!(routes[..], [Route { target: BusTarget::Usb(_), .. }]);
    let mut progress = WorkerProgress { tx, control: Some(control), stop, serial_number: assignment_serial, interface };
    let execution = job.execute(programming, routes, &mut progress).await;
    let completed = execution
        .as_ref()
        .map(|report| report.devices.iter().map(|device| device.id.to_string()).collect::<Vec<_>>().join(", "))
        .unwrap_or_default();

    let verb = match operation {
        ProgrammingOperation::IndividualAddress | ProgrammingOperation::OverwriteIndividualAddress => "Addressed",
        ProgrammingOperation::Application => "Loaded",
        ProgrammingOperation::All | ProgrammingOperation::Partial => "Programmed",
    };

    Ok(WorkerOutcome { summary: format!("{verb} {completed}"), execution, status_scope: product_scope })
}

/// Whether the load goes on waiting for the programming button, from the
/// operator's commands so far. A cancellation is never lost behind a serial
/// shortcut that is not available.
fn programming_mode_decision(
    control: &mut UnboundedReceiver<Answer>,
    serial_number: Option<[u8; 6]>,
    interface: bool,
    waited: Duration,
) -> ProgrammingModeWait {
    loop {
        match control.try_recv() {
            Ok(Answer::UseSerialNumber) if serial_number.is_some() => {
                return ProgrammingModeWait::UseSerialNumber;
            }
            Ok(Answer::SwitchInterface) if interface => return ProgrammingModeWait::SwitchInterface,
            // Answers left over from an earlier prompt.
            Ok(
                Answer::UseSerialNumber
                | Answer::SwitchInterface
                | Answer::AccessKey(_)
                | Answer::Certificate(_)
                | Answer::Answer(_)
                | Answer::Retry
                | Answer::Interface(_),
            ) => {}
            Ok(Answer::Cancel) | Err(TryRecvError::Disconnected) => {
                return ProgrammingModeWait::Cancel;
            }
            Err(TryRecvError::Empty) => {
                return ProgrammingModeWait::until(waited, PROGRAMMING_MODE_TIMEOUT);
            }
        }
    }
}

/// The operator's answer to a [`LoadQuestion`]. A cancellation or a closed
/// front end declines.
async fn question_decision(control: &mut UnboundedReceiver<Answer>) -> bool {
    loop {
        match control.recv().await {
            Some(Answer::Answer(accepted)) => return accepted,
            Some(Answer::Cancel) | None => return false,
            // Left over from an earlier prompt.
            Some(_) => {}
        }
    }
}

fn selected(scope: &ProgrammingScope) -> &[ProjectDeviceId] {
    match scope {
        ProgrammingScope::Device(device) => std::slice::from_ref(device),
        ProgrammingScope::Affected => &[],
    }
}

fn programming_batch_selection(scope: &ProgrammingScope) -> BatchSelection {
    match scope {
        ProgrammingScope::Affected => BatchSelection::AllStale,
        // Programming the selected device is deliberately independent from
        // repairing its dependency closure. Any consumers made stale by an IA or
        // security change retain that status for the explicit "affected" action.
        ProgrammingScope::Device(_) => BatchSelection::Selected,
    }
}

async fn unload(
    job: &Job,
    device: &ProjectDeviceId,
    scope: UnloadScope,
    tx: &Sender<WorkerMessage>,
    control: &mut UnboundedReceiver<Answer>,
    stop: &AtomicBool,
) -> Result<WorkerOutcome, String> {
    stage(tx, "Opening project");

    let inputs = job.load(std::slice::from_ref(device), BatchSelection::Selected, scope.task())?;
    let product_scope = inputs.product_scope().clone();

    let mut programming =
        inputs.into_programming().map_err(|error| format!("resolving project device: {}", error_message(&error)))?;
    if programming.plan().devices().len() != 1 {
        return Err("project unload did not resolve exactly one device".into());
    }

    programming.set_policy(ProgrammingPolicy::default());

    let routes = job.routes(&programming, tx, control).await?;
    let mut progress = WorkerProgress { tx, control: Some(control), stop, serial_number: None, interface: false };
    let execution = job.execute(programming, routes, &mut progress).await;

    Ok(WorkerOutcome {
        summary: format!("Unloaded {} from {device}", scope.label().to_lowercase()),
        execution,
        status_scope: product_scope,
    })
}

/// Forwards progress to the front end, and the operator's commands to a
/// load waiting for a programming button.
struct WorkerProgress<'a> {
    tx: &'a Sender<WorkerMessage>,
    /// The operator's commands; `None` where nobody can answer.
    control: Option<&'a mut UnboundedReceiver<Answer>>,
    /// Whether the operator wants no further device to be started.
    stop: &'a AtomicBool,
    /// The serial number the operator may switch to.
    serial_number: Option<[u8; 6]>,
    /// Whether the operator may put the bus's USB interface into
    /// programming mode.
    interface: bool,
}

impl WorkerProgress<'_> {
    /// Puts `question` to the operator. Where nobody can answer, the load
    /// stops: every question guards a change the operator did not ask for.
    async fn ask(&mut self, device: &ProjectDeviceId, question: LoadQuestion) -> bool {
        let Some(control) = self.control.as_deref_mut() else { return false };

        let _ = self.tx.send(WorkerMessage::Question { device: device.clone(), question });
        question_decision(control).await
    }
}

impl ProgrammingObserver for WorkerProgress<'_> {
    fn cancelled(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn started(&mut self, device: &ProjectDeviceId, options: DownloadOptions) {
        let _ = self.tx.send(WorkerMessage::Started(device.clone()));
        let _ = self.tx.send(WorkerMessage::Task(format!("{device}: {}", options_label(options)), 0, 0));
    }

    fn progress(&mut self, device: &ProjectDeviceId, stage: LoadStage) {
        // The worker reports the number of fully completed preceding steps,
        // so a front end can add the current step's progress to them.
        let message = match stage {
            LoadStage::Executing { control, of, step } => WorkerMessage::Task(format!("{device}: {step}"), control, of),
            stage => WorkerMessage::Task(format!("{device}: {}", stage_label(stage)), 0, 0),
        };

        let _ = self.tx.send(WorkerMessage::Phase(Phase::of(stage)));
        let _ = self.tx.send(message);
    }

    fn awaiting_restart(&mut self, device: &ProjectDeviceId) {
        let _ = self.tx.send(WorkerMessage::Phase(Phase::Restarting));
        let _ = self.tx.send(WorkerMessage::Task(format!("{device}: waiting for its restart"), 0, 0));
    }

    async fn access_key(&mut self, device: &ProjectDeviceId, level: u8) -> Option<u32> {
        let control = self.control.as_deref_mut()?;
        let _ = self.tx.send(WorkerMessage::AccessKeyRequest { device: device.clone(), level });

        // The project session stores a key that grants access as the
        // device's own, so the operator is asked once per locked device.
        loop {
            match control.recv().await {
                Some(Answer::AccessKey(key)) => return key,
                Some(Answer::Cancel) | None => return None,
                // Left over from an earlier prompt.
                Some(_) => {}
            }
        }
    }

    async fn device_certificate(&mut self, device: &ProjectDeviceId, serial: [u8; 6]) -> Option<[u8; 16]> {
        let control = self.control.as_deref_mut()?;
        let _ = self.tx.send(WorkerMessage::CertificateRequest { device: device.clone(), serial });

        // The project session stores an FDSK that opened the device, so
        // the operator is asked once per device.
        loop {
            match control.recv().await {
                Some(Answer::Certificate(fdsk)) => return fdsk,
                Some(Answer::Cancel) | None => return None,
                // Left over from an earlier prompt.
                Some(_) => {}
            }
        }
    }

    async fn confirm_full_download(&mut self, device: &ProjectDeviceId) -> bool {
        self.ask(device, LoadQuestion::FullDownload).await
    }

    async fn confirm_replacement(&mut self, device: &ProjectDeviceId, previous: [u8; 6], current: [u8; 6]) -> bool {
        self.ask(device, LoadQuestion::Replacement { previous, current }).await
    }

    async fn confirm_unexpected_key(&mut self, device: &ProjectDeviceId) -> bool {
        self.ask(device, LoadQuestion::UnexpectedKey).await
    }

    async fn confirm_lower_sequence_number(&mut self, device: &ProjectDeviceId, serial: [u8; 6]) -> bool {
        self.ask(device, LoadQuestion::LowerSequenceNumber { serial }).await
    }

    async fn unload_conflicting_device(&mut self, device: &ProjectDeviceId, address: IndividualAddress) -> bool {
        self.ask(device, LoadQuestion::ConflictingDevice { address }).await
    }

    async fn load_address(
        &mut self,
        device: &ProjectDeviceId,
        address: IndividualAddress,
        answers_at: Option<IndividualAddress>,
    ) -> AddressLoad {
        let Some(control) = self.control.as_deref_mut() else { return AddressLoad::Declined };

        let question = LoadQuestion::AbsentDevice { address, answers_at };
        let _ = self.tx.send(WorkerMessage::Question { device: device.clone(), question });

        // A yes waits for the programming button. The serial number is taken
        // instead only where it answers.
        loop {
            match control.recv().await {
                Some(Answer::Answer(true)) => return AddressLoad::ProgrammingButton,
                Some(Answer::Retry) => return AddressLoad::Retry,
                Some(Answer::UseSerialNumber) if answers_at.is_some() => return AddressLoad::SerialNumber,
                Some(Answer::Answer(false) | Answer::Cancel) | None => return AddressLoad::Declined,
                Some(_) => {}
            }
        }
    }

    async fn awaiting_programming_mode(
        &mut self,
        device: &ProjectDeviceId,
        address: IndividualAddress,
        waited: Duration,
    ) -> ProgrammingModeWait {
        let Some(control) = self.control.as_deref_mut() else {
            if waited.is_zero() {
                let message = format!("{device}: press the programming button to give it {address}");
                let _ = self.tx.send(WorkerMessage::Task(message, 0, 0));
            }

            return ProgrammingModeWait::until(waited, PROGRAMMING_MODE_TIMEOUT);
        };

        if waited.is_zero() {
            let _ = self.tx.send(WorkerMessage::AwaitingProgrammingMode {
                device: device.clone(),
                address,
                serial_number: self.serial_number,
                interface: self.interface,
            });
        }

        programming_mode_decision(control, self.serial_number, self.interface, waited)
    }
}

fn stage_label(stage: LoadStage) -> &'static str {
    match stage {
        LoadStage::Addressing => "assigning the individual address",
        LoadStage::Security => "reconciling Data Secure",
        LoadStage::Connecting => "connecting and identifying the mask",
        LoadStage::Checking => "authorizing and checking the device",
        LoadStage::Building => "building the download",
        LoadStage::ResettingAddress => "resetting the individual address",
        _ => "programming",
    }
}

/// What a download with `options` loads, for a progress line.
fn options_label(options: DownloadOptions) -> String {
    let mut parts = Vec::new();

    if options.intersects(DownloadOptions::INDIVIDUAL_ADDRESS) {
        parts.push("individual address");
    }

    if options.contains(DownloadOptions::FULL_APPLICATION) {
        parts.push("application");
    } else {
        if options.contains(DownloadOptions::PARAMETERS) {
            parts.push("parameters");
        }

        if options.contains(DownloadOptions::GROUP_COMMUNICATION) {
            parts.push("group communication");
        }
    }

    if options.intersects(DownloadOptions::MEDIUM_CONFIGURATION.without(DownloadOptions::APPLICATION)) {
        parts.push("medium configuration");
    }

    if parts.is_empty() { "programming".into() } else { parts.join(" + ") }
}

#[cfg(test)]
mod tests {
    use zweidraehte_commissioning::{BatchSelection, ProjectTask};

    use zweidraehte_client::cli::SecurityArgs;
    use zweidraehte_client::{BusTarget, FoundInterface, IndividualAddress, InterfaceAccess};
    use zweidraehte_commissioning::interface::{InterfaceKey, InterfaceKnowledge};

    use crate::fixture::bench;
    use crate::interface::{EnteredCredentials, InterfaceSearch, PinnedInterface, RoutingKey, RoutingSelection};
    use crate::keys::EditableKey;
    use crate::project::ProjectEditor;

    use super::{
        Answer, DeviceTask, Job, JobTarget, OperationRequest, PROGRAMMING_MODE_TIMEOUT, ProgrammingOperation,
        ProgrammingScope, UnloadScope, programming_batch_selection, programming_mode_decision, question_decision,
        routing_target, selected,
    };
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::sync::mpsc::channel;
    use std::time::Duration;
    use tokio::sync::mpsc::unbounded_channel;
    use zweidraehte_download::ProgrammingModeWait;
    use zweidraehte_project::{ProjectDeviceId, ProjectStore};

    /// The interface that was chosen by hand is found where it is now, and
    /// nothing takes its place. The endpoint it had is one on this machine that
    /// never answers.
    #[tokio::test]
    async fn the_interface_chosen_by_hand_is_used_or_none() {
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback socket");
        let SocketAddr::V4(silent) = silent.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        let serial = [0x00, 0xC5, 0, 0, 0, 9];
        let moved_to = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 3671);
        let server = |serial, is_secured| {
            let mut access = InterfaceAccess::Ip {
                control: moved_to,
                tunnelling: true,
                routing: None,
                device_management: None,
                secured: Default::default(),
            };
            if let InterfaceAccess::Ip { secured, .. } = &mut access {
                secured.tunnelling = is_secured;
            }
            let mut found = FoundInterface::new("Hall", access);
            found.serial_number = Some(serial);

            found
        };

        let (directory, _editor) = bench();
        let mut knowledge = InterfaceKnowledge::default();
        let entered = EnteredCredentials { user: "2".into(), password: "secret".into(), ..Default::default() };
        knowledge.set_credentials(InterfaceKey::Serial(serial), entered.check().expect("they are complete"));

        let pinned = PinnedInterface { serial: Some(serial), ..PinnedInterface::at(silent) };
        let job = Job {
            request: OperationRequest::Task {
                device: ProjectDeviceId::new("button").expect("literal is an identifier"),
                task: DeviceTask::Info,
            },
            upcoming: Vec::new(),
            project_path: directory.path().join("project.knx"),
            target: JobTarget::Pinned(pinned.clone()),
            networks: Vec::new(),
            knowledge,
            master_data: None,
            security: SecurityArgs::default(),
            traffic: None,
        };
        let (tx, _messages) = channel();
        let open =
            |found| job.pinned_target(&pinned, Some(InterfaceSearch { found: vec![found], errors: Vec::new() }), &tx);

        // Nobody waits for the others.
        let (plain, secured, stranger) = tokio::join!(
            open(server(serial, false)),
            open(server(serial, true)),
            open(server([0x00, 0xFA, 1, 2, 3, 4], false)),
        );
        assert!(matches!(plain, Ok(BusTarget::Ip(server)) if server == moved_to));
        assert!(matches!(secured, Ok(BusTarget::IpSecureTunnel(tunnel)) if tunnel.server == moved_to));
        let error = stranger.expect_err("another interface is none");
        assert!(error.contains(&silent.to_string()) && error.contains("was not found"), "{error}");
    }

    #[test]
    fn secure_routing_takes_the_backbone_key_of_the_project() {
        let (_directory, mut editor) = bench();
        let mut selection = RoutingSelection {
            network: None,
            group: [239, 0, 0, 1].into(),
            address: IndividualAddress::new(0, 0, 1),
            key: RoutingKey::Project,
        };
        let security = SecurityArgs::default();
        editor.save(None).expect("the bench saves");

        let open = |editor: &ProjectEditor| ProjectStore::open(editor.path()).expect("the bench opens");
        let error = routing_target(&selection, &open(&editor), &security).err();
        assert!(error.is_some_and(|error| error.starts_with("the backbone key for secure routing")));

        editor.persist_key(&EditableKey::BackboneKey, &"0A".repeat(16)).expect("it is a key");
        let key_of = |selection: &RoutingSelection| match routing_target(selection, &open(&editor), &security) {
            Ok(BusTarget::IpRouting(target)) => target.security.map(|security| security.backbone_key),
            other => panic!("routing, and not {other:?}"),
        };
        assert_eq!(key_of(&selection), Some([0x0A; 16]));

        // One that was entered goes before it.
        selection.key = RoutingKey::Entered([7; 16]);
        assert_eq!(key_of(&selection), Some([7; 16]));
    }

    #[test]
    fn a_task_that_loads_nothing_is_worded_by_what_it_found() {
        use super::{DeviceTask, device_task_summary};
        use zweidraehte_commissioning::ProjectBatchReport;

        assert_eq!(DeviceTask::Compare.task(), ProjectTask::Compare);
        assert_eq!(DeviceTask::Info.task(), ProjectTask::Info);
        assert_eq!(DeviceTask::Read.task(), ProjectTask::Read);
        assert_eq!(DeviceTask::Restart.task(), ProjectTask::Reset);

        // A report that names no device has nothing to word: the task ran
        // and found nothing, which is said and not left blank.
        let device = ProjectDeviceId::new("button").expect("literal is an identifier");
        let nothing = ProjectBatchReport::default();

        assert_eq!(device_task_summary(DeviceTask::Restart, &device, &nothing), "Restarted button");
        assert_eq!(device_task_summary(DeviceTask::Compare, &device, &nothing), "button was not compared");
        assert_eq!(device_task_summary(DeviceTask::Info, &device, &nothing), "button said nothing");
        assert_eq!(device_task_summary(DeviceTask::Read, &device, &nothing), "button was not read");
    }

    #[test]
    fn unload_scopes_select_the_corresponding_unload() {
        use zweidraehte_download::DownloadOptions;

        assert_eq!(UnloadScope::Application.task(), ProjectTask::Unload(DownloadOptions::APPLICATION));
        assert_eq!(
            UnloadScope::All.task(),
            ProjectTask::Unload(DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION)
        );
    }

    #[test]
    fn an_occupied_address_is_asked_about_by_its_address() {
        use super::LoadQuestion;
        use zweidraehte_client::IndividualAddress;

        let device = ProjectDeviceId::new("button").expect("literal is an identifier");
        let question = LoadQuestion::ConflictingDevice { address: IndividualAddress::new(1, 1, 5) };

        assert_eq!(question.finding(&device), "Another device answers at 1.1.5, the address of button.");
        assert_eq!(question.text(), "Take the address from the other device?");
        assert_eq!(question.accepted(&device), "button: freeing 1.1.5");
    }

    #[test]
    fn programming_operations_keep_their_order() {
        assert_eq!(ProgrammingOperation::ALL[0], ProgrammingOperation::All);
        assert_eq!(ProgrammingOperation::ALL[1], ProgrammingOperation::Partial);
        assert_eq!(ProgrammingOperation::ALL[2], ProgrammingOperation::IndividualAddress);
        assert_eq!(ProgrammingOperation::ALL[3], ProgrammingOperation::OverwriteIndividualAddress);
        assert_eq!(ProgrammingOperation::ALL[4], ProgrammingOperation::Application);

        assert_eq!(ProgrammingOperation::Partial.task(), ProjectTask::Update);
        assert!(matches!(ProgrammingOperation::All.task(), ProjectTask::Load(options)
            if options.contains(zweidraehte_download::DownloadOptions::INDIVIDUAL_ADDRESS)));
    }

    #[test]
    fn cancellation_is_not_lost_behind_an_unavailable_serial_shortcut() {
        let (control, mut receiver) = unbounded_channel();

        control.send(Answer::UseSerialNumber).expect("control receiver remains alive");
        control.send(Answer::Cancel).expect("control receiver remains alive");

        assert_eq!(programming_mode_decision(&mut receiver, None, false, Duration::ZERO), ProgrammingModeWait::Cancel);
    }

    #[test]
    fn the_wait_switches_to_a_known_serial_number_or_times_out() {
        let (control, mut receiver) = unbounded_channel();
        let serial = Some([0, 0xFA, 0, 0, 0, 1]);

        assert_eq!(
            programming_mode_decision(&mut receiver, serial, false, Duration::ZERO),
            ProgrammingModeWait::Continue
        );
        assert_eq!(
            programming_mode_decision(&mut receiver, serial, false, PROGRAMMING_MODE_TIMEOUT),
            ProgrammingModeWait::Stop
        );

        control.send(Answer::UseSerialNumber).expect("control receiver remains alive");

        assert_eq!(
            programming_mode_decision(&mut receiver, serial, false, Duration::from_secs(3)),
            ProgrammingModeWait::UseSerialNumber
        );
    }

    #[test]
    fn the_wait_switches_the_interface_only_where_it_offers_it() {
        let (control, mut receiver) = unbounded_channel();

        // Through a tunnel the key does nothing.
        control.send(Answer::SwitchInterface).expect("control receiver remains alive");

        assert_eq!(
            programming_mode_decision(&mut receiver, None, false, Duration::ZERO),
            ProgrammingModeWait::Continue
        );

        // Through a USB interface it switches the interface.
        control.send(Answer::SwitchInterface).expect("control receiver remains alive");

        assert_eq!(
            programming_mode_decision(&mut receiver, None, true, Duration::from_secs(1)),
            ProgrammingModeWait::SwitchInterface
        );
    }

    #[tokio::test]
    async fn a_question_is_accepted_only_by_its_own_answer() {
        let (control, mut receiver) = unbounded_channel();

        // Leftovers of earlier prompts do not answer the question.
        control.send(Answer::UseSerialNumber).expect("control receiver remains alive");
        control.send(Answer::AccessKey(Some(0x1234_5678))).expect("control receiver remains alive");
        control.send(Answer::Answer(true)).expect("control receiver remains alive");

        assert!(question_decision(&mut receiver).await);

        control.send(Answer::Answer(false)).expect("control receiver remains alive");

        assert!(!question_decision(&mut receiver).await);

        control.send(Answer::Cancel).expect("control receiver remains alive");

        assert!(!question_decision(&mut receiver).await);

        drop(control);

        assert!(!question_decision(&mut receiver).await);
    }

    #[test]
    fn selected_programming_never_expands_to_affected_devices() {
        let device = ProjectDeviceId::new("button").expect("literal is an identifier");
        let one = ProgrammingScope::Device(device.clone());

        assert_eq!(programming_batch_selection(&one), BatchSelection::Selected);
        assert_eq!(selected(&one), [device]);

        assert_eq!(programming_batch_selection(&ProgrammingScope::Affected), BatchSelection::AllStale);
        assert!(selected(&ProgrammingScope::Affected).is_empty());
    }
}
