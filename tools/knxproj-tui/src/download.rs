//! Project programming worker for the synchronous terminal UI.

use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::time::Duration;
use zweidraehte_commissioning::{
    BatchSelection, ProgrammingObserver, ProgrammingPolicy, ProjectBatchReport, ProjectInputRequest,
    ProjectOperationInputs, ProjectSetupRequirement, ProjectTask, Result as ProjectResult,
};

use tokio::sync::mpsc::UnboundedReceiver;

use crate::error_message;
use zweidraehte_client::cli::SecurityArgs;
use zweidraehte_client::{BusTarget, IndividualAddress, KnxBus};
use zweidraehte_download::{DownloadOptions, LoadStage, ProgrammingModeWait};
use zweidraehte_project::{ProjectDeviceId, ProjectStore};

/// How long a load waits for the programming button.
const PROGRAMMING_MODE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// The five programming operations exposed by ETS. Keeping this vocabulary
/// at the UI/worker boundary prevents shortcut names from acquiring subtly
/// different meanings than the operation the worker actually performs.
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

/// The two useful ETS-style device unload scopes.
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
/// it. The three that only read come first: they are the ones reached for
/// without a second thought.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTask {
    Compare,
    Info,
    Read,
    Restart,
}

impl DeviceTask {
    pub const ALL: [Self; 4] = [Self::Compare, Self::Info, Self::Read, Self::Restart];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Compare => "Compare with the project",
            Self::Info => "Device info",
            Self::Read => "Read adjusted parameters",
            Self::Restart => "Restart",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Compare => "Reads the device back and says where it differs from the project. Nothing is written.",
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
            Self::Info => ProjectTask::Info,
            Self::Read => ProjectTask::Read,
            Self::Restart => ProjectTask::Reset,
        }
    }
}

#[derive(Debug)]
pub enum DownloadMsg {
    Task(String, usize, usize),
    Data(u64, u64),
    AwaitingProgrammingMode {
        serial_number: Option<[u8; 6]>,
        /// The bus runs through a USB interface, which the operator may
        /// have put into programming mode in place of a button.
        interface: bool,
    },
    /// The load asks for `device`'s access key: without one the device
    /// grants only `level`. Answer with [`DownloadControl::AccessKey`].
    AccessKeyRequest {
        device: ProjectDeviceId,
        level: u8,
    },
    /// The load asks for the certificate of `device`, whose serial number
    /// is `serial`: it answers none of the project's keys, and the project
    /// has no FDSK for it. Answer with [`DownloadControl::Certificate`].
    CertificateRequest {
        device: ProjectDeviceId,
        serial: [u8; 6],
    },
    /// The load asks `question` about `device` and waits. Answer with
    /// [`DownloadControl::Answer`].
    Question {
        device: ProjectDeviceId,
        question: LoadQuestion,
    },
    Done(Result<DownloadOutcome, String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadControl {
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
}

/// A yes-or-no decision a load leaves to the operator. Declining stops the
/// device's load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
            Self::Replacement { previous, current } => format!(
                "{device} was {}; {} answers in its place.",
                zweidraehte_project::format_serial(&previous),
                zweidraehte_project::format_serial(&current)
            ),
            Self::UnexpectedKey => {
                format!("{device} answers under another key than the one last loaded (factory reset?).")
            }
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
            Self::ConflictingDevice { .. } => "Take the address from the other device?",
            Self::AbsentDevice { answers_at: Some(_), .. } => {
                "Load its address? y: by its programming button, s: by its serial number."
            }
            Self::AbsentDevice { answers_at: None, .. } => "Load its address by its programming button?",
        }
    }

    /// The progress line once the operator agreed.
    pub fn accepted(self, device: &ProjectDeviceId) -> String {
        match self {
            Self::FullDownload => format!("{device}: loading completely"),
            Self::Replacement { .. } => format!("{device}: programming the replacement"),
            Self::UnexpectedKey => format!("{device}: writing the project's tool key"),
            Self::ConflictingDevice { address } => format!("{device}: freeing {address}"),
            Self::AbsentDevice { address, .. } => format!("{device}: loading its address {address}"),
        }
    }
}

#[derive(Debug)]
pub struct DownloadOutcome {
    pub project_path: PathBuf,
    pub summary: String,
    pub execution: ProjectResult<ProjectBatchReport>,
    /// Exact product/dependency closure whose persisted evidence may have
    /// changed during this operation.
    pub status_scope: std::collections::BTreeSet<ProjectDeviceId>,
}

/// What a job reaches the bus through.
#[derive(Debug, Clone)]
pub enum JobTarget {
    /// The interface chosen before the job.
    Fixed(BusTarget),
    /// The interface the project's topology and a search on `networks`
    /// choose for the job's devices, once they are planned.
    Automatic { networks: Vec<std::net::Ipv4Addr> },
}

impl JobTarget {
    /// The interface that reaches `devices`, searched for where it is
    /// automatic. A secured tunnel takes its credentials from the ETS
    /// keyring of `security`, or else from the project's own keys.
    async fn resolve(
        &self,
        project_path: &std::path::Path,
        security: &SecurityArgs,
        devices: &[ProjectDeviceId],
        stage: impl Fn(&str),
    ) -> Result<BusTarget, String> {
        let networks = match self {
            Self::Fixed(target) => return Ok(target.clone()),
            Self::Automatic { networks } => networks,
        };

        stage("Searching for an interface");

        let found = zweidraehte_client::search_ip_on(zweidraehte_client::IpSearch::new(), networks)
            .await
            .map_err(|error| format!("searching for interfaces: {error}"))?;

        let store = ProjectStore::open(project_path).map_err(|error| format!("opening project: {error}"))?;
        let keyring = match security.keyring_path() {
            Some(_) => security.load_keyring().map_err(|error| format!("loading the ETS keyring: {error}"))?,
            None => zweidraehte_commissioning::project_keyring(&store).ok(),
        };

        let choice = zweidraehte_commissioning::interface::choose_batch_interface(
            store.authored(),
            devices,
            &found,
            keyring.as_ref(),
        )
        .map_err(|error| error.to_string())?;

        stage(&format!("Interface: {}", choice.interface));

        Ok(choice.target)
    }
}

pub struct DownloadJob {
    pub target: JobTarget,
    pub project_path: PathBuf,
    pub device: Option<ProjectDeviceId>,
    /// Select every device whose desired deployment fingerprint changed.
    pub affected_only: bool,
    pub master_data: Option<PathBuf>,
    pub security: SecurityArgs,
    pub operation: ProgrammingOperation,
    pub overwrite_current_address: Option<IndividualAddress>,
    pub control: UnboundedReceiver<DownloadControl>,
}

pub struct UnloadJob {
    pub target: JobTarget,
    pub project_path: PathBuf,
    pub device: ProjectDeviceId,
    pub master_data: Option<PathBuf>,
    pub security: SecurityArgs,
    pub scope: UnloadScope,
    pub control: UnboundedReceiver<DownloadControl>,
}

pub struct DeviceTaskJob {
    pub target: JobTarget,
    pub project_path: PathBuf,
    pub device: ProjectDeviceId,
    pub master_data: Option<PathBuf>,
    pub security: SecurityArgs,
    pub task: DeviceTask,
    pub control: UnboundedReceiver<DownloadControl>,
}

pub fn spawn_device_task(job: DeviceTaskJob, tx: Sender<DownloadMsg>) {
    std::thread::spawn(move || {
        let outcome = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime.block_on(run_device_task(job, &tx)),
            Err(error) => Err(format!("starting the async runtime: {error}")),
        };

        let _ = tx.send(DownloadMsg::Done(outcome));
    });
}

/// Run one task that loads nothing, and word what it found for the result
/// view. A device that differs from the project is a result, not a
/// failure: the task did what it was asked.
async fn run_device_task(mut job: DeviceTaskJob, tx: &Sender<DownloadMsg>) -> Result<DownloadOutcome, String> {
    let stage = |text: &str| {
        let _ = tx.send(DownloadMsg::Task(text.to_string(), 0, 0));
    };

    stage("Opening project");

    let store = ProjectStore::open(&job.project_path).map_err(|error| format!("opening project: {error}"))?;

    let selected = [job.device.clone()];
    let mut request = ProjectInputRequest::new(&selected, BatchSelection::Selected, job.task.task());
    request.sources.master_data = job.master_data.as_deref();
    request.sources.keyring_path = job.security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || job.security.load_keyring().map_err(Into::into))
        .map_err(|error| format!("loading project inputs: {}", error_message(&error)))?;

    let programming =
        inputs.into_programming().map_err(|error| format!("resolving project device: {}", error_message(&error)))?;
    if programming.plan().devices().len() != 1 {
        return Err("the task did not resolve exactly one device".into());
    }

    let devices: Vec<_> = programming.plan().devices().iter().map(|device| device.id().clone()).collect();
    let target = job.target.resolve(&job.project_path, &job.security, &devices, stage).await?;

    stage("Connecting to the bus");

    let execution = programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut WorkerProgress {
            tx,
            control: Some(&mut job.control),
            serial_number: None,
            interface: false,
        })
        .await;

    let summary = match &execution {
        Ok(report) => device_task_summary(job.task, &job.device, report),
        // The failure is shown in its place.
        Err(_) => String::new(),
    };

    Ok(DownloadOutcome {
        project_path: job.project_path,
        summary,
        execution,
        // Nothing was written, to the device or to its record.
        status_scope: std::collections::BTreeSet::new(),
    })
}

/// What `task` found on `device`, as the lines the result view shows.
fn device_task_summary(task: DeviceTask, device: &ProjectDeviceId, report: &ProjectBatchReport) -> String {
    use zweidraehte_commissioning::report::{comparison_lines, info_lines, read_lines};

    let found = report.devices.first();

    let mut lines = Vec::new();

    match task {
        DeviceTask::Restart => lines.push(format!("Restarted {device}")),
        DeviceTask::Compare => match found.and_then(|found| found.comparison.as_ref()) {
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

// ================================================================================
// Interface search
// ================================================================================

/// What a search for interfaces came back with: the interfaces found, and
/// what kept either search from running. A search that failed leaves the
/// other's findings standing.
#[derive(Debug, Default)]
pub struct InterfaceSearch {
    pub found: Vec<zweidraehte_client::FoundInterface>,
    pub errors: Vec<String>,
}

/// Search for interfaces on a thread of its own and send what was found.
/// Nothing is opened: the search asks the KNXnet/IP servers on `networks`
/// (local addresses) who is there and lists the machine's USB devices.
/// `notes` go to the chooser with what was found.
pub fn spawn_interface_search(tx: Sender<InterfaceSearch>, networks: Vec<std::net::Ipv4Addr>, notes: Vec<String>) {
    std::thread::spawn(move || {
        let search = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime.block_on(async {
                use zweidraehte_client::{IpSearch, search_ip_on, search_usb};

                // Neither search waits for the other.
                let (ip, usb) = tokio::join!(search_ip_on(IpSearch::new(), &networks), search_usb());

                let mut search = InterfaceSearch { errors: notes, ..Default::default() };
                for (medium, result) in [("KNXnet/IP", ip), ("USB", usb)] {
                    match result {
                        Ok(found) => search.found.extend(found),
                        Err(error) => search.errors.push(format!("{medium}: {error}")),
                    }
                }

                search
            }),
            Err(error) => {
                InterfaceSearch { found: Vec::new(), errors: vec![format!("starting the async runtime: {error}")] }
            }
        };

        let _ = tx.send(search);
    });
}

/// One found interface as a line of the chooser: its name, its address
/// and medium where it says them, and how it is reached.
pub fn interface_label(interface: &zweidraehte_client::FoundInterface) -> String {
    use zweidraehte_client::InterfaceAccess;

    let access = match &interface.access {
        InterfaceAccess::Ip { control, tunnelling, routing, device_management, secured } => {
            // A secured service takes credentials, so it is named as such:
            // a plain connection to it goes unanswered.
            let secure = |is_secured: bool| if is_secured { "secure " } else { "" };
            let access = match (tunnelling, routing) {
                (true, _) => format!("KNX/IP {}tunnel {control}", secure(secured.tunnelling)),
                (false, Some(group)) => {
                    format!("KNX/IP {}router {control}, routes on {group}", secure(secured.routing))
                }
                (false, None) => format!("KNX/IP {control}, no bus access"),
            };

            // A device a load can run over directly (`d` in the chooser).
            if device_management.is_some_and(|version| version >= 2) {
                format!("{access}, {}device management", secure(secured.device_management))
            } else {
                access
            }
        }
        InterfaceAccess::Usb { vendor_id, product_id } => format!("USB {vendor_id:04X}:{product_id:04X}"),
        _ => "unknown".to_owned(),
    };

    let name = if interface.name.is_empty() { "(unnamed)" } else { interface.name.as_str() };

    let address = interface.individual_address.map(|address| format!(" {address}")).unwrap_or_default();
    let medium = interface.medium.map(|medium| format!(" {medium:?}")).unwrap_or_default();
    format!("{name}{address}{medium} — {access}")
}

/// The interface in use, as the chooser names it. Written out and not
/// printed from the target: a secure tunnel's target holds its password.
pub fn target_label(target: &BusTarget) -> String {
    match target {
        BusTarget::Ip(server) => format!("KNX/IP tunnel {server}"),
        BusTarget::IpRouting(routing) => format!("KNX/IP routing on {} as {}", routing.group, routing.address),
        BusTarget::IpSecureTunnel(tunnel) => format!("secure KNX/IP tunnel {}", tunnel.server),
        BusTarget::IpDeviceManagement(zweidraehte_client::DeviceManagementTarget::Secure(target)) => {
            format!("secure KNX/IP device management {}", target.server)
        }
        BusTarget::IpDeviceManagement(target) => format!("KNX/IP device management {}", target.server()),
        BusTarget::Usb(_) => "USB interface".to_owned(),
        _ => "interface".to_owned(),
    }
}

pub fn spawn(job: DownloadJob, tx: Sender<DownloadMsg>) {
    std::thread::spawn(move || {
        let outcome = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime.block_on(run(job, &tx)),
            Err(error) => Err(format!("starting the async runtime: {error}")),
        };
        let _ = tx.send(DownloadMsg::Done(outcome));
    });
}

pub fn spawn_unload(job: UnloadJob, tx: Sender<DownloadMsg>) {
    std::thread::spawn(move || {
        let outcome = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime.block_on(run_unload(job, &tx)),
            Err(error) => Err(format!("starting the async runtime: {error}")),
        };
        let _ = tx.send(DownloadMsg::Done(outcome));
    });
}

async fn run(mut job: DownloadJob, tx: &Sender<DownloadMsg>) -> Result<DownloadOutcome, String> {
    let stage = |text: &str| {
        let _ = tx.send(DownloadMsg::Task(text.to_string(), 0, 0));
    };

    stage("Opening project");

    let store = ProjectStore::open(&job.project_path).map_err(|error| format!("opening project: {error}"))?;

    let selected: Vec<_> = job.device.iter().cloned().collect();
    let task = job.operation.task();

    if job.operation == ProgrammingOperation::OverwriteIndividualAddress && job.affected_only {
        return Err("overwrite IA requires one selected device".into());
    }

    let selection = programming_batch_selection(job.affected_only);
    let mut request = ProjectInputRequest::new(&selected, selection, task);
    request.sources.master_data = job.master_data.as_deref();
    request.sources.keyring_path = job.security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || job.security.load_keyring().map_err(Into::into))
        .map_err(|error| format!("loading project programming inputs: {}", error_message(&error)))?;
    let product_scope = inputs.product_scope().clone();

    let mut programming =
        inputs.into_programming().map_err(|error| format!("planning project download: {}", error_message(&error)))?;
    if job.operation == ProgrammingOperation::Partial
        && !job.affected_only
        && programming.plan().devices().iter().all(|device| device.status().is_complete())
    {
        return Ok(DownloadOutcome {
            project_path: job.project_path,
            summary: "Selected device has no stale project data".into(),
            execution: Ok(Default::default()),
            status_scope: std::collections::BTreeSet::new(),
        });
    }

    if programming.plan().devices().is_empty() {
        return Ok(DownloadOutcome {
            project_path: job.project_path,
            summary: "No affected devices".into(),
            execution: Ok(Default::default()),
            status_scope: std::collections::BTreeSet::new(),
        });
    }

    let requirements = programming.requirements();
    if job.operation == ProgrammingOperation::Application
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
    policy.generate_missing_tool_keys = job.operation != ProgrammingOperation::OverwriteIndividualAddress;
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

    let target_label = if job.affected_only { "Affected devices" } else { "Selected device" };

    stage(&format!(
        "{target_label}: {}",
        plan.devices().iter().map(|device| device.id().to_string()).collect::<Vec<_>>().join(", ")
    ));

    let interactive_assignment = !job.affected_only
        && job.operation != ProgrammingOperation::OverwriteIndividualAddress
        && address_targets.len() == 1;

    // The serial number the operator may switch to while the load waits for
    // the button.
    let mut assignment_serial = None;

    match job.operation {
        ProgrammingOperation::OverwriteIndividualAddress => {
            let current =
                job.overwrite_current_address.ok_or_else(|| "overwrite IA requires the current address".to_string())?;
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
        _ if needs_programming_button && (job.affected_only || address_targets.len() != 1) => {
            return Err(
                "multiple selected devices require physical programming mode; commission them one at a time".into()
            );
        }
        _ => {}
    }

    if programming.inputs().state_requirement() == Some(ProjectSetupRequirement::InitializeProject) {
        programming.initialize().map_err(|error| format!("initializing project state: {error}"))?;
    }

    let devices: Vec<_> = programming.plan().devices().iter().map(|device| device.id().clone()).collect();
    let target = job.target.resolve(&job.project_path, &job.security, &devices, stage).await?;

    stage("Connecting to the bus");

    // Only a USB interface is reached through local management while the
    // load runs over the bus behind it; a device management connection
    // loads its device without a wait.
    let interface = matches!(target, BusTarget::Usb(_));
    let mut progress =
        WorkerProgress { tx, control: Some(&mut job.control), serial_number: assignment_serial, interface };
    let execution =
        programming.execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut progress).await;
    let completed = execution
        .as_ref()
        .map(|report| report.devices.iter().map(|device| device.id.to_string()).collect::<Vec<_>>().join(", "))
        .unwrap_or_default();

    let verb = match job.operation {
        ProgrammingOperation::IndividualAddress | ProgrammingOperation::OverwriteIndividualAddress => "Addressed",
        ProgrammingOperation::Application => "Loaded",
        ProgrammingOperation::All | ProgrammingOperation::Partial => "Programmed",
    };

    Ok(DownloadOutcome {
        project_path: job.project_path,
        summary: format!("{verb} {completed}"),
        execution,
        status_scope: product_scope,
    })
}

/// Whether the load goes on waiting for the programming button, from the
/// operator's commands so far. A cancellation is never lost behind a serial
/// shortcut that is not available.
fn programming_mode_decision(
    control: &mut UnboundedReceiver<DownloadControl>,
    serial_number: Option<[u8; 6]>,
    interface: bool,
    waited: Duration,
) -> ProgrammingModeWait {
    loop {
        match control.try_recv() {
            Ok(DownloadControl::UseSerialNumber) if serial_number.is_some() => {
                return ProgrammingModeWait::UseSerialNumber;
            }
            Ok(DownloadControl::SwitchInterface) if interface => return ProgrammingModeWait::SwitchInterface,
            // Answers left over from an earlier prompt.
            Ok(
                DownloadControl::UseSerialNumber
                | DownloadControl::SwitchInterface
                | DownloadControl::AccessKey(_)
                | DownloadControl::Certificate(_)
                | DownloadControl::Answer(_),
            ) => {}
            Ok(DownloadControl::Cancel) | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                return ProgrammingModeWait::Cancel;
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                return ProgrammingModeWait::until(waited, PROGRAMMING_MODE_TIMEOUT);
            }
        }
    }
}

/// The operator's answer to a [`LoadQuestion`]. A cancellation or a closed
/// UI declines.
async fn question_decision(control: &mut UnboundedReceiver<DownloadControl>) -> bool {
    loop {
        match control.recv().await {
            Some(DownloadControl::Answer(accepted)) => return accepted,
            Some(DownloadControl::Cancel) | None => return false,
            // A serial-number shortcut or an access key left over from an
            // earlier prompt.
            Some(
                DownloadControl::UseSerialNumber
                | DownloadControl::SwitchInterface
                | DownloadControl::AccessKey(_)
                | DownloadControl::Certificate(_),
            ) => {}
        }
    }
}

fn programming_batch_selection(affected_only: bool) -> BatchSelection {
    if affected_only {
        return BatchSelection::AllStale;
    }

    // Programming the selected device is deliberately independent from
    // repairing its dependency closure. Any consumers made stale by an IA or
    // security change retain that status for the explicit "affected" action.
    BatchSelection::Selected
}

pub(crate) fn parse_individual_address(value: &str) -> Option<IndividualAddress> {
    value.parse().ok()
}

async fn run_unload(mut job: UnloadJob, tx: &Sender<DownloadMsg>) -> Result<DownloadOutcome, String> {
    let stage = |text: &str| {
        let _ = tx.send(DownloadMsg::Task(text.to_string(), 0, 0));
    };

    stage("Opening project");

    let store = ProjectStore::open(&job.project_path).map_err(|error| format!("opening project: {error}"))?;

    let selected = [job.device.clone()];
    let mut request = ProjectInputRequest::new(&selected, BatchSelection::Selected, job.scope.task());
    request.sources.master_data = job.master_data.as_deref();
    request.sources.keyring_path = job.security.keyring_path();

    let inputs = ProjectOperationInputs::load(store, request, || job.security.load_keyring().map_err(Into::into))
        .map_err(|error| format!("loading project unload inputs: {}", error_message(&error)))?;
    let product_scope = inputs.product_scope().clone();

    let mut programming =
        inputs.into_programming().map_err(|error| format!("resolving project device: {}", error_message(&error)))?;
    if programming.plan().devices().len() != 1 {
        return Err("project unload did not resolve exactly one device".into());
    }

    programming.set_policy(ProgrammingPolicy::default());
    let devices: Vec<_> = programming.plan().devices().iter().map(|device| device.id().clone()).collect();
    let target = job.target.resolve(&job.project_path, &job.security, &devices, stage).await?;

    stage("Connecting to the bus");

    let execution = programming
        .execute(|security| KnxBus::builder().with_security(security).connect(&target), &mut WorkerProgress {
            tx,
            control: Some(&mut job.control),
            serial_number: None,
            interface: false,
        })
        .await;

    Ok(DownloadOutcome {
        project_path: job.project_path,
        summary: format!("Unloaded {} from {}", job.scope.label().to_lowercase(), job.device),
        execution,
        status_scope: product_scope,
    })
}

/// Forwards progress to the UI thread, and the operator's commands to a
/// load waiting for a programming button.
struct WorkerProgress<'a> {
    tx: &'a Sender<DownloadMsg>,
    /// The operator's commands; `None` where nobody can answer.
    control: Option<&'a mut UnboundedReceiver<DownloadControl>>,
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

        let _ = self.tx.send(DownloadMsg::Question { device: device.clone(), question });
        question_decision(control).await
    }
}

impl ProgrammingObserver for WorkerProgress<'_> {
    fn started(&mut self, device: &ProjectDeviceId, options: DownloadOptions) {
        let _ = self.tx.send(DownloadMsg::Task(format!("{device}: {}", options_label(options)), 0, 0));
    }

    fn progress(&mut self, device: &ProjectDeviceId, stage: LoadStage) {
        // The worker reports the number of fully completed preceding steps,
        // so the TUI can blend the current step's progress into the gauge.
        let message = match stage {
            LoadStage::Executing { control, of, step } => DownloadMsg::Task(format!("{device}: {step}"), control, of),
            stage => DownloadMsg::Task(format!("{device}: {}", stage_label(stage)), 0, 0),
        };

        let _ = self.tx.send(message);
    }

    async fn access_key(&mut self, device: &ProjectDeviceId, level: u8) -> Option<u32> {
        let control = self.control.as_deref_mut()?;
        let _ = self.tx.send(DownloadMsg::AccessKeyRequest { device: device.clone(), level });

        // The project session stores a key that grants access as the
        // device's own, so the operator is asked once per locked device.
        loop {
            match control.recv().await {
                Some(DownloadControl::AccessKey(key)) => return key,
                Some(DownloadControl::Certificate(_)) => {}
                Some(DownloadControl::Cancel) | None => return None,
                // A serial-number shortcut or an answer left over from an
                // earlier prompt.
                Some(
                    DownloadControl::UseSerialNumber | DownloadControl::SwitchInterface | DownloadControl::Answer(_),
                ) => {}
            }
        }
    }

    async fn device_certificate(&mut self, device: &ProjectDeviceId, serial: [u8; 6]) -> Option<[u8; 16]> {
        let control = self.control.as_deref_mut()?;
        let _ = self.tx.send(DownloadMsg::CertificateRequest { device: device.clone(), serial });

        // The project session stores an FDSK that opened the device, so
        // the operator is asked once per device.
        loop {
            match control.recv().await {
                Some(DownloadControl::Certificate(fdsk)) => return fdsk,
                Some(DownloadControl::Cancel) | None => return None,
                // Answers left over from an earlier prompt.
                Some(
                    DownloadControl::UseSerialNumber
                    | DownloadControl::SwitchInterface
                    | DownloadControl::AccessKey(_)
                    | DownloadControl::Answer(_),
                ) => {}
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

    async fn unload_conflicting_device(&mut self, device: &ProjectDeviceId, address: IndividualAddress) -> bool {
        self.ask(device, LoadQuestion::ConflictingDevice { address }).await
    }

    async fn load_address(
        &mut self,
        device: &ProjectDeviceId,
        address: IndividualAddress,
        answers_at: Option<IndividualAddress>,
    ) -> zweidraehte_download::AddressLoad {
        use zweidraehte_download::AddressLoad;

        let Some(control) = self.control.as_deref_mut() else { return AddressLoad::Declined };

        let question = LoadQuestion::AbsentDevice { address, answers_at };
        let _ = self.tx.send(DownloadMsg::Question { device: device.clone(), question });

        // `y` waits for the programming button; `s` takes the serial number,
        // which is offered only where it answers.
        loop {
            match control.recv().await {
                Some(DownloadControl::Answer(true)) => return AddressLoad::ProgrammingButton,
                Some(DownloadControl::UseSerialNumber) if answers_at.is_some() => return AddressLoad::SerialNumber,
                Some(DownloadControl::Answer(false) | DownloadControl::Cancel) | None => return AddressLoad::Declined,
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
                let _ = self.tx.send(DownloadMsg::Task(message, 0, 0));
            }

            return ProgrammingModeWait::until(waited, PROGRAMMING_MODE_TIMEOUT);
        };

        if waited.is_zero() {
            let _ = self.tx.send(DownloadMsg::AwaitingProgrammingMode {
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

    use super::{
        DownloadControl, PROGRAMMING_MODE_TIMEOUT, ProgrammingOperation, UnloadScope, parse_individual_address,
        programming_batch_selection, programming_mode_decision, question_decision,
    };
    use std::time::Duration;
    use zweidraehte_download::ProgrammingModeWait;

    #[test]
    fn a_task_that_loads_nothing_is_worded_by_what_it_found() {
        use super::{DeviceTask, device_task_summary};
        use zweidraehte_commissioning::ProjectBatchReport;
        use zweidraehte_project::ProjectDeviceId;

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
    fn an_interface_is_named_by_what_the_search_told() {
        use super::{interface_label, target_label};
        use std::net::{Ipv4Addr, SocketAddrV4};
        use zweidraehte_client::{BusMedium, BusTarget, FoundInterface, IndividualAddress, InterfaceAccess};

        let control = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 20), 3671);
        assert_eq!(target_label(&BusTarget::Ip(control)), "KNX/IP tunnel 192.168.1.20:3671");

        // A server says its address and medium; a USB interface says
        // neither before it is opened.
        let mut tunnel = FoundInterface::new("Line 1", InterfaceAccess::Ip {
            control,
            tunnelling: true,
            routing: None,
            device_management: None,
            secured: Default::default(),
        });
        tunnel.individual_address = Some(IndividualAddress::new(1, 1, 0));
        tunnel.medium = Some(BusMedium::Tp1);

        assert_eq!(interface_label(&tunnel), "Line 1 1.1.0 Tp1 — KNX/IP tunnel 192.168.1.20:3671");

        let usb = FoundInterface::new("", InterfaceAccess::Usb { vendor_id: 0x147B, product_id: 0x5120 });
        assert_eq!(interface_label(&usb), "(unnamed) — USB 147B:5120");

        let router = FoundInterface::new("Router", InterfaceAccess::Ip {
            control,
            tunnelling: false,
            routing: Some(Ipv4Addr::new(224, 0, 23, 12)),
            device_management: None,
            secured: Default::default(),
        });

        assert_eq!(interface_label(&router), "Router — KNX/IP router 192.168.1.20:3671, routes on 224.0.23.12");
        assert!(router.target().is_none());

        // A device a load can run over directly says so, and is named as
        // such once chosen.
        let managed = FoundInterface::new("IP router", InterfaceAccess::Ip {
            control,
            tunnelling: true,
            routing: None,
            device_management: Some(2),
            secured: Default::default(),
        });

        assert_eq!(interface_label(&managed), "IP router — KNX/IP tunnel 192.168.1.20:3671, device management");

        let direct = managed.device_management_target().expect("a device management target");
        assert_eq!(target_label(&direct), "KNX/IP device management 192.168.1.20:3671");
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
        use zweidraehte_project::ProjectDeviceId;

        let device = ProjectDeviceId::new("button").expect("literal is an identifier");
        let question = LoadQuestion::ConflictingDevice { address: IndividualAddress::new(1, 1, 5) };

        assert_eq!(question.finding(&device), "Another device answers at 1.1.5, the address of button.");
        assert_eq!(question.text(), "Take the address from the other device?");
        assert_eq!(question.accepted(&device), "button: freeing 1.1.5");
    }

    #[test]
    fn programming_operations_keep_the_ets_order() {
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
    fn entered_individual_addresses_are_parsed_strictly() {
        assert_eq!(parse_individual_address("1.2.3"), Some(zweidraehte_client::IndividualAddress::new(1, 2, 3)));
        assert_eq!(parse_individual_address("16.2.3"), None);
        assert_eq!(parse_individual_address("1.2.3.4"), None);
    }

    #[test]
    fn cancellation_is_not_lost_behind_an_unavailable_serial_shortcut() {
        let (control, mut receiver) = tokio::sync::mpsc::unbounded_channel();

        control.send(DownloadControl::UseSerialNumber).expect("control receiver remains alive");
        control.send(DownloadControl::Cancel).expect("control receiver remains alive");

        assert_eq!(programming_mode_decision(&mut receiver, None, false, Duration::ZERO), ProgrammingModeWait::Cancel);
    }

    #[test]
    fn the_wait_switches_to_a_known_serial_number_or_times_out() {
        let (control, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        let serial = Some([0, 0xFA, 0, 0, 0, 1]);

        assert_eq!(
            programming_mode_decision(&mut receiver, serial, false, Duration::ZERO),
            ProgrammingModeWait::Continue
        );
        assert_eq!(
            programming_mode_decision(&mut receiver, serial, false, PROGRAMMING_MODE_TIMEOUT),
            ProgrammingModeWait::Stop
        );

        control.send(DownloadControl::UseSerialNumber).expect("control receiver remains alive");

        assert_eq!(
            programming_mode_decision(&mut receiver, serial, false, Duration::from_secs(3)),
            ProgrammingModeWait::UseSerialNumber
        );
    }

    #[test]
    fn the_wait_switches_the_interface_only_where_it_offers_it() {
        let (control, mut receiver) = tokio::sync::mpsc::unbounded_channel();

        // Through a tunnel the key does nothing.
        control.send(DownloadControl::SwitchInterface).expect("control receiver remains alive");

        assert_eq!(
            programming_mode_decision(&mut receiver, None, false, Duration::ZERO),
            ProgrammingModeWait::Continue
        );

        // Through a USB interface it switches the interface.
        control.send(DownloadControl::SwitchInterface).expect("control receiver remains alive");

        assert_eq!(
            programming_mode_decision(&mut receiver, None, true, Duration::from_secs(1)),
            ProgrammingModeWait::SwitchInterface
        );
    }

    #[tokio::test]
    async fn a_question_is_accepted_only_by_its_own_answer() {
        let (control, mut receiver) = tokio::sync::mpsc::unbounded_channel();

        // Leftovers of earlier prompts do not answer the question.
        control.send(DownloadControl::UseSerialNumber).expect("control receiver remains alive");
        control.send(DownloadControl::AccessKey(Some(0x1234_5678))).expect("control receiver remains alive");
        control.send(DownloadControl::Answer(true)).expect("control receiver remains alive");

        assert!(question_decision(&mut receiver).await);

        control.send(DownloadControl::Answer(false)).expect("control receiver remains alive");

        assert!(!question_decision(&mut receiver).await);

        control.send(DownloadControl::Cancel).expect("control receiver remains alive");

        assert!(!question_decision(&mut receiver).await);

        drop(control);

        assert!(!question_decision(&mut receiver).await);
    }

    #[test]
    fn selected_programming_never_expands_to_affected_devices() {
        assert_eq!(programming_batch_selection(false), BatchSelection::Selected);
        assert_eq!(programming_batch_selection(true), BatchSelection::AllStale);
    }
}
