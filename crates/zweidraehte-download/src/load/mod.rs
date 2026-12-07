//! The load task: everything a download does around building and executing
//! the procedure.
//!
//! ```text
//! connect -> identify the exact mask -> authorize -> read serial and
//! association width -> pre-download checks -> build -> execute -> record
//! ```
//!
//! The builder alone works offline from explicit inputs. The load task owns
//! what only a live device tells: its exact mask, its access level, the
//! facts the builder's checks compare, and the programming state the device
//! ends up in. State updates are staged by operation: a failure after the
//! connection still returns what was learned up to it.
//!

use std::time::Duration;
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_proto::address::IndividualAddress;

use crate::access::{
    AccessError, AccessErrorKind, AccessResult, Credential, DeviceManagement, LocalConnection, MemorySpace,
    NetworkConfiguration, ObjectSelector,
};
use crate::build::{BuildError, BuildInput, OnlineFacts};
use crate::interp::{ExecutionError, PropertyTypes, Session, Target};
use crate::location::AddressSpace;
use crate::options::DownloadOptions;
use crate::path::{CommunicationPath, Domain};
use crate::profile::{DeviceAccess, DeviceProfile, ProfileError, ResourceFlavour, ResourceName};
use crate::provider::Device;
use crate::state::DeviceProgrammingState;
use zweidraehte_proto::pdt::PropertyDataType;

mod compare;
mod coupler;
mod differential;
mod info;
mod network;
mod partial;
mod path_apdu;
mod read;
mod reset;
mod security;
mod unload;

pub use compare::{CompareRequest, Comparison, Difference, ObjectFlags, compare_device};
pub(crate) use differential::verify as holds_stamp;
pub use differential::{DifferentialRecord, DownloadStamp, ObjectStamp, SegmentStamp};
pub use info::{
    CouplerKind, DeviceInfo, InfoItem, InfoRequest, InfoSection, InfoValue, SecuredServiceFamily, device_info,
};
pub use path_apdu::ApduRestriction;
pub use read::{AdjustedParameter, ReadRequest, read_device};
pub use reset::{ResetRequest, reset_device};
pub use unload::{UnloadRequest, unload_device};
#[cfg(test)]
mod tests;

/// The device object's serial number property.
const SERIAL_NUMBER: u16 = 11;
use crate::interp::{DOWNLOAD_LEVEL, NO_ACCESS_KEY as NO_KEY};

// ================================================================================
// Inputs and outcome
// ================================================================================

/// What to load into which device.
#[derive(Debug, Clone, Copy)]
pub struct LoadRequest<'a> {
    /// The configured device, from the provider.
    pub device: &'a Device,
    /// The Master Data the device's mask is looked up in.
    pub master_data: &'a MasterData,
    pub options: DownloadOptions,
    /// The device's access key, where the project knows it: tried before
    /// the unprotected key, and the key a locking download sets.
    pub access_key: Option<u32>,
    /// The domain of the interface the load reaches the bus through.
    pub local: Domain,
    /// The couplers between that interface and the device.
    pub path: &'a CommunicationPath,
    /// Whether the load reaches the bus by KNXnet/IP routing rather than
    /// through an interface: changing the IP Secure configuration of a
    /// device then changes the connection the load itself uses.
    pub ip_routing: bool,
    /// The individual address of the interface the load reaches the bus
    /// through, where the caller knows it. A KNXnet/IP router that serves
    /// the interface's own line or area is told by it.
    pub local_address: Option<IndividualAddress>,
}

impl LoadRequest<'_> {
    /// Whether the load holds an access key to authorize its connections
    /// with.
    ///
    /// What a load only asks of a device (its security mode, a coupler's
    /// type) it asks connectionlessly. An access level belongs to a
    /// connection, though: a load that holds a key opens a
    /// connection-oriented connection there instead, and authorizes it as
    /// it does every other ([`crate::interp::authorize_connection`]).
    pub(crate) fn authorizes(&self) -> bool {
        self.access_key.is_some_and(|key| key != NO_KEY)
    }
}

/// What a task gives back that leaves the project's record of the device
/// as it was (a restart, a comparison, a device info, a read): its result,
/// and how long an APDU each coupler passes on that reported it while the
/// task ran. The caller keeps those with the couplers, as it keeps a
/// load's ([`LoadOutcome::coupler_lengths`]), so that no later task asks
/// them again.
#[derive(Debug)]
#[non_exhaustive]
pub struct TaskOutcome<T> {
    pub result: Result<T, LoadError>,
    pub coupler_lengths: Vec<(IndividualAddress, u16)>,
    /// The width of the device's association table entries, where the
    /// task asked the device and it said (System B). A caller keeps it
    /// for the device's offline builds, which cannot be made without it,
    /// whether the task succeeded or not.
    pub association_entry_size: Option<u8>,
}

impl<T> TaskOutcome<T> {
    /// A task that ended before it reached the bus.
    pub(crate) fn unsent(result: Result<T, LoadError>) -> Self {
        Self { result, coupler_lengths: Vec::new(), association_entry_size: None }
    }
}

/// Current load or unload stage for progress reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadStage {
    /// Giving the device its individual address.
    Addressing,
    /// Bringing the device's Data Secure state to the project's.
    Security,
    /// Connecting to the device and identifying its mask.
    Connecting,
    /// Authorizing and checking that the device can take the download.
    Checking,
    Building,
    /// Running control `control` (from 0) of the procedure's `of`, which
    /// does `step`.
    Executing {
        control: usize,
        of: usize,
        step: crate::ProcedureStep,
    },
    /// Returning an unloaded device to its unloaded individual address.
    ResettingAddress,
}

/// Progress notifications and operator decisions used during a load.
#[allow(async_fn_in_trait)]
pub trait LoadCallbacks {
    /// The load reached `stage`. The default ignores it.
    fn progress(&mut self, _stage: LoadStage) {}

    /// The current time, from which a newly secured device's sending
    /// sequence number is derived. The default reads the system clock; a
    /// caller that must reproduce a load pins it.
    fn now(&mut self) -> std::time::SystemTime {
        std::time::SystemTime::now()
    }

    /// An access key for a device whose authorization without one grants
    /// only `level`; `None` gives up.
    async fn access_key(&mut self, level: u8) -> Option<u32>;

    /// Whether a full download may replace the partial download a product
    /// prefers, now that the device does not hold the configured program;
    /// `false` cancels.
    async fn confirm_full_download(&mut self) -> bool;

    /// Whether the device answering with serial number `current` may be
    /// programmed in place of the device `previous` that was programmed
    /// before, a device that is to be secured. Declining stops the load.
    ///
    /// Accepting forgets what was recorded of `previous`, and the load asks
    /// for the replacement's certificate next
    /// ([`Self::device_certificate`]), before it tries any key: the
    /// project's FDSK is the predecessor's. The replacement is given the
    /// tool key the answer names, else the project's. A new one is the
    /// safer choice: the device that left holds the old one.
    async fn confirm_replacement(&mut self, previous: [u8; 6], current: [u8; 6]) -> Replacement;

    /// Whether the load may go on with a device that did not answer under
    /// the key the last load left it with, but under another one: its FDSK
    /// after a factory reset, or a key another copy of the project loaded.
    /// Going on writes the project's tool key into the device and
    /// downloads it in full; `false` stops the load.
    async fn confirm_unexpected_key(&mut self) -> bool;

    /// Request the factory device setup key (FDSK) from the certificate for
    /// `serial`.
    ///
    /// Call this when secure programming is required, the known keys did not
    /// authenticate and the project has no FDSK. Return a successfully authenticated
    /// key in [`LoadOutcome::supplied_fdsk`] so the caller can store it. The default
    /// supplies no key, resulting in [`LoadError::KeyDidNotWork`].
    ///
    /// For an approved replacement ([`Self::confirm_replacement`]), request the
    /// replacement's certificate immediately. Its absence produces
    /// [`LoadError::DeviceCertificateMissing`].
    async fn device_certificate(&mut self, _serial: [u8; 6]) -> Option<[u8; 16]> {
        None
    }

    /// The load waits for the device's programming button, to give it
    /// `address`, and has waited `waited` so far. Asked before every scan,
    /// about once a second, starting at zero. The default waits
    /// [`PROGRAMMING_MODE_WAIT`] and then stops.
    async fn awaiting_programming_mode(
        &mut self,
        _address: IndividualAddress,
        waited: Duration,
    ) -> ProgrammingModeWait {
        ProgrammingModeWait::until(waited, PROGRAMMING_MODE_WAIT)
    }

    /// Whether the device already answering at `address` may be unloaded
    /// to free it; `false` stops the load.
    async fn unload_conflicting_device(&mut self, address: IndividualAddress) -> bool;

    /// Ask whether to program the address when the target fails to respond at
    /// `address`. If its recorded serial number answered elsewhere, `answers_at`
    /// identifies that address.
    ///
    /// Approval allows selection by programming button or recorded serial number.
    /// The default declines and the load returns [`LoadError::NotAtAddress`].
    async fn load_address(
        &mut self,
        _address: IndividualAddress,
        _answers_at: Option<IndividualAddress>,
    ) -> AddressLoad {
        AddressLoad::Declined
    }
}

/// The caller's answer to a device that is gone from its address
/// ([`LoadCallbacks::load_address`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressLoad {
    /// The load fails with [`LoadError::NotAtAddress`].
    Declined,
    /// The address is loaded to the device whose programming button is
    /// pressed; the operator may still switch to the serial number while
    /// the load waits for it.
    ProgrammingButton,
    /// The address is loaded to the device with the recorded serial
    /// number, without the button.
    SerialNumber,
}

/// The caller's answer to a device that replaces the one the project
/// loaded ([`LoadCallbacks::confirm_replacement`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    /// The load stops.
    Declined,
    /// The device is loaded in place of its predecessor, with this tool
    /// key; `None` keeps the project's.
    Accepted { tool_key: Option<[u8; 16]> },
}

impl std::fmt::Debug for Replacement {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declined => formatter.write_str("Declined"),
            Self::Accepted { tool_key } => {
                formatter.debug_struct("Accepted").field("tool_key", &tool_key.map(|_| "…")).finish()
            }
        }
    }
}

/// How long the default [`LoadCallbacks::awaiting_programming_mode`] waits
/// for the programming button.
pub const PROGRAMMING_MODE_WAIT: Duration = Duration::from_secs(120);

/// Whether a load waiting for a programming button goes on waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgrammingModeWait {
    Continue,
    /// Find the device by its known serial number instead. A device
    /// without one fails as unsupported.
    UseSerialNumber,
    /// Put the tool's own interface into programming mode through its
    /// local management, then go on waiting: the next scan finds it there.
    /// This is for an interface without a programming button; the
    /// operator chooses it, as they would press the button. The tool takes
    /// the interface out of programming mode again when the wait ends.
    /// Without an interface whose programming mode the tool can read, the
    /// load fails as unsupported.
    SwitchInterface,
    /// Give up; the load fails with [`LoadError::NoDeviceInProgrammingMode`].
    Stop,
    /// The user cancelled the wait; the load fails with
    /// [`LoadError::ProgrammingModeWaitCancelled`].
    Cancel,
}

impl ProgrammingModeWait {
    /// Continue until `waited` reaches `limit`, then stop.
    pub fn until(waited: Duration, limit: Duration) -> Self {
        if waited < limit { Self::Continue } else { Self::Stop }
    }
}

/// Callbacks that decline every decision.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCallbacks;

impl LoadCallbacks for NoCallbacks {
    async fn access_key(&mut self, _level: u8) -> Option<u32> {
        None
    }

    async fn confirm_full_download(&mut self) -> bool {
        false
    }

    async fn confirm_replacement(&mut self, _previous: [u8; 6], _current: [u8; 6]) -> Replacement {
        Replacement::Declined
    }

    async fn confirm_unexpected_key(&mut self) -> bool {
        false
    }

    async fn unload_conflicting_device(&mut self, _address: IndividualAddress) -> bool {
        false
    }
}

/// No network access: every address service fails. For devices already at
/// their address.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNetwork;

fn no_network<T>() -> AccessResult<T> {
    Err(AccessError::new(AccessErrorKind::Failed, "no network access"))
}

impl NetworkConfiguration for NoNetwork {
    async fn open_path(&mut self, _path: &crate::path::OpenedPath) -> AccessResult<()> {
        no_network()
    }

    async fn close_for_system_broadcast(&mut self, _coupler: IndividualAddress) -> AccessResult<()> {
        no_network()
    }

    async fn close_path(&mut self) -> AccessResult<()> {
        no_network()
    }

    async fn programming_mode_devices(
        &mut self,
        _scan: crate::access::ProgrammingModeScan,
        _wait_ms: u32,
        _form: crate::path::BroadcastForm,
    ) -> AccessResult<Vec<crate::access::ProgrammingModeDevice>> {
        no_network()
    }

    async fn is_present(&mut self, _address: IndividualAddress) -> AccessResult<bool> {
        no_network()
    }

    async fn address_of_serial(&mut self, _serial: [u8; 6]) -> AccessResult<Option<IndividualAddress>> {
        no_network()
    }

    async fn write_address(&mut self, _address: IndividualAddress) -> AccessResult<()> {
        no_network()
    }

    async fn write_domain(&mut self, _domain: crate::access::OpenMediumDomainAddress) -> AccessResult<()> {
        no_network()
    }

    async fn synchronize_by_serial(
        &mut self,
        _serial: [u8; 6],
        _current: IndividualAddress,
        _key: [u8; 16],
        _system_broadcast: bool,
        _form: crate::path::BroadcastForm,
    ) -> AccessResult<()> {
        no_network()
    }

    async fn write_address_by_serial(
        &mut self,
        _serial: [u8; 6],
        _address: IndividualAddress,
        _key: Option<[u8; 16]>,
    ) -> AccessResult<()> {
        no_network()
    }

    async fn write_domain_by_serial(
        &mut self,
        _serial: [u8; 6],
        _domain: crate::access::SerialDomainAddress,
        _key: Option<[u8; 16]>,
        _form: crate::path::BroadcastForm,
    ) -> AccessResult<()> {
        no_network()
    }

    async fn restart_device(&mut self, _address: IndividualAddress) -> AccessResult<()> {
        no_network()
    }

    async fn read_sequence_number(
        &mut self,
        _peer: IndividualAddress,
        _key: [u8; 16],
        _serial: Option<[u8; 6]>,
    ) -> AccessResult<u64> {
        no_network()
    }
}

/// Nonfatal condition encountered during a load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadWarning {
    /// The device has a second application loaded although none is
    /// configured.
    UnassignedSecondApplicationLoaded,
    /// The unassigned second application slot is in another load `state`
    /// but identifies no program.
    UnassignedSecondApplicationState { state: u8 },
    /// Setting the access key of `level` failed; the device stays unlocked
    /// at that level.
    LockingFailed { level: u8 },
    /// The load acted on a quirk of the device: it did something other
    /// than the device's mask and product data call for. The device's
    /// catalog says why (`QuirkCatalog::reason`).
    QuirkApplied(crate::Quirk),
    /// On a connection to the tool's own interface as a device, the
    /// interface refused the address or RF domain it was to take locally.
    /// The load went on; the address is not recorded as loaded.
    LocalNetworkConfigurationRefused,
}

/// Why a load stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    /// A management service failed outside the procedure.
    #[error(transparent)]
    Access(#[from] AccessError),
    /// The device's mask has no usable profile.
    #[error("profile of mask {mask}: {source}")]
    Profile { mask: String, source: ProfileError },
    /// The device reports another manufacturer than the program's.
    #[error("the device's manufacturer {device:04X} is not the program's {program:04X}")]
    IncompatibleManufacturer { device: u16, program: u16 },
    /// No key grants an access level a download may use.
    #[error("the device grants access level {level}; downloads need {DOWNLOAD_LEVEL} or better")]
    AccessDenied { level: u8 },
    /// A partial download found another program than the configured one.
    #[error("the device does not hold the configured program: {reason}")]
    DifferentApplicationLoaded { reason: String },
    /// The device's KNX/IP domain address carries the backbone key, and no
    /// key secures the system broadcast that would send it.
    #[error("the KNX/IP domain address holds the backbone key and would be sent plainly")]
    SecretOverPlainConnection,
    /// No key opened a secured connection to a device that needs one.
    #[error("no key opened a secured connection to the device")]
    KeyDidNotWork,
    /// The device is managed securely, and the frames that takes do not
    /// reach it.
    #[error("{restricted_by} carries {available} octets of APDU; a secured device needs {required}")]
    InsufficientApduLength { available: u16, required: u16, restricted_by: ApduRestriction },
    /// The device to be secured reports a serial number that is known to
    /// name more than one device: its security cannot rest on it.
    #[error("the serial number {serial:02X?} is not unique and cannot secure a device")]
    SerialNumberNotUnique { serial: [u8; 6] },
    /// The caller declined programming a replacement device.
    #[error("the device {current:02X?} replaces {previous:02X?}, which the caller declined")]
    ReplacementDeclined { previous: [u8; 6], current: [u8; 6] },
    /// The caller has no certificate for a replacement device: its FDSK,
    /// the one key it surely answers, is unknown.
    #[error("no certificate gives the FDSK of the replacement device {serial:02X?}")]
    DeviceCertificateMissing { serial: [u8; 6] },
    /// The target authenticated with a different key from the recorded tool key, and
    /// the caller declined to proceed.
    #[error("the device answers under another key than the one last loaded, which the caller declined")]
    UnexpectedKeyDeclined,
    /// The device's security function answered unexpectedly.
    #[error("security: {0}")]
    Security(String),
    /// No device was in programming mode to take the address.
    #[error("no device is in programming mode")]
    NoDeviceInProgrammingMode,
    /// The caller cancelled the wait for the programming button.
    #[error("waiting for the programming button was cancelled")]
    ProgrammingModeWaitCancelled,
    #[error("{count} devices are in programming mode; only one may be")]
    MultipleDevicesInProgrammingMode { count: usize },
    /// Another device answers at the address the configured one should get.
    #[error("another device answers at {address}")]
    AddressOccupied { address: IndividualAddress },
    /// The target's configured individual address conflicts with the tool
    /// interface's sending address.
    #[error("{address} is the address of the interface the tool sends through")]
    AddressOfInterface { address: IndividualAddress },
    /// The device is the tool's own interface, addressed locally through a
    /// connection to the bus behind it, and the load asks for more than its
    /// address: that is loaded only over a connection to the interface as
    /// a device (local mode).
    #[error("the tool's own interface takes more than its address only over a connection to it as a device")]
    InterfaceApplicationNeedsLocalConnection,
    /// The device did not report the address written to it.
    #[error("the device did not take address {address}")]
    AddressNotAccepted { address: IndividualAddress },
    /// The device restarted after it got its address and did not answer
    /// at it again.
    #[error("the device did not answer at {address} after its restart")]
    DeviceGoneAfterRestart { address: IndividualAddress },
    /// The device readdressed in programming mode still answers in it at
    /// `address` after its restart.
    #[error("the device at {address} did not leave programming mode")]
    ProgrammingModeNotLeft { address: IndividualAddress },
    /// No device answered with the stored serial number.
    #[error("no device answers with serial number {serial:02X?}")]
    DeviceNotFound { serial: [u8; 6] },
    /// The device did not answer at its configured address, and address programming
    /// was not requested. `answers_at` is the address discovered from its recorded
    /// serial number, if available.
    #[error(
        "no device answers at {address}{}; load its individual address",
        answers_at.map_or_else(String::new, |at| format!(" (its serial number answers at {at})"))
    )]
    NotAtAddress { address: IndividualAddress, answers_at: Option<IndividualAddress> },
    /// The load needs something not implemented.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The caller declined the full download that replaces a preferred
    /// partial one.
    #[error("the full download was declined")]
    Cancelled,
    /// The product marks its program as unavailable for bus download and requests
    /// that the tool display a message. Use the product's message when supplied.
    #[error("{}", message.as_deref().unwrap_or("the product is not loaded over the bus"))]
    NotLoadable { message: Option<String> },
    #[error(transparent)]
    Build(#[from] BuildError),
    #[error(transparent)]
    Execution(#[from] ExecutionError),
}

/// The state a load leaves, with how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadOutcome {
    pub state: DeviceProgrammingState,
    pub warnings: Vec<LoadWarning>,
    /// The access key the caller supplied through
    /// [`LoadCallbacks::access_key`] that authorized the device. A load
    /// locks the device with it, so the caller keeps it.
    pub supplied_access_key: Option<u32>,
    /// The FDSK the caller supplied through
    /// [`LoadCallbacks::device_certificate`] that the device answered
    /// under. It is the device's for good, so the caller keeps it, also
    /// where the load failed afterwards.
    pub supplied_fdsk: Option<zweidraehte_util::secret::SecretBytes>,
    /// Reported routing APDU limits by coupler address, including the target if it
    /// is a coupler. Pass these observations back in
    /// [`crate::path::PathCoupler::routing_apdu`] to avoid repeat queries.
    /// Unanswered reads are omitted.
    pub coupler_lengths: Vec<(IndividualAddress, u16)>,
    pub result: Result<(), LoadError>,
}

/// What a task has left so far. Each stage writes here as it goes, so a
/// task that fails partway still reports what it did before: the address a
/// device took stays recorded when its application download fails.
pub(super) struct Record {
    pub(super) state: DeviceProgrammingState,
    pub(super) warnings: Vec<LoadWarning>,
    pub(super) supplied_access_key: Option<u32>,
    pub(super) supplied_fdsk: Option<zweidraehte_util::secret::SecretBytes>,
    /// The keys of a device that replaces the one the project loaded, once
    /// the caller accepted it: they stand for the project's for the rest
    /// of the task.
    pub(super) replaced: Option<security::DeviceKeys>,
    /// What the couplers asked on the way reported; set when the task is
    /// over, from the access that asked them.
    pub(super) coupler_lengths: Vec<(IndividualAddress, u16)>,
    /// Whether the application stages began for a device with no serial
    /// number on record. What they read of it is for their own use until
    /// they complete; the number the address stage found the device by is
    /// on record before they begin.
    pub(super) serial_unrecorded: bool,
    /// The device's quirks. Every part of the task that may act on one
    /// gets a clone, and they share the log of those acted on.
    pub(super) quirks: crate::QuirkSet,
}

impl Record {
    pub(super) fn starting_from(state: DeviceProgrammingState, quirks: crate::QuirkSet) -> Self {
        Self {
            state,
            warnings: Vec::new(),
            supplied_access_key: None,
            supplied_fdsk: None,
            replaced: None,
            coupler_lengths: Vec::new(),
            serial_unrecorded: false,
            quirks,
        }
    }

    /// The outcome of a task that ended with `result`.
    ///
    /// A load that fails in its application stages records no serial
    /// number for a device that had none on record: the device was not
    /// loaded, and the number belongs to the record of a loaded device. A
    /// number that replaced a recorded one stays, since the caller
    /// confirmed the replacement.
    // TODO: a device without device security whose serial number differs
    // from the recorded one has the new one recorded by a failed load too.
    pub(super) fn ended(mut self, result: Result<(), LoadError>) -> LoadOutcome {
        if result.is_err() && self.serial_unrecorded {
            self.state.serial_number = None;
        }

        // Whatever the task acted on is reported, also where it failed.
        self.warnings.extend(self.quirks.applied().into_iter().map(LoadWarning::QuirkApplied));

        LoadOutcome {
            state: self.state,
            warnings: self.warnings,
            supplied_access_key: self.supplied_access_key,
            supplied_fdsk: self.supplied_fdsk,
            coupler_lengths: self.coupler_lengths,
            result,
        }
    }
}

/// Ask the device behind the fresh connection `facts` describes how it is
/// managed, for a connection that has no profile of the device at hand
/// ([`crate::interp::management_style`]). Every connection to a device
/// whose mask leaves the style to it asks, whatever it is opened for.
///
/// Returns the profile the descriptor names, for what else such a
/// connection owes the device.
pub(super) async fn ask_management_style<D: DeviceManagement>(
    device: &mut D,
    master_data: &MasterData,
    configured: &Device,
    facts: crate::access::ConnectionFacts,
) -> Option<DeviceProfile> {
    // A mask version that needs more than its descriptor to be told apart
    // names no style of its own.
    if facts.descriptor & 0x0FFF == 0x0300 {
        return None;
    }

    let mask = format!("MV-{:04X}", facts.descriptor);
    let profile = crate::build::device_profile(master_data, &mask, configured).ok()?;
    crate::interp::management_style(device, &profile, facts.max_apdu).await;

    Some(profile)
}

// ================================================================================
// The task
// ================================================================================

/// Load `request` into the device behind `device`, starting from `state`.
pub async fn load_device<D: DeviceManagement, N: NetworkConfiguration, C: LoadCallbacks>(
    device: &mut D,
    network: &mut N,
    request: LoadRequest<'_>,
    state: DeviceProgrammingState,
    callbacks: &mut C,
) -> LoadOutcome {
    let mut record = Record::starting_from(state, request.device.product_quirks());

    // A request without any option does nothing.
    if request.options.is_empty() {
        return record.ended(Ok(()));
    }

    if let Some(reason) = request.device.programmability.unreachable() {
        return record.ended(Err(BuildError::Unprogrammable(reason).into()));
    }

    if let Some(ended) = not_loadable(request.device, &mut record.state) {
        return record.ended(ended);
    }

    // Every connection the load opens is bounded by what the couplers on
    // the way to the device pass on. A tool in the device's own RF domain
    // reaches it by radio, past whatever the project puts between them.
    let tool = crate::access::Tool {
        on_rf: request.local.medium == zweidraehte_project::Medium::Rf,
        domain: request.local.address,
        multi: false,
        local_system_broadcast: network::broadcasts(&request).local_system_broadcast(),
    };
    prepare_bus(device, &record.quirks).await;

    let mut bounded =
        path_apdu::Bounded::new(device, &request.path.couplers, request.master_data, request.device, tool);
    let mut result = load(&mut bounded, network, request, &mut record, callbacks).await;

    // A load that meets the device at its address finds nothing there
    // after a factory reset (the device is back at 15.15.255) or a move.
    // The device is then looked for by its serial number, so that the
    // operator learns where it is; whether its address is loaded after all
    // is theirs to say. Loading it takes the
    // programming button, or the serial number where the operator chooses
    // it at that prompt.
    let absent = |result: &Result<(), LoadError>| matches!(result, Err(LoadError::Access(error)) if error.kind == AccessErrorKind::DeviceNotFound);

    if absent(&result) && !request.options.intersects(DownloadOptions::ADDRESSES) {
        bounded.close_after(true).await;

        let address = request.device.individual_address;

        let answers_at = match record.state.serial_number.filter(|serial| *serial != [0; 6]) {
            Some(serial) => network.address_of_serial(serial).await.ok().flatten(),
            None => None,
        };

        let how = callbacks.load_address(address, answers_at).await;
        result = if how == AddressLoad::Declined {
            Err(LoadError::NotAtAddress { address, answers_at })
        } else {
            let mut readdressed = request;
            readdressed.options |= DownloadOptions::INDIVIDUAL_ADDRESS;

            if how == AddressLoad::SerialNumber {
                readdressed.options |= DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
            }

            load(&mut bounded, network, readdressed, &mut record, callbacks).await
        };
    }

    // A failed load leaves the device's connection closed, as a completed
    // one does.
    bounded.close_after(result.is_err()).await;
    record.coupler_lengths = bounded.take_reported();
    record.ended(result)
}

/// Tell the bus what a product's quirks say of how its device is talked
/// to, before a task opens its first connection to it.
///
/// What depends on the device's mask is said once the mask is known
/// ([`Target::new`]); this is what has to hold for the very first frame.
pub(super) async fn prepare_bus<D: DeviceManagement>(device: &mut D, quirks: &crate::QuirkSet) {
    if quirks.applies(crate::Quirk::UnacknowledgedFramesAccepted) {
        device.accept_unacknowledged_frames().await;
    }
}

/// How a load of a product marked as not loadable ends, before anything is
/// sent; `None` for every other product.
///
/// Such a product is configured some other way than over the bus (by its
/// own software, or not at all), and says what a load of it shall do:
/// pass silently, or fail with the product's word for it. Either way the
/// device is recorded as loaded in full. Nothing of the project is then
/// pending for it, so a load of everything that changed does not come
/// back to it.
///
/// Whatever the load was asked for is answered so, the address alone
/// included. Only a load is: the other tasks treat the product as any
/// other.
fn not_loadable(device: &Device, state: &mut DeviceProgrammingState) -> Option<Result<(), LoadError>> {
    use zweidraehte_ets_files::product::NotLoadableBehavior;

    let first = device.applications.first()?;
    let behavior = first.options.not_loadable()?;

    state.individual_address_loaded = true;
    state.medium_config_loaded = true;
    state.application_program_loaded = true;
    state.parameters_loaded = true;
    state.communication_part_loaded = true;

    Some(match behavior {
        NotLoadableBehavior::SkipSilently => Ok(()),
        // A behaviour this crate does not know is not a silent one.
        NotLoadableBehavior::DisplayError | NotLoadableBehavior::Unknown(_) => {
            Err(LoadError::NotLoadable { message: first.not_loadable_message.clone() })
        }
    })
}

async fn load<D: DeviceManagement, N: NetworkConfiguration, C: LoadCallbacks>(
    device: &mut path_apdu::Bounded<'_, D>,
    network: &mut N,
    mut request: LoadRequest<'_>,
    record: &mut Record,
    callbacks: &mut C,
) -> Result<(), LoadError> {
    let Record {
        state,
        warnings,
        supplied_access_key,
        supplied_fdsk,
        replaced,
        coupler_lengths: _,
        serial_unrecorded,
        quirks,
    } = record;

    // The stages below widen or narrow what is loaded as they learn about
    // the device; `request.options` is always what is still to be done.
    //
    // A network download first gives the device its address, then runs
    // the address session: security initialisation, identity
    // and a restart that ends programming mode. That session settles the
    // device's security, and loads an IP configuration the tool manages, so
    // the application stage neither reconciles the one nor reloads the other.
    // Over KNXnet/IP routing, a download that changes the IP configuration
    // of an IP Secure device runs as a network download of the device at
    // its address: the address session's sequence keeps the routing
    // connection the configuration changes usable. The
    // device is known to answer there, so its address is not checked.
    let forced = request.ip_routing
        && request.options.contains(DownloadOptions::IP_CONFIGURATION)
        && request.options != DownloadOptions::APPLICATION
        && !request.options.intersects(DownloadOptions::ADDRESSES)
        && security::ip_secure_capable(request.device);

    if forced {
        request.options |= DownloadOptions::NETWORK_CONFIGURATION;

        if state.serial_number.is_some_and(|serial| serial != [0; 6]) {
            request.options |= DownloadOptions::SERIAL_NUMBER_AND_ADDRESS_VALID;
        }
    }

    // The device is found and addressed only where the download loads
    // an address. The medium configuration shares the network bits
    // without being one: it is loaded into the device where it is.
    let addressed = if request.options.intersects(DownloadOptions::ADDRESSES) {
        callbacks.progress(LoadStage::Addressing);

        // A device the project holds a tool key for is secured by the
        // address session, in frames longer than a standard one. An
        // interface that cannot send them ends the load before the device
        // is looked for, and before anybody is asked to press its button.
        // Only the interface is asked here; the couplers on the way are
        // asked by the connections that follow.
        //
        // The interface has to send more than a secured key write here,
        // where the connection of an application download needs just that
        // much. Tools draw the line so, and the load follows them.
        let interface = device.interface_apdu();
        if request.device.keys.tool_key().is_some() && interface <= path_apdu::SECURED_FRAME_APDU {
            return Err(LoadError::InsufficientApduLength {
                available: interface,
                required: path_apdu::SECURED_FRAME_APDU,
                restricted_by: ApduRestriction::Interface,
            });
        }

        // The couplers on the way stay open while the device is found and
        // addressed and through the address session that follows; they are
        // closed whether that succeeds or not. A close that fails is not the
        // load's failure: the couplers switch off by themselves after ten
        // minutes.
        let broadcasts = network::broadcasts(&request);
        let opened = broadcasts.path.opens_any();

        if opened {
            device.say_way().await?;
            network.open_path(&broadcasts.path).await?;
        }

        let session = async {
            // The way is told while the device is found, beside the
            // device's access that tells it.
            let mut way = device.way.clone();
            let addressed = network::program_address(
                device,
                network,
                request,
                &broadcasts,
                &mut way,
                state,
                supplied_fdsk,
                replaced,
                !forced,
                callbacks,
            )
            .await;

            device.way = way;

            let addressed = addressed?;

            // The tool's own interface took its address locally. There is
            // no session over the bus to it: what the address session
            // does is left to the application stage, which reconciles the
            // device's security itself where it runs.
            if addressed.local {
                if addressed.local_refused {
                    warnings.push(LoadWarning::LocalNetworkConfigurationRefused);
                }

                return Ok(None);
            }

            // The address session's connection is the one connection the
            // path does not bound.
            device.bound = false;

            let keys = security::DeviceKeys::of(request, *replaced);
            let session = address_session(device, request, state, addressed, keys, callbacks.now(), quirks).await;

            device.bound = true;
            session.map(Some)
        }
        .await;

        if opened {
            let _ = device.say_way().await;
            let _ = network.close_path().await;
        }

        let session = session?;

        // An interface addressed locally through a connection to the bus
        // behind it cannot be reached as a device over that bus: its
        // application is loaded only over a connection to it.
        let interface = network.local_interface();
        if session.is_none()
            && interface.is_some_and(|interface| interface.connection == LocalConnection::LinkLayer)
            && request.options.intersects(DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION)
        {
            return Err(LoadError::InterfaceApplicationNeedsLocalConnection);
        }

        session
    } else {
        None
    };

    // Between the address and the application, the way of a tool behind
    // its own RF Multi coupler is put on fast frames.
    device.before_device_work().await;

    if addressed.as_ref().is_some_and(|session| session.ip_configuration_loaded) {
        request.options = request.options.without(DownloadOptions::IP_CONFIGURATION);
    }

    let application = DownloadOptions::APPLICATION | DownloadOptions::MEDIUM_CONFIGURATION;
    if !request.options.intersects(application) {
        return Ok(());
    }

    *serial_unrecorded = state.serial_number.is_none();

    // Bring the device's security to the project's first; it decides how
    // every later connection is secured. Switching security off erases the
    // device, so a partial download becomes a full one.
    callbacks.progress(LoadStage::Security);

    // A replacement the address stage found has the address session behind
    // it, which loaded what it loads; the rest is the caller's to ask for.
    // One the application stage finds is loaded in full (`reconcile`).
    let reconciled = match &addressed {
        Some(session) => security::Reconciled { credential: session.credential.clone(), reload_in_full: false },
        None => security::reconcile(device, request, state, supplied_fdsk, replaced, callbacks).await?,
    };

    let credential = reconciled.credential;

    if reconciled.reload_in_full {
        request.options |= application;
    }

    // A coupler running as another coupler type than configured is reset;
    // an application download then loads in full.
    let reset = coupler::verify_coupler_type(device, request, &credential).await;

    if reset && request.options.intersects(DownloadOptions::PARAMETERS | DownloadOptions::GROUP_COMMUNICATION) {
        request.options |= application;
    }

    // A device restarted by the address session is awaited only now, after
    // the coupler check.
    if let Some(session) = &addressed {
        device.say_way().await?;
        await_restart(device, network, request.device.individual_address, session, quirks).await?;
    }

    // Connect and identify the exact mask. From here on every stage and the
    // procedure share one session, so what discovery finds is found once.
    //
    // The address goes on record as loaded once the connection stands: the
    // device answered, said which mask it is and, where it is managed
    // securely, synchronised. A device that answers at the address and
    // then cannot say what it is, or does not hold the key, may be any
    // device; nothing about the configured one is known yet.
    // A device whose network configuration was just loaded and that is
    // known by its serial number is loaded on over a connection to itself
    // where the tool can open one. The tool decides whether it can: it
    // finds the device by its serial number.
    //
    // TODO: look resources up for local access (`local2`) once the load
    // has switched. Every KNXnet/IP mask's `local2` resources are
    // its `remote` ones (Master Data checked 2026-12-07), so the remote
    // lookups stand; a mask whose local resources differ would need the
    // access passed to the profile.
    if addressed.is_some()
        && let Some(serial) = state.serial_number.filter(|serial| *serial != [0; 6])
    {
        device.switch_to_direct(serial, &credential).await;
    }

    callbacks.progress(LoadStage::Connecting);

    // A secured device takes its keys in frames longer than a standard
    // one; a way that does not carry them ends the load here.
    if credential.is_secure() {
        device.require(path_apdu::SECURED_FRAME_APDU).await?;
    }

    let facts = device.connect(false, &credential).await?;
    state.used_max_apdu = Some(facts.max_apdu);

    let mask = crate::interp::device_mask_id(device, facts).await?;

    let profile = match crate::build::device_profile(request.master_data, &mask, request.device) {
        Ok(profile) => profile,
        Err(source) => {
            // The device named its mask; that no profile exists for it is
            // not the device's doing, so its address counts as loaded.
            state.individual_address_loaded = true;

            return Err(LoadError::Profile { mask, source });
        }
    };

    let management_style = crate::interp::management_style(device, &profile, facts.max_apdu).await;

    if credential.is_secure() {
        device.synchronize().await?;
    }

    state.individual_address_loaded = true;

    let mut session = Session::new(credential);
    session.connected(facts);
    session.management_style = management_style;
    session.quirks = quirks.clone();
    session.access_key = request.access_key;
    session.individual_address = Some(request.device.individual_address);
    session.memory_little_endian = request.device.memory_little_endian();

    let property_types = PropertyTypes::from_master_data(request.master_data);
    let mut target = Target::new(device, &profile, &property_types, session);

    callbacks.progress(LoadStage::Checking);

    let access = authorize(target.device, target.profile, request.access_key, callbacks, quirks).await?;
    *supplied_access_key = access.and_then(|access| access.supplied_key());

    let association_entry_size = association_entry_size(&mut target).await?;

    if association_entry_size.is_some() {
        state.association_entry_size = association_entry_size;
    }

    if let Some(serial) = read_serial_number(&mut target).await? {
        state.serial_number = Some(serial);
    }

    if let Some(passes) = read_routing_apdu_length(&mut target, facts.descriptor).await {
        target.device.report(request.device.individual_address, passes);
    }

    let options = choose_options(&mut target, request, warnings, callbacks).await?;

    let online = OnlineFacts {
        association_entry_size,
        association_entry_size_asked: true,
        local_medium: Some(request.local.medium),
        ..pre_download_checks(&mut target, request.device, request.master_data).await?
    };

    // A partial download may build on what the last download recorded,
    // where the device still holds it.
    let partial = !options.contains(DownloadOptions::FULL_APPLICATION)
        && options.intersects(DownloadOptions::PARAMETERS | DownloadOptions::GROUP_COMMUNICATION);

    let recorded = match &state.differential {
        Some(recorded) if partial && target.profile.supports_differential() => {
            differential::verify(target.device, &recorded.stamp).await.then(|| recorded.image.clone())
        }
        _ => None,
    };

    if let Some(Access { level, key: Some(key) }) = access
        && (options.contains(DownloadOptions::LOCK_DEVICE) || key.supplied)
    {
        lock(target.device, level, key.value, warnings).await;
    }

    // The peers' sequence numbers go into the group communication's
    // tables; a download that builds none asks no peer.
    let peered = match options.contains(DownloadOptions::GROUP_COMMUNICATION) {
        true => read_peer_sequences(network, request.device).await,
        false => None,
    };

    callbacks.progress(LoadStage::Building);

    let built = crate::build(&BuildInput {
        device: peered.as_ref().unwrap_or(request.device),
        profile: target.profile,
        options,
        access: DeviceAccess::Remote,
        online: &online,
    })?;
    let stamped = built.image.is_some() && target.profile.supports_differential();
    let mut image = built.image.unwrap_or_default();

    // Where the device still holds what the last download recorded, this
    // one leaves that out: the image no longer owns the recorded bytes,
    // and the procedure no longer touches a load state machine that has
    // nothing left to write. `complete` keeps the image as it was built,
    // for the record of what the device holds afterwards.
    let mut complete = None;
    let mut reduced = None;

    if let Some(recorded) = &recorded {
        let built_image = image.clone();
        let shortest = differential::shortest_skipped_run(target.max_apdu());

        if differential::leave_out_recorded(&mut image, recorded, shortest) != 0 {
            reduced = built.procedure.as_ref().map(|built| differential::without_unchanged_machines(built, &image));
            complete = Some(built_image);
        }
    }

    if let Some(procedure) = reduced.as_ref().or(built.procedure.as_ref()) {
        target
            .execute(procedure, &mut image, &mut |control, of, step| {
                callbacks.progress(LoadStage::Executing { control, of, step })
            })
            .await?;
    }

    if target.session.is_connected() {
        target.device.disconnect().await?;
    }

    record_success(state, options);

    // A download that loads parameters records what the device now holds;
    // one that loads none leaves the record of the last one that did. On
    // a mask without a download stamp there is nothing to record.
    if !stamped {
        state.differential = None;
    } else if options.contains(DownloadOptions::PARAMETERS) {
        state.differential = differential::record(
            target.profile.first_app_object_index(),
            built.procedure.as_ref(),
            complete.as_ref().unwrap_or(&image),
            &image,
            recorded.as_ref(),
        );
    }

    Ok(())
}

/// The options a download runs with after partial eligibility.
///
/// A partial download requires the configured program to be installed. If the
/// product prefers partial downloads and that program is present, a full request
/// can be narrowed. Otherwise keep the full download and request confirmation if
/// the product requires it.
// TODO: products that forbid partial downloads (`LegacyNoPartialDownload`).
async fn choose_options<D: DeviceManagement, C: LoadCallbacks>(
    target: &mut Target<'_, D>,
    request: LoadRequest<'_>,
    warnings: &mut Vec<LoadWarning>,
    callbacks: &mut C,
) -> Result<DownloadOptions, LoadError> {
    let options = request.options;
    let full = options.contains(DownloadOptions::FULL_APPLICATION);

    let Some(first) = request.device.applications.first() else { return Ok(options) };

    let prefers_partial = full && first.options.prefer_partial_download_if_application_loaded().value;

    // Whatever a download loads of an application without loading all of
    // it, the configuration alone included, builds on the program the
    // device holds.
    if !(prefers_partial || (!full && options.intersects(DownloadOptions::APPLICATION))) {
        return Ok(options);
    }

    match partial::eligibility(target, request.device).await? {
        Ok(accepted) => {
            warnings.extend(accepted);
            Ok(if full { options.without(DownloadOptions::FULL_APPLICATION) } else { options })
        }
        Err(reason) if !full => Err(LoadError::DifferentApplicationLoaded { reason }),
        Err(_) => {
            if first.options.prompt_before_full_download().value && !callbacks.confirm_full_download().await {
                return Err(LoadError::Cancelled);
            }

            Ok(options)
        }
    }
}

/// What a completed application download proves the device now holds.
fn record_success(state: &mut DeviceProgrammingState, options: DownloadOptions) {
    state.medium_config_loaded = true;

    if options.intersects(
        DownloadOptions::FULL_APPLICATION | DownloadOptions::PARAMETERS | DownloadOptions::GROUP_COMMUNICATION,
    ) {
        state.application_program_loaded = true;
    }

    if options.contains(DownloadOptions::PARAMETERS) {
        state.parameters_loaded = true;
    }

    if options.contains(DownloadOptions::GROUP_COMMUNICATION) {
        state.communication_part_loaded = true;
    }
}

// ================================================================================
// Stages
// ================================================================================

/// Access key and its source.
#[derive(Debug, Clone, Copy)]
struct Key {
    value: u32,
    /// Whether the caller supplied it during this load; such a key also
    /// locks the device.
    supplied: bool,
}

/// The access level a download runs at, with the device's access key when
/// one is known; the unprotected key is none.
#[derive(Debug, Clone, Copy)]
struct Access {
    level: u8,
    key: Option<Key>,
}

impl Access {
    fn supplied_key(self) -> Option<u32> {
        self.key.filter(|key| key.supplied).map(|key| key.value)
    }
}

/// Masks with access levels need level 2 or better. The connection is
/// authorized with the project's key as every connection is
/// ([`crate::interp::authorize_connection`]); a project without one asks
/// what the unset key grants. Where that does not do, the caller may
/// supply a key.
async fn authorize<D: DeviceManagement, C: LoadCallbacks>(
    device: &mut D,
    profile: &DeviceProfile,
    project_key: Option<u32>,
    callbacks: &mut C,
    quirks: &crate::QuirkSet,
) -> Result<Option<Access>, LoadError> {
    if profile.authorize_levels() == 0 {
        return Ok(None);
    }

    let level = match crate::interp::authorize_connection(device, profile, project_key, quirks).await? {
        // The key reported back is the one a locking download writes:
        // the project's where the device was open, else the one that
        // worked, which may be the project's with its octets reversed.
        Some(granted) if granted.level <= DOWNLOAD_LEVEL => {
            let value = if granted.key == NO_KEY { project_key.unwrap_or(NO_KEY) } else { granted.key };

            return Ok(Some(Access { level: granted.level, key: Some(Key { value, supplied: false }) }));
        }
        Some(granted) => granted.level,
        None => {
            let level = device.authorize(NO_KEY).await?;
            if level <= DOWNLOAD_LEVEL {
                let key = project_key.map(|value| Key { value, supplied: false });

                return Ok(Some(Access { level, key }));
            }

            level
        }
    };
    if let Some(value) = callbacks.access_key(level).await {
        let level = device.authorize(value).await?;
        if level <= DOWNLOAD_LEVEL {
            return Ok(Some(Access { level, key: Some(Key { value, supplied: true }) }));
        }

        return Err(LoadError::AccessDenied { level });
    }

    Err(LoadError::AccessDenied { level })
}

/// Set the access key of every level from the granted one to the download
/// level, so the device is protected after the download. A failed key
/// write is reported and the download continues.
async fn lock<D: DeviceManagement>(device: &mut D, granted: u8, key: u32, warnings: &mut Vec<LoadWarning>) {
    for level in granted..=DOWNLOAD_LEVEL {
        if device.write_key(level, key).await.is_err() {
            warnings.push(LoadWarning::LockingFailed { level });
        }
    }
}

/// Address-session results needed by the application stage.
#[derive(Debug, Clone)]
struct AddressSession {
    /// How the rest of the load connects.
    credential: Credential,
    /// The restart time a master reset announced; `None` after a plain
    /// restart.
    restart_seconds: Option<u16>,
    /// Whether the session loaded the IP configuration the tool manages,
    /// which the application stage then leaves out.
    ip_configuration_loaded: bool,
}

/// The connection that follows the address in a network load: secured by
/// the key that synchronised, if any, it
/// initialises a secure-capable device's security, reads the device's
/// identity and restarts the device, which ends programming mode.
async fn address_session<D: DeviceManagement>(
    device: &mut path_apdu::Bounded<'_, D>,
    request: LoadRequest<'_>,
    state: &mut DeviceProgrammingState,
    addressed: network::Addressed,
    keys: security::DeviceKeys,
    now: std::time::SystemTime,
    quirks: &crate::QuirkSet,
) -> Result<AddressSession, LoadError> {
    let capable = security::secure_capable(request.device);
    let opening = addressed.key.map_or(Credential::Plain, |key| Credential::secure(key, addressed.serial));
    make_rf_multi(device, request, &opening).await?;

    let facts = device.connect(false, &opening).await?;

    if opening.is_secure() {
        device.synchronize().await?;
    }

    // The device is identified, and asked how it is managed, before its
    // security is set up. Here the question follows the synchronisation:
    // this connection is the one the address was programmed over, already
    // secured, and the device answers it.
    let mask = crate::interp::device_mask_id(device, facts).await?;
    let tool_managed_ip = tool_managed_ip_configuration(request.device);

    let profile = match crate::build::device_profile(request.master_data, &mask, request.device) {
        Ok(profile) => profile,
        // The profile says where a device keeps what this session loads
        // beyond the address: its security, its IP and PL configuration,
        // its serial number, and whether it confirms a restart. Where a
        // power-line device keeps its repeater configuration is known from
        // the profile alone, so without one there is none to load. A device
        // that is to get none of the others needs no profile here: it has its
        // address, is restarted plainly, and the application stage is the
        // one that cannot go on without knowing the mask.
        Err(_) if !capable && !tool_managed_ip => {
            // No serial number is read either, and the session's reading
            // replaces the record: the device now at the address is not
            // known to be the one the record names.
            state.serial_number = None;
            state.medium_config_loaded = true;
            keep_awake_through_restart(device, request);
            device.restart().await?;
            device.disconnect().await?;

            return Ok(AddressSession {
                credential: Credential::Plain,
                restart_seconds: None,
                ip_configuration_loaded: false,
            });
        }
        // TODO: a secure-capable or tool-configured device of a mask
        // without a profile; what of its configuration can be loaded
        // without one is not established.
        Err(source) => return Err(LoadError::Profile { mask, source }),
    };

    let management_style = crate::interp::management_style(device, &profile, facts.max_apdu).await;

    // The session is authorized with the project's access key like every
    // connection of the load: it writes what a locked device protects,
    // its security set-up or the IP configuration the tool manages. One
    // that sets up security asks whatever the mask says of access
    // levels, since a secure-capable device may guard its security by a
    // key its mask declares no levels for.
    let access_key = request.access_key;

    if capable {
        crate::interp::ask_access_level(device, access_key, quirks).await?;
    } else {
        crate::interp::authorize_connection(device, &profile, access_key, quirks).await?;
    }

    let credential = if capable {
        security::initialise(device, request, state, addressed.key, keys, addressed.serial.is_some(), now).await?
    } else {
        Credential::Plain
    };

    let mut session = Session::new(credential.clone());
    session.connected(facts);
    session.management_style = management_style;
    session.quirks = quirks.clone();
    session.access_key = access_key;

    let property_types = PropertyTypes::from_master_data(request.master_data);
    let mut target = Target::new(device, &profile, &property_types, session);
    state.serial_number = read_serial_number(&mut target).await?.filter(|serial| !crate::serials::is_shared(serial));

    // The width of the association entries is asked on this first contact
    // as well, not only by the application stage: a device given just its
    // address then has what an offline build of its application needs.
    if let Some(size) = association_entry_size(&mut target).await? {
        state.association_entry_size = Some(size);
    }

    // An IP device, and any other that the tool has an IP configuration
    // for, reports its MAC address (the IP object's PID 64). It is read
    // for the record, like the routing length behind it, and nothing of
    // this load depends on either: a device that cannot say its MAC
    // address, as hardware without an IP side under an IP mask cannot, is
    // asked nothing more about itself and is loaded all the same.
    let reports_mac =
        facts.descriptor >> 12 == IP_MASK_FAMILY || (tool_managed_ip && request.device.topology.ip.is_some());
    let identified = !reports_mac
        || target.read_resource(&crate::ResourceLocation::property(IP_OBJECT, 0, MAC_ADDRESS, 0), 6).await.is_ok();

    if identified && let Some(passes) = read_routing_apdu_length(&mut target, facts.descriptor).await {
        target.device.report(request.device.individual_address, passes);
    }

    if request.options.contains(DownloadOptions::PL_REPEATER_CONFIGURATION) {
        load_pl_repeater_configuration(&mut target, &request.device.topology).await?;
    }

    // The IP configuration the tool manages is loaded on this connection,
    // before the restart that applies it: the IP-configuration-only build
    // without its own restart, reset or disconnect, and without the
    // pre-download checks of an application download.
    if tool_managed_ip {
        // Its keys go to a secured device in frames the way has to carry.
        if credential.is_secure() {
            target.device.require(path_apdu::SECURED_FRAME_APDU).await?;
        }

        let built = crate::build(&BuildInput {
            device: request.device,
            profile: target.profile,
            options: DownloadOptions::IP_CONFIGURATION,
            access: DeviceAccess::Remote,
            online: &OnlineFacts { local_medium: Some(request.local.medium), ..Default::default() },
        })?;

        if let Some(mut procedure) = built.procedure {
            procedure.retain(|control| {
                !matches!(
                    control.as_record(),
                    Some(
                        LoadControl::LdCtrlRestart(_)
                            | LoadControl::LdCtrlMasterReset(_)
                            | LoadControl::LdCtrlDisconnect(_)
                    )
                )
            });

            let mut image = built.image.unwrap_or_default();
            target.execute(&procedure, &mut image, &mut |_, _, _| {}).await?;
        }
    }

    // With its address, its domain and whatever of its medium configuration
    // this session loads, the device holds its medium configuration: that
    // stays recorded where a later stage of the load fails.
    state.medium_config_loaded = true;
    keep_awake_through_restart(target.device, request);

    // A secure-capable product, or a mask that confirms its restart, is
    // restarted by a master reset that erases nothing (erase code 1).
    let restart_seconds = if capable || target.profile.supports_confirmed_restart() {
        Some(target.device.master_reset(1, 0).await?)
    } else {
        target.device.restart().await?;
        None
    };

    target.device.disconnect().await?;

    Ok(AddressSession { credential, restart_seconds, ip_configuration_loaded: tool_managed_ip })
}

/// The RF medium object, its device type and whether the device ignores
/// RF Ready frames.
const RF_MEDIUM: u16 = 19;
const RF_MULTI_TYPE: u16 = 51;
const RF_RECEIVE_FAST_ONLY: u16 = 88;

/// Make the device of an RF Multi program an RF Multi device, before the
/// session that configures it.
///
/// A device comes from the factory, or from a download of another
/// program, as an RF Ready device. It is told its type and to go on
/// receiving RF Ready frames, in plain and without a transport
/// connection, so that everything after may be spoken in RF Multi. A
/// device that cannot be told (it is secured, it has no RF medium object,
/// it lacks the second property) stays what it is: the download writes
/// the type again where it loads the application
/// (`interp::property::write_prop`).
///
/// A device that answered the search for it in RF Multi frames is an RF
/// Multi device already and is not told here ([`crate::access::RfWay::answered_in_multi`]);
/// the download writes the type where it differs.
// TODO: a device whose mask cannot be read in plain is told under the
// tool key.
async fn make_rf_multi<D: DeviceManagement>(
    device: &mut path_apdu::Bounded<'_, D>,
    request: LoadRequest<'_>,
    known_by: &Credential,
) -> Result<(), LoadError> {
    if !request.device.rf.multi_program || device.way.answered_in_multi() {
        return Ok(());
    }

    // Whatever comes of it, the load goes on: a step that fails ends the
    // telling, and the session that follows fails where the device cannot
    // be reached at all.
    let told: Option<()> = async {
        let facts = device.connect_in_plain(known_by).await.ok()?;

        // The session that follows is opened at once.
        device.keep_awake();

        let mask = crate::interp::device_mask_id(device, facts).await.ok()?;
        let profile = crate::build::device_profile(request.master_data, &mask, request.device).ok()?;
        let property_types = PropertyTypes::from_master_data(request.master_data);

        let mut session = Session::new(Credential::Plain);
        session.connected(facts);

        let mut target = Target::new(device, &profile, &property_types, session);
        let object = ObjectSelector::Index(target.locate(RF_MEDIUM, 0).await.ok()?);
        target.device.write_property(object, RF_MULTI_TYPE, 1, 1, &[1], true).await.ok()?;
        target.device.write_property(object, RF_RECEIVE_FAST_ONLY, 1, 1, &[0], true).await.ok()
    }
    .await;

    if device.is_connected() {
        let _ = device.disconnect().await;
    }

    // A device that took all of it hears fast frames from now on, and the
    // way is switched to send them. That a coupler cannot is the load's
    // failure: the device would hear nothing more.
    if told.is_some() {
        device.made_multi().await?;
    }

    Ok(())
}

/// A full download of an RF Multi program leaves a slow receiver as it is
/// when the configuring session closes: the device restarts, and receives
/// fast for a while after that by itself.
fn keep_awake_through_restart<D: DeviceManagement>(device: &mut path_apdu::Bounded<'_, D>, request: LoadRequest<'_>) {
    if request.device.rf.multi_program && request.options.contains(DownloadOptions::FULL_APPLICATION) {
        device.keep_awake();
    }
}

/// Whether the device's IP side is the tool's to configure: an IP-enabled
/// program that does not configure it by its own parameters.
pub(super) fn tool_managed_ip_configuration(device: &Device) -> bool {
    device.has_tool_managed_ip_configuration()
}

/// Wait for a restarted device at `address`: not pinged for 1.2 s, then
/// until it answers, for at least 20 s or twice the restart time it
/// announced, and at least 70 s for a device that restarts into a new IP
/// configuration.
async fn await_restart<D: DeviceManagement, N: NetworkConfiguration>(
    device: &mut D,
    network: &mut N,
    address: IndividualAddress,
    session: &AddressSession,
    quirks: &crate::QuirkSet,
) -> Result<(), LoadError> {
    let floor_ms = if session.ip_configuration_loaded { 70_000 } else { 20_000 };

    let limit_ms =
        session.restart_seconds.map_or(floor_ms, |seconds| (2 * (u32::from(seconds) + 1) * 1000).max(floor_ms));

    // Some devices must be left alone for longer before the first ask.
    let quiet_ms = quirks.quiet_after_restart().map_or(RESTART_PING_DELAY_MS, |quiet| quiet.max(RESTART_PING_DELAY_MS));

    // TODO: decide whether to also wait, up to the limit, for an IP-enabled
    // device with a known serial number to answer a search on the IP side.
    // A device the tool's search cannot see would cost the whole limit for
    // nothing, and the switch to a direct connection searches anyway.
    let mut waited_ms = quiet_ms;
    device.delay(quiet_ms).await;

    while !network.is_present(address).await? {
        if waited_ms >= limit_ms {
            return Err(LoadError::DeviceGoneAfterRestart { address });
        }

        device.delay(RESTART_PING_INTERVAL_MS).await;
        waited_ms += RESTART_PING_INTERVAL_MS;
    }

    Ok(())
}

/// Read the device serial number when the mask and applicable quirks permit it.
///
/// Address programming replaces the old record with the identity of the device
/// now at that address. Clear the recorded number if no unique serial is
/// available. During application programming, update the record on a reported
/// number and retain the existing record if the device supplies none.
async fn read_serial_number<D: DeviceManagement>(target: &mut Target<'_, D>) -> Result<Option<[u8; 6]>, LoadError> {
    if target.session.quirks.applies(crate::Quirk::NeverReadSerialNumber) {
        return Ok(None);
    }

    Ok(read_resource(target, ResourceName::DeviceSerialNumber, true)
        .await?
        .and_then(|bytes| <[u8; 6]>::try_from(bytes).ok()))
}

/// Read how long a frame the device passes on: a coupler is asked what it
/// will pass on for the devices behind it, and one whose mask places no
/// routing length is asked for its own length instead. No other device is
/// asked, whatever its mask names.
///
/// The answer is kept for the tasks that pass this coupler on their way to
/// another device. Nothing of this load depends on it, so a failed read is
/// not the load's: it leaves what was known before.
async fn read_routing_apdu_length<D: DeviceManagement>(target: &mut Target<'_, D>, descriptor: u16) -> Option<u16> {
    if !target.profile.is_coupler() {
        return None;
    }

    path_apdu::routing_apdu_length(target, descriptor, true).await.ok()
}

/// The medium nibble of a KNX/IP mask (5xxx).
const IP_MASK_FAMILY: u16 = 5;

/// The KNXnet/IP parameter object and its MAC address property.
const IP_OBJECT: u16 = 11;
const MAC_ADDRESS: u16 = 64;

/// How long a restarted device is left alone before it is pinged, and how
/// often it is pinged then.
const RESTART_PING_DELAY_MS: u32 = 1200;
const RESTART_PING_INTERVAL_MS: u32 = 1000;

/// Switch the device's programming mode off. A memory byte is the BCU
/// system status: only its programming-mode bit changes, and bit 7 keeps
/// the byte's even parity. A property holds the mode alone.
async fn leave_programming_mode<D: DeviceManagement>(target: &mut Target<'_, D>) -> Result<(), LoadError> {
    let Some(location) =
        target.profile.remote_resource(ResourceName::ProgrammingMode).and_then(|resource| resource.location)
    else {
        return Ok(());
    };

    match location.space() {
        AddressSpace::StandardMemory => {
            let status = target.read_memory(MemorySpace::Standard, location.start(), 1).await?;
            let mut value = status.first().copied().unwrap_or(0) & !(0x80 | 0x01);

            if !value.count_ones().is_multiple_of(2) {
                value |= 0x80;
            }

            if status.first() != Some(&value) {
                target.write_memory(MemorySpace::Standard, location.start(), &[value], true).await?;
            }
        }
        space => {
            if let Some(object) = property_selector(space, location.object(), location.occurrence()) {
                target.device.write_property(object, location.property_id(), 1, 1, &[0], true).await?;
            }
        }
    }

    Ok(())
}

/// Patch the power-line configuration byte of a BCU1 PL device during the
/// address session (`build::pl::pl_repeater_patch`); the other bits stay as
/// the device has them. The byte is written, and verified, even when it
/// does not change.
async fn load_pl_repeater_configuration<D: DeviceManagement>(
    target: &mut Target<'_, D>,
    topology: &crate::provider::TopologyConfiguration,
) -> Result<(), LoadError> {
    let Some(resource) = target.profile.remote_resource(ResourceName::ReConfig) else { return Ok(()) };
    let Some(location) = resource.location else { return Ok(()) };

    if resource.flavour != Some(ResourceFlavour::ReConfigBcu1Pl) {
        return Ok(());
    }

    let current = target.read_resource(&location, 1).await?;
    let value = crate::build::pl::pl_repeater_patch(current.first().copied().unwrap_or(0), topology);

    match location.space() {
        AddressSpace::StandardMemory => {
            target.write_memory(MemorySpace::Standard, location.start(), &[value], true).await?;
        }
        space => match property_selector(space, location.object(), location.occurrence()) {
            Some(object) => {
                let start = 1 + u16::try_from(location.start()).expect("a property element index fits 16 bits");
                target.device.write_property(object, location.property_id(), start, 1, &[value], true).await?;
            }
            None => {
                return Err(LoadError::Unsupported(format!("writing the power-line configuration in {space:?}")));
            }
        },
    }

    Ok(())
}

/// The device object's serial number, where the device has one. Security
/// reconciliation reads it before the mask is known; later stages read the
/// mask's serial-number resource.
pub(super) async fn read_serial<D: DeviceManagement>(device: &mut D) -> Result<Option<[u8; 6]>, LoadError> {
    match device.read_property(ObjectSelector::Index(0), SERIAL_NUMBER, 1, 1, 6).await {
        Ok(bytes) => Ok(bytes.try_into().ok()),
        Err(error) if matches!(error.kind, AccessErrorKind::ResourceUnavailable | AccessErrorKind::ValueVoid) => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// The configured device with the sequence number of each secure peer
/// that answers in its SIAT; `None` when it has no peers.
///
/// Only a peer whose number the project does not know is asked: one its
/// SIAT row records as 0. A known number is the one the device was given
/// before, and asking again would only move it. The number a peer's
/// synchronisation response carries goes into the row as it is, and an
/// answer of 0 changes nothing.
///
/// A peer that does not answer keeps the sequence number the project
/// recorded, so an absent peer never stops the load.
// TODO: a peer that receives slowly in RF Multi is not asked; the project
// gives no peer's reception.
async fn read_peer_sequences<N: NetworkConfiguration>(network: &mut N, configured: &Device) -> Option<Device> {
    let siat = configured.keys.application_security()?.siat();

    if configured.keys.secure_peers().is_empty() {
        return None;
    }

    let unknown = |peer: &crate::provider::SecurePeer| {
        siat.iter().any(|(address, last_valid)| *address == peer.address && *last_valid == 0)
    };
    let mut device = configured.clone();

    for peer in configured.keys.secure_peers().iter().filter(|peer| unknown(peer)) {
        let Ok(key) = peer.tool_key.key16() else { continue };
        let Ok(sequence) = network.read_sequence_number(peer.address, key, peer.serial_number).await else {
            continue;
        };

        if sequence == 0 {
            continue;
        }

        if let Some(security) = device.keys.application_security_mut() {
            security.set_last_valid_sequence(peer.address, sequence);
        }
    }

    Some(device)
}

/// The width of one association table entry, for masks whose table may
/// have two- or four-octet entries (System B): the type of the table
/// object's table property (`PID_TABLE`), `PDT_GENERIC_02` or
/// `PDT_GENERIC_04`. Other masks have a fixed row format.
async fn association_entry_size<D: DeviceManagement>(target: &mut Target<'_, D>) -> Result<Option<u8>, LoadError> {
    const TABLE: u16 = 23;

    if !target.profile.may_have_4_byte_association_entries() {
        return Ok(None);
    }

    let Some(location) =
        target.profile.remote_resource(ResourceName::GroupAssociationTable).and_then(|resource| resource.location)
    else {
        return Ok(None);
    };

    let object = match location.space() {
        AddressSpace::RelativeMemory | AddressSpace::SystemProperty => ObjectSelector::Index(location.object()),
        AddressSpace::RelativeMemoryByObjectType | AddressSpace::Property => {
            ObjectSelector::Type { object_type: location.object(), occurrence: location.occurrence() }
        }
        _ => return Ok(None),
    };

    let pdt = target.property_type(object, TABLE).await?;

    Ok(match PropertyDataType(pdt) {
        PropertyDataType::GENERIC_02 => Some(2),
        PropertyDataType::GENERIC_04 => Some(4),
        _ => None,
    })
}

/// The selector of a property-located resource, `None` for memory.
fn property_selector(space: AddressSpace, object: u16, occurrence: u16) -> Option<ObjectSelector> {
    match space {
        AddressSpace::SystemProperty => Some(ObjectSelector::Index(object)),
        AddressSpace::Property => Some(ObjectSelector::Type { object_type: object, occurrence }),
        _ => None,
    }
}

/// The pre-download checks' reads, in order: the manufacturer, the current
/// application identifier for products that patch it, and the hardware
/// configuration the build compares.
async fn pre_download_checks<D: DeviceManagement>(
    target: &mut Target<'_, D>,
    configured: &Device,
    master_data: &MasterData,
) -> Result<OnlineFacts, LoadError> {
    let mut online = OnlineFacts::default();

    let Some(first) = configured.applications.first() else { return Ok(online) };

    // The device's manufacturer must be the program's, or one Master Data
    // puts into the program's compatibility group. What a device reports
    // may stand for another manufacturer, which is a quirk of such devices
    // and known only now that the device has answered.
    if !first.options.legacy_do_not_check_manufacturer_id().value
        && let Some(reported) = read_resource(target, ResourceName::DeviceManufacturerId, true).await?
        && !reported.is_empty()
    {
        // A one-octet resource (BCU 1) holds the identifier's low octet.
        let id = first.identity.application_id;

        let (device_id, program) = match reported[..] {
            [low] => (u16::from(low), u16::from(id[1])),
            [high, low, ..] => (u16::from_be_bytes([high, low]), u16::from_be_bytes([id[0], id[1]])),
            [] => unreachable!("checked non-empty"),
        };

        let reporting = configured.quirks.select(&configured.quirk_subject().reporting_manufacturer(device_id));
        target.session.quirks.adopt(&reporting);

        let device_id = target.session.quirks.manufacturer_standing_in().unwrap_or(device_id);
        if !master_data.manufacturers_compatible(device_id, program) {
            return Err(LoadError::IncompatibleManufacturer { device: device_id, program });
        }
    }

    // Products that announce the device's manufacturer in their task
    // segment need its current application identifier. Such a program is
    // made for hardware that ships with another manufacturer's application,
    // so the manufacturer of what the device holds says whether it is that
    // hardware: the program's own, the one the program was first made for,
    // or one compatible with either. This check is the option's own and
    // does not ask whether the device's manufacturer is checked otherwise.
    if first.options.legacy_patch_manufacturer_id_in_task_segment().value {
        online.application_id = read_resource(target, ResourceName::ApplicationId, true).await?;

        // An identifier of another width names no manufacturer in full and
        // is not checked.
        if let Some(&[high, low, _, _, _]) = online.application_id.as_deref() {
            let device_id = u16::from_be_bytes([high, low]);
            let id = first.identity.application_id;
            let program = u16::from_be_bytes([id[0], id[1]]);

            let accepted = master_data.manufacturers_compatible(device_id, program)
                || first
                    .original_manufacturer()
                    .is_some_and(|original| master_data.manufacturers_compatible(device_id, original));
            if !accepted {
                return Err(LoadError::IncompatibleManufacturer { device: device_id, program });
            }
        }
    }

    for (slot, name) in online.hardware_config.iter_mut().zip([
        ResourceName::HardwareConfig1,
        ResourceName::HardwareConfig2,
        ResourceName::HardwareConfig3,
        ResourceName::HardwareConfig4,
    ]) {
        *slot = read_resource(target, name, true).await?;
    }

    Ok(online)
}

/// Read a mask resource; `None` when the mask has none, or when the device
/// does not have it and the resource is `optional`.
// TODO: resources in other spaces (user memory, relative memory,
// application properties); the pre-download checks read none there.
async fn read_resource<D: DeviceManagement>(
    target: &mut Target<'_, D>,
    name: ResourceName,
    optional: bool,
) -> Result<Option<Vec<u8>>, LoadError> {
    // Which realization of a resource the device has depends on how it
    // says it is managed, where its mask leaves that to it.
    let style = target.session.management_style;

    let Some(resource) = target.profile.resource(name, DeviceAccess::Remote, style) else { return Ok(None) };
    let Some(location) = resource.location else { return Ok(None) };

    if !matches!(
        location.space(),
        AddressSpace::StandardMemory
            | AddressSpace::SystemProperty
            | AddressSpace::AppProperty
            | AddressSpace::Property
    ) {
        return Ok(None);
    }

    let read = target.read_resource(&location, resource.length).await;

    match read {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error)
            if optional
                && matches!(
                    error.kind,
                    AccessErrorKind::ResourceUnavailable
                        | AccessErrorKind::ValueVoid
                        | AccessErrorKind::ResourceNotFound
                ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}
