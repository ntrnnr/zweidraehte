//! Device tasks for programming, unloading, restarting and inspecting a KNX device.
//!
//! The builder uses offline project and product data. A task supplies the live
//! device's mask, access level and other observed facts. Each completed stage
//! updates the programming record, so failures retain the progress already made.
//!
//! # Modules
//!
//! The `task` module defines the common request, lifecycle and outcome. `link`
//! provides [`DeviceLink`] and route limits. `record` accumulates confirmed progress
//! in [`Record`], and `target` provides mask-specific management access. `stages`
//! sequences [`Load`], while `unload`, `compare`, `info`, `read` and `reset`
//! implement the other device tasks.
//!
//! This module defines the stages, operator callbacks, warnings and errors exposed
//! to callers.

use std::time::Duration;
use zweidraehte_proto::address::IndividualAddress;

use crate::access::{AccessError, AccessErrorKind, AccessResult, NetworkConfiguration};
use crate::build::BuildError;
use crate::interp::{ExecutionError, ExecutionErrorKind, Target};
use crate::profile::ProfileError;

mod address_session;
mod compare;
mod coupler;
mod differential;
mod info;
mod link;
mod network;
mod partial;
mod programming_mode;
mod read;
mod record;
mod reset;
mod security;
mod stages;
mod target;
mod task;
mod unload;

pub use compare::{Compare, CompareFurther, Comparison, DeviceContents, Difference, IpSetting, ObjectFlags};
pub(crate) use differential::verify as holds_stamp;
pub use differential::{DifferentialRecord, DownloadStamp, ObjectStamp, SegmentStamp};
pub use info::{CouplerKind, DeviceInfo, Info, InfoItem, InfoSection, InfoValue, SecuredServiceFamily};
pub use link::{ApduRestriction, DeviceLink};
pub use programming_mode::ProgrammingMode;
pub use read::{AdjustedParameter, Read};
pub use record::Record;
pub use reset::Reset;
pub use stages::Load;
pub use task::{DeviceTask, LoadOutcome, TaskOutcome, TaskRequest};
pub use unload::Unload;
#[cfg(test)]
mod tests;

use crate::interp::{DOWNLOAD_LEVEL, NO_ACCESS_KEY as NO_KEY};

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
    /// The load starts over as it was asked for, now that the device may be
    /// back: connected again, or supplied with power.
    Retry,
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
    /// IP Secure was returned to its factory state without the device's
    /// FDSK, so its device authentication code was left as it was instead of
    /// becoming the FDSK again. Write it with the FDSK once the project has
    /// that.
    DeviceAuthenticationCodeKept,
}

impl core::fmt::Display for LoadWarning {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnassignedSecondApplicationLoaded => {
                f.write_str("the device has a second application loaded, although the project configures none")
            }
            Self::UnassignedSecondApplicationState { state } => {
                write!(f, "the unconfigured second application is in load state {state:02X}h but identifies no program")
            }
            Self::LockingFailed { level } => {
                write!(f, "setting the access key of level {level} failed; the device stays unlocked at that level")
            }
            Self::QuirkApplied(quirk) => write!(f, "a quirk of this device: the load {quirk}"),
            Self::LocalNetworkConfigurationRefused => f.write_str(
                "the interface refused the address or RF domain it was to take; the address is not recorded as loaded",
            ),
            Self::DeviceAuthenticationCodeKept => f.write_str(
                "IP Secure was reset without the device's FDSK, so the device authentication code was kept; \
                 write it with the FDSK once the project has that",
            ),
        }
    }
}

/// The addresses that answered, each once and with the number of its answers
/// if there were several: `15.15.255 (2 answers), 1.1.9`.
fn answers_by_address(addresses: &[IndividualAddress]) -> String {
    let mut counts: Vec<(IndividualAddress, usize)> = Vec::new();

    for &address in addresses {
        match counts.iter_mut().find(|(counted, _)| *counted == address) {
            Some((_, count)) => *count += 1,
            None => counts.push((address, 1)),
        }
    }

    let parts: Vec<_> = counts
        .into_iter()
        .map(|(address, count)| if count == 1 { address.to_string() } else { format!("{address} ({count} answers)") })
        .collect();

    parts.join(", ")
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
    /// More than one answer came from devices in programming mode. Holds the
    /// address of every answer, in the order they came: equal addresses are
    /// several devices with one address, or one device that keeps answering.
    #[error("only one device may be in programming mode, but answers came from {}", answers_by_address(.addresses))]
    MultipleDevicesInProgrammingMode { addresses: Vec<IndividualAddress> },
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

impl LoadError {
    /// The serial number of the device, and the sequence number it goes on
    /// with, where the task stopped because that number is below one the
    /// device already sent ([`AccessErrorKind::SequenceNumberBehind`]).
    ///
    /// Once the user accepts the lower number, the task can be run again.
    pub fn sequence_number_behind(&self) -> Option<([u8; 6], u64)> {
        let kind = match self {
            Self::Access(error) => error.kind,
            Self::Execution(ExecutionError { kind: ExecutionErrorKind::Access(kind), .. }) => *kind,
            _ => return None,
        };

        match kind {
            AccessErrorKind::SequenceNumberBehind { serial, reported } => Some((serial, reported)),
            _ => None,
        }
    }
}
