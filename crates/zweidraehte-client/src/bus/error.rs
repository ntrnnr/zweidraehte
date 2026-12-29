//! Failures produced by connectors and management services.

use core::net::SocketAddrV4;

use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::apdu::restart::RestartError;
use zweidraehte_proto::messages::knxip::ConnectionStatus;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BusError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("tunnel connection to {addr} refused: {status}")]
    ConnectionRefused { addr: SocketAddrV4, status: ConnectionStatus },

    /// The interface has no bus monitor mode. It can only be found out by
    /// asking for it.
    #[error("the interface does not support bus monitor mode")]
    BusMonitorRefused,

    #[error("tunnel disconnected by server")]
    Disconnected,

    #[error("KNX IP Secure session to {addr}: {error}")]
    SecureSession { addr: SocketAddrV4, error: crate::connector::SecureError },

    #[error("connection to {0} closed by the server")]
    ConnectionClosed(SocketAddrV4),

    #[error("connection lost: heartbeat unanswered")]
    HeartbeatLost,

    #[error("request timed out")]
    Timeout,

    /// A plain connection went unanswered by a server that takes the
    /// service only secured, as its extended search answer says.
    #[error("{addr} takes {service} only secured and does not answer a plain connection; open a secure one")]
    PlainConnectionToSecuredService { addr: SocketAddrV4, service: &'static str },

    #[error("tunnel ACK timeout after retransmission")]
    AckTimeout,

    #[error("negative L_Data confirmation from bus")]
    NegativeConfirmation,

    #[error("transport connection to {0} failed")]
    TransportConnectFailed(IndividualAddress),

    #[error("transport connection closed by the device")]
    TransportClosed,

    #[error("a transport connection is already open (one at a time)")]
    ConnectionBusy,

    /// A telegram of the transport layer that was put together by hand would
    /// disturb the connection a procedure has.
    #[error("a connection to {0} is open, which this telegram would disturb")]
    ConnectionInUse(IndividualAddress),

    #[error("another request is already in flight")]
    RequestInFlight,

    #[error("unexpected response")]
    UnexpectedResponse,

    #[error("filter-table memory access requires A_FilterTable_Open first")]
    FilterTableNotOpen,

    /// The request combines options no single service provides, such as a
    /// Verify Mode check on extended memory or a secure programming-mode write.
    #[error("unsupported request: {0}")]
    Unsupported(&'static str),

    #[error("no device answered for the requested serial number")]
    SerialDeviceNotFound,

    #[error("{0} devices answered for the same serial number")]
    DuplicateSerialNumber(usize),

    #[error("individual address {0} is already occupied")]
    IndividualAddressOccupied(IndividualAddress),

    #[error("serial address write did not verify as {expected} (observed {actual:?})")]
    SerialAddressVerification { expected: IndividualAddress, actual: Option<IndividualAddress> },

    #[error("no device is in programming mode")]
    ProgrammingDeviceNotFound,

    #[error("{0} answers to the search for the device in programming mode; only one device may answer")]
    MultipleProgrammingDevices(usize),

    #[error("programming-mode address write did not verify as {0}")]
    ProgrammingAddressVerification(IndividualAddress),

    #[error("no configured management credential can access the device")]
    ManagementAccessUnavailable,

    #[error("programming verification failed: {0}")]
    ProgrammingVerification(String),

    #[error("device returned error (return code {0:#x})")]
    DeviceError(u8),

    /// A classic `A_PropertyValue_Response` reported failure with count zero.
    ///
    /// Unlike extended property services, the classic response carries no
    /// return code that distinguishes a missing property, an access denial,
    /// or a value that does not fit in the response APDU.
    #[error("property {property_id} on interface object {object_index} is unavailable")]
    PropertyValueUnavailable { object_index: u8, property_id: u16 },

    /// A local property confirmation returned zero elements. `code` contains the
    /// interface's error code if supplied.
    #[error("the interface refused property {property_id} of object type {object_type} (error {code:?})")]
    LocalPropertyRefused { object_type: u16, property_id: u8, code: Option<u8> },

    #[error("device rejected restart: {0}")]
    RestartRefused(RestartError),

    #[error("memory verify mismatch at address {address:#x}")]
    VerifyMismatch { address: u32 },

    #[error("parse error: {0}")]
    Parse(&'static str),

    #[error("USB interface error: {0}")]
    Usb(String),

    #[error("secure MAC verification failed (wrong key or tampered frame)")]
    SecurityMacMismatch,

    #[error("S-A_Sync handshake timed out (no sync response from device)")]
    SecuritySyncTimeout,

    /// The device proved that it holds the key, but will go on sending with
    /// a sequence number below one it has already sent. Its frames would be
    /// dropped as replays (03/03/07 §5.3.2, comparison 1). Whether to accept
    /// the lower number is a decision for the user:
    /// [`KnxBus::accept_device_sequence`](crate::KnxBus::accept_device_sequence).
    #[error(
        "the device with serial number {} continues at sequence number {reported}, but has already sent up to {}",
        zweidraehte_proto::dpt::KNXSerialNumber::from(*serial),
        expected.saturating_sub(1)
    )]
    SecuritySequenceBehind { serial: [u8; 6], reported: u64, expected: u64 },

    #[error("secure system-broadcast data requires a synchronized credential")]
    SecuritySyncRequired,

    #[error("device is marked Secure in the keyring but has neither tool key nor FDSK")]
    SecurityMissingKey,

    /// The worker exited because the bus was closed or dropped. A worker failure is
    /// reported as [`BusError::Stopped`].
    #[error("bus task terminated")]
    WorkerGone,

    /// The bus worker stopped after a connector or sequence-store failure. The
    /// pending request receives the original error. Later callers receive this
    /// description of the failure.
    #[error("the bus stopped on a failure: {0}")]
    Stopped(String),
}

pub type BusResult<T> = core::result::Result<T, BusError>;
