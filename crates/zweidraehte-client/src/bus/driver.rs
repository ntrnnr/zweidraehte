//! The background bus task: one tokio loop driving a connector, the TL
//! client state machine, and the single in-flight management procedure.
//!
//! The task is an actor: the API handles talk to it through
//! [`BusCommand`]s carrying oneshot response channels. It serializes
//! management procedures — one at a time — which matches how the bus
//! behaves anyway (one TL connection, request/response protocols).
//! Group telegrams are the exception: they fan out through a broadcast
//! channel to any number of subscribers, independent of the pending
//! procedure.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Instant;

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::crypto::ccm;
use zweidraehte_proto::crypto::scf::{SecureServiceType, SecurityControlField};
use zweidraehte_proto::encoding::cemi::CemiMessageCode;
use zweidraehte_proto::messages::apdu::secure::{self, SyncResRef};
use zweidraehte_proto::messages::knx::{
    ApciCode, DestinationAddress, KnxMessageBuffer, Repetition, Tpci, decode_apci_code, offsets,
};
use zweidraehte_proto::transport::{BasicConnection, ConnectionState, TlAction, TlEvent, TlStyle, process_event};
use zweidraehte_proto::{dpt::InterfaceObjectType, pid};
use zweidraehte_util::secret::SecretBytes;

use crate::bus::by_hand::{HeldConnections, check_securable, connected_device};
use crate::bus::frames;
use crate::bus::group::GroupTelegram;
use crate::bus::management::{self, ExtendedProperty, RESPONSE_TIMEOUT, ResponseMatcher};
use crate::connector::{ConnectorInfo, KnxConnector};
// 03/03/04 §5.5.4: acknowledgements expire after 3 s, idle connections after 6 s.
const TL_ACK_TIMEOUT: Duration = Duration::from_secs(3);
const TL_CONNECTION_TIMEOUT: Duration = Duration::from_secs(6);
use crate::bus::{BusError as Error, BusResult as Result};
use crate::security::channel::{SecureChannel, broadcast_wrap, group_unwrap, group_wrap, seq_from_bytes, seq_to_bytes};
use crate::security::local::TakenAddressing;
use crate::security::{SecureError, SecurityEntry, SecurityStore};

/// Completion condition for a connected request after transport acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Completion {
    Acknowledgement,
    /// `None` accepts any service from the connected peer (restart responses).
    Response(Option<ApciCode>),
    /// Send a basic restart once. A BCU 1 can restart before sending T_ACK, so
    /// either the acknowledgement or its timeout completes the request. The client
    /// then sends T_Disconnect as required by the restart procedure (03/05/02
    /// §3.7.3).
    Restart,
}

impl Completion {
    fn matches(self, peer: IndividualAddress, frame: &[u8]) -> bool {
        match self {
            Self::Acknowledgement | Self::Restart => false,
            Self::Response(apci) => ResponseMatcher { source: Some(peer), apci }.matches(frame),
        }
    }
}

/// Wait 1.5 seconds per S-A_Sync attempt because the device rate-limits replies to
/// one per second. One retry keeps the total near three seconds, within the
/// six-second transport connection timeout.
const SYNC_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1500);

/// How long the interface has to confirm a local device management
/// request: 1 s (09/03 Couplers v01.04.03 §3.4.2).
const LOCAL_RESPONSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The individual address the bus sends from, shared by the bus task and
/// every handle to it. It changes only when a local write gives the
/// interface another address.
#[derive(Clone, Debug)]
pub(crate) struct SharedAddress(Arc<std::sync::atomic::AtomicU16>);

impl SharedAddress {
    pub(crate) fn new(address: IndividualAddress) -> Self {
        Self(Arc::new(std::sync::atomic::AtomicU16::new(u16::from_be_bytes(address.0))))
    }

    pub(crate) fn get(&self) -> IndividualAddress {
        IndividualAddress(self.0.load(Ordering::Relaxed).to_be_bytes())
    }

    fn set(&self, address: IndividualAddress) {
        self.0.store(u16::from_be_bytes(address.0), Ordering::Relaxed);
    }
}

// ============================================================================
// Commands
// ============================================================================

/// Identity of one transport conversation, independent of its peer address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionId(u64);

impl ConnectionId {
    fn allocate() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(
            NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .expect("connection identity space cannot be exhausted"),
        )
    }

    #[cfg(test)]
    pub(crate) const TEST: Self = Self(0);
}

/// Requests from the API handles to the bus task.
///
/// Frames travel in the internal message format; the task converts to cEMI
/// at the connector boundary (and stamps TL sequence numbers for connected
/// frames).
pub(crate) enum BusCommand {
    /// Send a frame and resolve as soon as the interface accepted it
    /// (group writes/reads, NM broadcasts without replies).
    SendOnly { frame: Vec<u8>, tx: oneshot::Sender<Result<()>> },
    /// Send a cEMI message as the caller put it together, secured if there is
    /// a `key`. Not sent if nobody waits for it any more.
    SendFrame { frame: Vec<u8>, key: Option<SecretBytes>, tx: oneshot::Sender<Result<()>> },
    /// Protect and send serial-addressed commissioning data as the
    /// (ordinary or system) broadcast the frame is. `key` must be the
    /// credential a preceding sync with the device of `serial` proved
    /// during this bus session; the keyring is not asked.
    SecureBroadcast { frame: Vec<u8>, serial: [u8; 6], key: [u8; 16], tx: oneshot::Sender<Result<()>> },
    /// Connectionless request: send, then await the one frame matching
    /// `matcher` (RCl management, unconnected device descriptor reads).
    /// A request to the peer of the connectionless secure session is
    /// wrapped, and only its authenticated answer completes it.
    Unconnected { frame: Vec<u8>, matcher: ResponseMatcher, tx: oneshot::Sender<Result<Vec<u8>>> },
    /// Rotate the tool key in a connectionless secure session. This is the
    /// connectionless counterpart of [`TlToolKeyWrite`](Self::TlToolKeyWrite).
    UnconnectedToolKeyWrite {
        frame: Vec<u8>,
        expected_apci: ApciCode,
        new_key: [u8; 16],
        tx: oneshot::Sender<Result<Vec<u8>>>,
    },
    /// Open the connectionless secure session with `dest`, replacing any
    /// other: a secured peer synchronizes over `T_Data_Individual`
    /// (DM_SecureSync_RCl) before the session resolves, unless the same
    /// credential synchronized moments ago and `force_sync` is unset.
    /// `under` names the credential that secures it.
    ConnectionlessOpen {
        dest: IndividualAddress,
        force_sync: bool,
        under: LinkCredential,
        tx: oneshot::Sender<Result<TlOpenResult>>,
    },
    /// End the connectionless secure session; later requests are plain.
    ConnectionlessClose { tx: oneshot::Sender<()> },
    /// Broadcast request collecting every matching answer within `window`
    /// (NM_IndividualAddress_Read scans).
    Scan {
        frame: Vec<u8>,
        matcher: ResponseMatcher,
        window: Duration,
        /// Takes each answer as it comes. `tx` has all of them at the end.
        answers: Option<mpsc::UnboundedSender<Vec<u8>>>,
        tx: oneshot::Sender<Result<Vec<Vec<u8>>>>,
    },
    /// Open the single transport connection to `dest`. Secure connections
    /// synchronize before resolving unless the same credential synchronized
    /// moments ago; `force_sync` bypasses that short freshness cache.
    /// `under` names the credential that secures it.
    TlOpen {
        dest: IndividualAddress,
        force_sync: bool,
        under: LinkCredential,
        tx: oneshot::Sender<Result<TlOpenResult>>,
    },
    /// Enable Data Secure on an existing plaintext connection using `under`. Earlier
    /// requests remain plaintext. An already-secure connection or a plaintext
    /// credential requires no change.
    #[cfg(feature = "download")]
    TlSecure {
        connection: ConnectionId,
        force_sync: bool,
        under: LinkCredential,
        tx: oneshot::Sender<Result<TlOpenResult>>,
    },
    /// Connected request on the open transport connection. The frame was
    /// built with `Tpci::DataConnected(0)`; the task stamps the live
    /// sequence number. Completion selects transport acknowledgement or a
    /// matching service response from the connected peer.
    TlRequest { connection: ConnectionId, frame: Vec<u8>, completion: Completion, tx: oneshot::Sender<Result<Vec<u8>>> },
    /// Send a connected tool-key write using the current key. Switch the live
    /// channel to `new_key` immediately after transmission so it can authenticate
    /// the response.
    TlToolKeyWrite {
        connection: ConnectionId,
        frame: Vec<u8>,
        expected_apci: ApciCode,
        new_key: [u8; 16],
        tx: oneshot::Sender<Result<Vec<u8>>>,
    },
    /// Close the transport connection.
    TlClose { connection: ConnectionId, tx: oneshot::Sender<Result<()>> },
    /// Take connected frames to `dest` as sent although the interface
    /// confirmed them negatively, for as long as the bus is open: the
    /// device there acts on frames it does not acknowledge.
    #[cfg(feature = "download")]
    AcceptUnacknowledged { dest: IndividualAddress, tx: oneshot::Sender<()> },
    /// Send every later frame in `frames` through an RF Multi interface,
    /// or with `None` as a plain RF interface sends it.
    RfMultiFrames { frames: Option<frames::RfMultiFrames>, tx: oneshot::Sender<()> },
    /// Register or replace a device's Data Secure keyring entry.
    SetDeviceSecurity { ia: IndividualAddress, entry: SecurityEntry, tx: oneshot::Sender<()> },
    /// Move a device entry after serial-number IA assignment.
    MoveDeviceSecurity { previous: IndividualAddress, current: IndividualAddress, tx: oneshot::Sender<()> },
    /// Remove a device's Data Secure keyring entry.
    RemoveDeviceSecurity { ia: IndividualAddress, tx: oneshot::Sender<()> },
    /// Register or replace the Data Secure key for one group address.
    SetGroupKey { group: GroupAddress, key: [u8; 16], tx: oneshot::Sender<()> },
    /// Read the durable incoming floor for one managed device.
    DeviceSequenceFloor { serial: [u8; 6], tx: oneshot::Sender<u64> },
    /// Accept a device's frames from `next` on, below its durable floor.
    AcceptDeviceSequence { serial: [u8; 6], next: u64, tx: oneshot::Sender<()> },
    /// Send a local device management frame (`M_PropRead.req`,
    /// `M_PropWrite.req`, `M_FuncPropCommand.req`) to the interface itself
    /// and await its confirmation, which answers with the request's object
    /// type, instance and property. Only a connector with local device
    /// management takes it ([`ConnectorInfo::local`]).
    Local { frame: Vec<u8>, tx: oneshot::Sender<Result<Vec<u8>>> },
    /// Tear the bus connection down and end the task.
    Shutdown { tx: oneshot::Sender<Result<()>> },
}

/// Select the credentials for one transport connection or connectionless session.
///
/// The link retains its chosen entry for its entire lifetime, including
/// synchronization and freshness checks. A caller can try a candidate credential
/// without replacing the device's keyring entry.
#[derive(Clone)]
pub(crate) enum LinkCredential {
    /// Use the peer's keyring entry, or plaintext if there is no entry.
    Keyring,
    /// Always use plaintext.
    Plain,
    /// Use the supplied entry for this link.
    Entry(Box<SecurityEntry>),
}

/// First failure that stopped the bus task, if any.
///
/// The task shares it with every handle to its command queue. A request
/// the task never answers reads it, so that it can say what ended the task
/// instead of only that the task is gone. A task that was closed or
/// dropped leaves it empty.
#[derive(Clone, Default)]
pub(crate) struct StopCause(Arc<OnceLock<String>>);

impl StopCause {
    /// Record the terminal failure, retaining the first error.
    fn set(&self, cause: &str) {
        let _ = self.0.set(cause.to_owned());
    }
}

/// Command sender and shared terminal error for the bus task.
#[derive(Clone)]
pub(crate) struct Commands {
    queue: mpsc::Sender<BusCommand>,
    stopped: StopCause,
}

impl Commands {
    pub(crate) const fn new(queue: mpsc::Sender<BusCommand>, stopped: StopCause) -> Self {
        Self { queue, stopped }
    }

    /// Report the bus task's terminal error, or report that the worker is gone if it
    /// exited normally.
    fn unanswered(&self) -> Error {
        self.stopped.0.get().map_or(Error::WorkerGone, |cause| Error::Stopped(cause.clone()))
    }
}

#[cfg(test)]
impl Commands {
    /// Test command queue backed by a scripted peer with no recorded terminal error.
    pub(crate) fn scripted(capacity: usize) -> (Self, mpsc::Receiver<BusCommand>) {
        let (queue, commands) = mpsc::channel(capacity);
        (Self::new(queue, StopCause::default()), commands)
    }
}

/// Send the bus task a command built around a reply channel and wait for
/// its answer.
///
/// Pending and subsequent requests report [`Error::Stopped`] when the worker fails.
/// Closing or dropping the bus yields [`Error::WorkerGone`].
pub(crate) async fn request<T>(
    commands: &Commands,
    command: impl FnOnce(oneshot::Sender<T>) -> BusCommand,
) -> Result<T> {
    let (tx, rx) = oneshot::channel();
    if commands.queue.send(command(tx)).await.is_err() {
        return Err(commands.unanswered());
    }

    rx.await.map_err(|_| commands.unanswered())
}

/// State established while opening one transport connection or the
/// connectionless secure session.
pub(crate) struct TlOpenResult {
    /// The transport conversation; a connectionless session has its own
    /// identity, which no connected request accepts.
    pub connection: ConnectionId,
    /// Whether the open transport connection is protected by an
    /// authenticated management channel. This remains true when a recent
    /// synchronization is reused and no new sequence value is returned.
    pub secure_management: bool,
    /// Exact `SeqNrremote` from a verified `S-A_Sync_Res`. This is the
    /// device's next sending sequence number, not PID 59 readback and not the
    /// receiver-side `LastValidSeqNr` representation used by a live S-AL. A
    /// plain connection or one reusing a fresh sync has no new wire value.
    pub remote_next_sequence: Option<u64>,
}

/// Next step after setting up the transport connection's secure channel.
enum Securing {
    /// Connection setup is complete.
    Resolved,
    /// Wait for the peer's synchronization response before completing connection
    /// setup.
    Synchronize,
    /// Secure channel setup failed. Close the transport connection.
    Abort,
}

/// Which secured exchange a sync establishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncScope {
    /// The open transport connection: its channel is `tl_security`.
    Transport,
    /// The connectionless secure session: its channel is `connectionless`.
    Connectionless,
}

/// The connectionless secure session: point-to-point management on
/// `T_Data_Individual` (03/03/07 §5.5.5), protected like a connection's.
struct ConnectionlessSecurity {
    peer: IndividualAddress,
    /// Credential entry selected when the session opened.
    entry: SecurityEntry,
    channel: SecureChannel,
}

/// An S-A_Sync handshake awaiting its response.
struct SyncPending {
    peer: IndividualAddress,
    scope: SyncScope,
    /// The challenge we encrypted into the request; XORed against the
    /// response's challenge_xor_random to recover the device's Random.
    challenge: [u8; 6],
    retry_count: u8,
    /// A Tool-Key sync inside an open TL connection is itself connected
    /// traffic. FDSK bootstrap remains a serial-addressed system broadcast.
    connected: bool,
    transmission: Transmission,
    deadline: Option<Instant>,
    response: Option<Vec<u8>>,
}

/// Encoded bytes and their ACK deadline share a lifetime. Retries reuse the
/// original ciphertext, never another secure sequence reservation.
#[derive(Default)]
struct Transmission {
    frame: Option<Vec<u8>>,
    ack_deadline: Option<Instant>,
}

struct UnconnectedExchange {
    /// The request as it was sent, to know its confirmation by.
    request: Vec<u8>,
    matcher: ResponseMatcher,
    deadline: Instant,
    /// Whether the request used Data Secure. A secured request requires a response
    /// authenticated by the same connectionless session.
    secured: bool,
    /// The tool key a connectionless tool-key write installs once its
    /// response authenticates.
    tool_key_rotation: Option<[u8; 16]>,
    tx: oneshot::Sender<Result<Vec<u8>>>,
}

struct ConnectedExchange {
    transmission: Transmission,
    completion: Completion,
    response_deadline: Option<Instant>,
    response: Option<Vec<u8>>,
    tool_key_rotation: Option<[u8; 16]>,
    tx: oneshot::Sender<Result<Vec<u8>>>,
}

// ============================================================================
// Pending procedure state
// ============================================================================

enum Pending {
    Unconnected(UnconnectedExchange),
    ConnectionlessOpen {
        tx: oneshot::Sender<Result<TlOpenResult>>,
    },
    Scan {
        matcher: ResponseMatcher,
        deadline: Instant,
        collected: Vec<Vec<u8>>,
        answers: Option<mpsc::UnboundedSender<Vec<u8>>>,
        tx: oneshot::Sender<Result<Vec<Vec<u8>>>>,
    },
    TlOpen {
        dest: IndividualAddress,
        force_sync: bool,
        /// The entry the connection is opened under; `None` opens it plain.
        entry: Option<SecurityEntry>,
        tx: oneshot::Sender<Result<TlOpenResult>>,
    },
    TlRequest(ConnectedExchange),
    Local(LocalExchange),
}

/// A local device management request awaiting the interface's
/// confirmation.
struct LocalExchange {
    /// Expected cEMI confirmation code.
    confirmation: CemiMessageCode,
    /// Object type (2 octets), instance and property of the request, which
    /// its confirmation repeats (03/06/03 §4.1.7.3).
    addressing: [u8; 4],
    /// Original request, retained so a confirmed write can update the interface
    /// state.
    request: Vec<u8>,
    deadline: Instant,
    tx: oneshot::Sender<Result<Vec<u8>>>,
}

impl Pending {
    fn deadline(&self) -> Option<Instant> {
        match self {
            Pending::Unconnected(exchange) => Some(exchange.deadline),
            Pending::Scan { deadline, .. } => Some(*deadline),
            Pending::TlOpen { .. } | Pending::ConnectionlessOpen { .. } => None,
            Pending::TlRequest(exchange) => exchange.response_deadline,
            Pending::Local(exchange) => Some(exchange.deadline),
        }
    }

    fn fail(self, err: Error) {
        match self {
            Pending::Unconnected(exchange) => drop(exchange.tx.send(Err(err))),
            Pending::Scan { tx, .. } => drop(tx.send(Err(err))),
            Pending::TlOpen { tx, .. } | Pending::ConnectionlessOpen { tx } => drop(tx.send(Err(err))),
            Pending::TlRequest(exchange) => drop(exchange.tx.send(Err(err))),
            Pending::Local(exchange) => drop(exchange.tx.send(Err(err))),
        }
    }
}

// ============================================================================
// Bus task
// ============================================================================

pub(crate) struct BusTask<C: KnxConnector> {
    connector: C,
    info: ConnectorInfo,
    /// Current source address shared with bus handles. A confirmed local address
    /// write updates this value and `info.assigned_address`.
    address: SharedAddress,
    /// Interface address exposed to handles. On a direct device-management
    /// connection this is the device's own address.
    interface: SharedAddress,
    cmd_rx: mpsc::Receiver<BusCommand>,
    /// Terminal error shared with callers whose requests the task can no longer
    /// process.
    stopped: StopCause,
    group_tx: broadcast::Sender<GroupTelegram>,

    tl: BasicConnection,
    connection: Option<ConnectionId>,
    tl_conn_deadline: Option<Instant>,

    pending: Option<Pending>,

    /// Keyring + sequence-counter store for Data Secure.
    security: SecurityStore,
    /// Secure wrap/unwrap state of the open TL connection, if it was
    /// opened under a `Secure` entry.
    tl_security: Option<SecureChannel>,
    /// The entry that connection was opened under; set and cleared with
    /// `tl_security`.
    tl_entry: Option<SecurityEntry>,
    /// The connectionless secure session, if one is open.
    connectionless: Option<ConnectionlessSecurity>,
    /// The S-A_Sync in flight, for the transport connection or the
    /// connectionless session.
    tl_sync: Option<SyncPending>,
    /// Devices that act on connected frames even when the interface reports a
    /// negative confirmation.
    unacknowledged_accepted: Vec<IndividualAddress>,
    /// RF Multi transmit format for subsequent frames. Other interfaces leave this
    /// unset.
    rf_multi: Option<frames::RfMultiFrames>,
    /// Connections that are not ours to answer in.
    held: HeldConnections,
}

impl<C: KnxConnector> BusTask<C> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        connector: C,
        info: ConnectorInfo,
        address: SharedAddress,
        interface: SharedAddress,
        cmd_rx: mpsc::Receiver<BusCommand>,
        stopped: StopCause,
        group_tx: broadcast::Sender<GroupTelegram>,
        security: SecurityStore,
    ) -> Self {
        Self {
            connector,
            info,
            address,
            interface,
            cmd_rx,
            stopped,
            group_tx,
            tl: BasicConnection::new(),
            connection: None,
            tl_conn_deadline: None,
            pending: None,
            security,
            tl_security: None,
            tl_entry: None,
            connectionless: None,
            tl_sync: None,
            unacknowledged_accepted: Vec::new(),
            rf_multi: None,
            held: HeldConnections::default(),
        }
    }

    pub async fn run(mut self) -> Result<()> {
        loop {
            let deadline = self.next_deadline();

            let result = tokio::select! {
                // Commands are only taken while no procedure is in flight —
                // the mpsc channel buffers the rest, preserving order.
                cmd = self.cmd_rx.recv(), if self.pending.is_none() => {
                    match cmd {
                        Some(BusCommand::Shutdown { tx }) => {
                            let result = self.connector.close().await;
                            let _ = tx.send(result);

                            return Ok(());
                        }
                        Some(cmd) => self.handle_command(cmd).await,
                        // All API handles dropped: best-effort teardown.
                        None => {
                            let _ = self.connector.close().await;

                            return Ok(());
                        }
                    }
                }

                received = self.connector.recv_cemi() => {
                    match received {
                        Ok(cemi) => self.handle_frame(&cemi).await,
                        Err(err) => Err(err),
                    }
                }

                _ = tokio::time::sleep_until(deadline.unwrap_or_else(far_future)), if deadline.is_some() => {
                    self.handle_timeouts().await
                }
            };
            if let Err(error) = result {
                // Preserve the connector/store failure for the active caller.
                log::warn!("bus exchange failed: {error}");

                // The failure itself goes to the request it interrupted, and
                // there is only one of it. What the task ends with is its
                // wording, for the owner who closes the bus: with no request
                // in flight nobody else would ever learn why it stopped.
                let cause = error.to_string();

                if let Some(pending) = self.pending.take() {
                    pending.fail(error);
                }

                // The requests queued behind it, and every request made
                // from now on, are told the same by the wording: the cause
                // is left where an unanswered request looks for it, before
                // the queue is closed and emptied. Dropping a queued
                // command drops its reply channel, which is what its
                // caller wakes on.
                self.stopped.set(&cause);
                self.cmd_rx.close();

                while self.cmd_rx.try_recv().is_ok() {}

                let _ = self.connector.close().await;

                return Err(Error::Stopped(cause));
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        [
            self.transmission().and_then(|transmission| transmission.ack_deadline),
            self.tl_conn_deadline,
            self.tl_sync.as_ref().and_then(|sync| sync.deadline),
            self.pending.as_ref().and_then(|p| p.deadline()),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    // ========================================================================
    // Commands
    // ========================================================================

    async fn handle_command(&mut self, cmd: BusCommand) -> Result<()> {
        match cmd {
            BusCommand::SendOnly { mut frame, tx } => {
                // A frame to a secured group address gets wrapped here —
                // the one place that knows both the group key and our
                // assigned bus address (the CCM nonce covers the source).
                // Both group_write and group_read arrive on this path.
                let msg = KnxMessageBuffer::from_buffer(frame.as_slice());
                if let DestinationAddress::Group(ga) = msg.get_dest_addr()
                    && let Some(&key) = self.security.group_key(ga)
                {
                    // Reserve before wrapping or forwarding. A failed
                    // persistence operation prevents transmission.
                    let seq = match self.security.reserve_sending_sequence() {
                        Ok(sequence) => sequence,
                        Err(error) => {
                            let _ = tx.send(Err(error.into()));

                            return Ok(());
                        }
                    };

                    let src = u16::from_be_bytes(self.info.assigned_address.0);
                    frame = group_wrap(&key, seq, src, &frame);
                }

                let result = self.send_internal(&frame).await;
                let _ = tx.send(result);
            }

            BusCommand::SendFrame { frame, key, tx } => {
                if !tx.is_closed() {
                    let result = self.send_by_hand(frame, key).await;
                    let _ = tx.send(result);
                }
            }

            BusCommand::SecureBroadcast { frame, serial, key, tx } => {
                if !self.security.can_send_with(&serial, &key) {
                    let _ = tx.send(Err(Error::SecuritySyncRequired));

                    return Ok(());
                }

                // Reserve before wrapping or forwarding, just like connected
                // tool traffic. The shared client counter must survive a lost
                // link confirmation because the target may have accepted it.
                let result = match self.security.reserve_management_sequence() {
                    Ok(sequence) => {
                        let src = u16::from_be_bytes(self.info.assigned_address.0);
                        let frame = broadcast_wrap(&key, sequence, src, &frame);
                        self.send_internal(&frame).await
                    }
                    Err(error) => Err(error.into()),
                };

                let _ = tx.send(result);
            }

            BusCommand::Unconnected { frame, matcher, tx } => {
                self.start_unconnected_request(frame, matcher, None, tx).await;
            }

            BusCommand::Local { frame, tx } => self.start_local_request(frame, tx).await,

            BusCommand::UnconnectedToolKeyWrite { frame, expected_apci, new_key, tx } => {
                let dest = KnxMessageBuffer::from_buffer(frame.as_slice()).get_dest_addr();

                let Some(peer) = self
                    .connectionless
                    .as_ref()
                    .map(|session| session.peer)
                    .filter(|peer| dest == DestinationAddress::Individual(*peer))
                else {
                    let _ = tx.send(Err(Error::SecurityMissingKey));

                    return Ok(());
                };

                let matcher = ResponseMatcher { source: Some(peer), apci: Some(expected_apci) };
                self.start_unconnected_request(frame, matcher, Some(new_key), tx).await;

                // The request left under the old key before this point, and
                // no receive interleaves in this actor loop: the response is
                // the first frame the rotated channel sees.
                if matches!(self.pending, Some(Pending::Unconnected(_)))
                    && let Some(session) = self.connectionless.as_mut()
                {
                    session.channel.rotate_key(new_key);
                }
            }

            BusCommand::ConnectionlessOpen { dest, force_sync, under, tx } => {
                self.connectionless = None;
                let entry = self.link_entry(dest, under);
                let channel = entry.as_ref().map_or(Ok(None), |entry| self.security.make_channel(entry));

                match (channel, entry) {
                    (Ok(Some(channel)), Some(entry)) => {
                        let fresh = !force_sync && self.security.has_fresh_sync(&entry);
                        self.connectionless = Some(ConnectionlessSecurity { peer: dest, entry, channel });

                        if fresh {
                            log::debug!("reusing a recently synchronized secure credential");

                            let _ = tx.send(Ok(TlOpenResult {
                                connection: ConnectionId::allocate(),
                                secure_management: true,
                                remote_next_sequence: None,
                            }));
                        } else {
                            self.pending = Some(Pending::ConnectionlessOpen { tx });
                            self.start_secure_sync(dest, SyncScope::Connectionless).await?;
                        }
                    }
                    (Ok(_), _) => {
                        let _ = tx.send(Ok(TlOpenResult {
                            connection: ConnectionId::allocate(),
                            secure_management: false,
                            remote_next_sequence: None,
                        }));
                    }
                    (Err(error), _) => {
                        log::warn!("connectionless secure session not opened: {error}");

                        let _ = tx.send(Err(Error::SecurityMissingKey));
                    }
                }
            }

            BusCommand::ConnectionlessClose { tx } => {
                self.close_connectionless();

                let _ = tx.send(());
            }

            #[cfg(feature = "download")]
            BusCommand::AcceptUnacknowledged { dest, tx } => {
                if !self.unacknowledged_accepted.contains(&dest) {
                    self.unacknowledged_accepted.push(dest);
                }

                let _ = tx.send(());
            }

            BusCommand::RfMultiFrames { frames, tx } => {
                self.rf_multi = frames;

                let _ = tx.send(());
            }

            BusCommand::Scan { frame, matcher, window, answers, tx } => match self.send_internal(&frame).await {
                Ok(()) => {
                    let deadline = Instant::now() + window;
                    self.pending = Some(Pending::Scan { matcher, deadline, collected: Vec::new(), answers, tx });
                }
                Err(err) => drop(tx.send(Err(err))),
            },

            BusCommand::TlOpen { dest, force_sync, under, tx } => {
                // A device has one connection to us at most. A `T_Connect` does
                // not start the sequence numbers of an open one again.
                if self.tl.state != ConnectionState::Closed || self.held.has(dest) {
                    let _ = tx.send(Err(Error::ConnectionBusy));

                    return Ok(());
                }

                self.connection = Some(ConnectionId::allocate());
                let entry = self.link_entry(dest, under);
                self.pending = Some(Pending::TlOpen { dest, force_sync, entry, tx });

                let result = process_event(&mut self.tl, TlEvent::RequestConnect { dest }, TlStyle::Style3);
                self.execute_tl(result, None).await?;
            }

            #[cfg(feature = "download")]
            BusCommand::TlSecure { connection, force_sync, under, tx } => {
                if self.connection != Some(connection) || self.tl.state != ConnectionState::OpenIdle {
                    let _ = tx.send(Err(Error::TransportClosed));

                    return Ok(());
                }

                if self.tl_security.is_some() {
                    let _ =
                        tx.send(Ok(TlOpenResult { connection, secure_management: true, remote_next_sequence: None }));

                    return Ok(());
                }

                // From here on this is the open of a secured connection,
                // only later: the same pending state, the same outcomes.
                let dest = self.tl.remote_addr;
                let entry = self.link_entry(dest, under);
                self.pending = Some(Pending::TlOpen { dest, force_sync, entry, tx });

                let follow_up = match self.secure_pending_open() {
                    Securing::Resolved => None,
                    Securing::Synchronize => self.start_secure_sync(dest, SyncScope::Transport).await?,
                    Securing::Abort => self.disconnect_transition(),
                };

                if let Some(result) = follow_up {
                    self.execute_tl(result, None).await?;
                }
            }

            BusCommand::TlRequest { connection, frame, completion, tx } => {
                if self.connection != Some(connection) {
                    let _ = tx.send(Err(Error::TransportClosed));

                    return Ok(());
                }

                self.start_tl_request(frame, completion, None, tx).await?;
            }

            BusCommand::TlToolKeyWrite { connection, frame, expected_apci, new_key, tx } => {
                if self.connection != Some(connection) {
                    let _ = tx.send(Err(Error::TransportClosed));

                    return Ok(());
                }

                if self.tl_security.is_none() {
                    let _ = tx.send(Err(Error::SecurityMissingKey));

                    return Ok(());
                }

                self.start_tl_request(frame, Completion::Response(Some(expected_apci)), Some(new_key), tx).await?;
                // `start_tl_request` has completed the connector send before
                // returning. No receive can interleave in this actor loop, so
                // the channel is now ready for the new-key response.
                if matches!(self.pending, Some(Pending::TlRequest(_))) {
                    self.tl_security.as_mut().expect("secure channel checked above").rotate_key(new_key);
                }
            }

            BusCommand::SetDeviceSecurity { ia, entry, tx } => {
                self.security.set_device_security(ia, entry);
                let _ = tx.send(());
            }

            BusCommand::MoveDeviceSecurity { previous, current, tx } => {
                self.security.move_device_security(previous, current);
                let _ = tx.send(());
            }

            BusCommand::RemoveDeviceSecurity { ia, tx } => {
                self.security.remove_device_security(ia);
                let _ = tx.send(());
            }

            BusCommand::SetGroupKey { group, key, tx } => {
                self.security.set_group_key(group, key);
                let _ = tx.send(());
            }

            BusCommand::DeviceSequenceFloor { serial, tx } => {
                let _ = tx.send(self.security.device_sequence_floor(&serial));
            }

            BusCommand::AcceptDeviceSequence { serial, next, tx } => {
                self.security.accept_device_sequence(serial, next);
                let _ = tx.send(());
            }

            BusCommand::TlClose { connection, tx } => {
                if self.tl.state == ConnectionState::Closed {
                    let _ = tx.send(Ok(()));
                    return Ok(());
                }

                if self.connection != Some(connection) {
                    let _ = tx.send(Err(Error::TransportClosed));
                    return Ok(());
                }

                let dest = self.tl.remote_addr;
                // E26 resolves synchronously (A14/A15 emit ConfirmDisconnect
                // in the same action batch), so no Pending entry is needed.
                let result = process_event(&mut self.tl, TlEvent::RequestDisconnect { dest }, TlStyle::Style3);
                let mut confirmed = false;
                for action in result.actions.iter() {
                    if matches!(action, TlAction::ConfirmDisconnect { .. }) {
                        confirmed = true;
                    }
                }
                self.execute_tl(result, None).await?;
                self.clear_secure_state();
                let _ = tx.send(if confirmed { Ok(()) } else { Err(Error::TransportClosed) });
            }

            BusCommand::Shutdown { .. } => unreachable!("handled in run()"),
        }
        Ok(())
    }

    async fn start_tl_request(
        &mut self,
        mut frame: Vec<u8>,
        completion: Completion,
        tool_key_rotation: Option<[u8; 16]>,
        tx: oneshot::Sender<Result<Vec<u8>>>,
    ) -> Result<()> {
        if self.tl.state != ConnectionState::OpenIdle {
            let _ = tx.send(Err(Error::TransportClosed));

            return Ok(());
        }

        let dest = self.tl.remote_addr;
        frames::set_connected_seq(&mut frame, self.tl.seq_no_send);

        // Wrap once, here — SendData and every Retransmit then
        // send identical bytes.
        if let Some(channel) = &self.tl_security {
            log::trace!("securing connected frame: {frame:02X?}");

            // The same durable counter serves tool and group traffic.
            let sequence = match self.security.reserve_management_sequence() {
                Ok(sequence) => sequence,
                Err(error) => {
                    let _ = tx.send(Err(error.into()));

                    return Ok(());
                }
            };

            frame = self.wrap_managed(channel, sequence, frame);
        }

        self.pending = Some(Pending::TlRequest(ConnectedExchange {
            transmission: Transmission { frame: Some(frame), ack_deadline: None },
            response_deadline: None,
            response: None,
            completion,
            tool_key_rotation,
            tx,
        }));

        let result = process_event(&mut self.tl, TlEvent::RequestData { dest }, TlStyle::Style3);
        self.execute_tl(result, None).await?;

        Ok(())
    }

    /// Send one connectionless request. A request to the connectionless
    /// session's peer is wrapped under the session's key with a durably
    /// reserved sequence number, as connected tool traffic is.
    async fn start_unconnected_request(
        &mut self,
        mut frame: Vec<u8>,
        matcher: ResponseMatcher,
        tool_key_rotation: Option<[u8; 16]>,
        tx: oneshot::Sender<Result<Vec<u8>>>,
    ) {
        let dest = KnxMessageBuffer::from_buffer(frame.as_slice()).get_dest_addr();
        let secured =
            self.connectionless.as_ref().is_some_and(|session| dest == DestinationAddress::Individual(session.peer));

        if let Some(session) = self.connectionless.as_ref().filter(|_| secured) {
            if let Err(error) = management::validate_apdu_length(frame.len(), true) {
                let _ = tx.send(Err(error));

                return;
            }

            let sequence = match self.security.reserve_management_sequence() {
                Ok(sequence) => sequence,
                Err(error) => {
                    let _ = tx.send(Err(error.into()));

                    return;
                }
            };

            frame = self.wrap_managed(&session.channel, sequence, frame);
        }

        match self.send_internal(&frame).await {
            Ok(()) => {
                self.pending = Some(Pending::Unconnected(UnconnectedExchange {
                    request: frame,
                    matcher,
                    deadline: Instant::now() + RESPONSE_TIMEOUT,
                    secured,
                    tool_key_rotation,
                    tx,
                }));
            }
            Err(err) => drop(tx.send(Err(err))),
        }
    }

    /// Whether the bus is a connection to one device's own transport layer.
    fn is_direct(&self) -> bool {
        self.info.local.is_some_and(|local| local.direct.is_some())
    }

    /// Secure a management frame to the peer of `channel`.
    fn wrap_managed(&self, channel: &SecureChannel, sequence: u64, mut frame: Vec<u8>) -> Vec<u8> {
        if !self.is_direct() {
            return channel.wrap_at(sequence, u16::from_be_bytes(self.info.assigned_address.0), &frame);
        }

        let addressing = TakenAddressing::take(&mut frame);
        let mut secured = channel.wrap_at(sequence, 0, &frame);
        addressing.put_back(&mut secured);

        secured
    }

    /// Send a local device management request to the interface.
    async fn start_local_request(&mut self, frame: Vec<u8>, tx: oneshot::Sender<Result<Vec<u8>>>) {
        if self.info.local.is_none() {
            let _ = tx.send(Err(Error::Unsupported("the interface offers no local device management")));

            return;
        }

        let confirmation = frame.first().and_then(|&code| CemiMessageCode::from(code).to_confirmation());

        let (Some(confirmation), Some(addressing)) = (confirmation, frame.get(1..5)) else {
            let _ = tx.send(Err(Error::Unsupported("not a local device management request")));

            return;
        };

        let addressing = addressing.try_into().expect("four octets were taken");

        match self.connector.send_cemi(&frame).await {
            Ok(()) => {
                self.pending = Some(Pending::Local(LocalExchange {
                    confirmation,
                    addressing,
                    request: frame,
                    deadline: Instant::now() + LOCAL_RESPONSE_TIMEOUT,
                    tx,
                }));
            }
            Err(error) => drop(tx.send(Err(error))),
        }
    }

    /// Complete the pending local request with `cemi`, if it is the
    /// confirmation that answers it. Returns whether it was.
    fn complete_local(&mut self, cemi: &[u8]) -> bool {
        let Some(Pending::Local(exchange)) = &self.pending else {
            return false;
        };

        let code = cemi.first().map(|&code| CemiMessageCode::from(code));
        if code != Some(exchange.confirmation) || cemi.get(1..5) != Some(&exchange.addressing[..]) {
            return false;
        }

        let Some(Pending::Local(exchange)) = self.pending.take() else {
            unreachable!("the pending local request was just matched");
        };

        self.note_local_address_write(&exchange.request, cemi);

        let _ = exchange.tx.send(Ok(cemi.to_vec()));
        true
    }

    /// Follow a confirmed write of one half of the interface's individual
    /// address (device object PID 57 or 58): every frame after it is sent
    /// from the new address, and the handles report it.
    fn note_local_address_write(&mut self, request: &[u8], confirmation: &[u8]) {
        const SUBNET: u8 = 57;
        const DEVICE: u8 = 58;

        // M_PropWrite.req, device object (type 0) instance 1, then the
        // count nibble and start index, then the one octet written.
        let ([0xF6, 0x00, 0x00, 0x01, property, _, _, octet], Some(counted)) = (request, confirmation.get(5)) else {
            return;
        };

        // A refused write counts no element (03/06/03 §4.1.7.3.7).
        if counted >> 4 == 0 {
            return;
        }

        let mut address = self.interface.get().0;

        match *property {
            SUBNET => address[0] = *octet,
            DEVICE => address[1] = *octet,
            _ => return,
        }

        let address = IndividualAddress(address);
        self.interface.set(address);

        // A connection to the device itself sends from a stand-in that no
        // frame carries; only an interface in front of a bus sends from
        // its own address.
        if !self.is_direct() && address != self.info.assigned_address {
            log::info!("the interface now sends from {address} (was {})", self.info.assigned_address);
            self.info.assigned_address = address;
            self.address.set(address);
        }
    }

    /// End the connectionless secure session and any sync it started.
    fn close_connectionless(&mut self) {
        self.connectionless = None;

        if self.tl_sync.as_ref().is_some_and(|sync| sync.scope == SyncScope::Connectionless) {
            self.tl_sync = None;
        }
    }

    // ========================================================================
    // Incoming frames
    // ========================================================================

    async fn handle_frame(&mut self, cemi: &[u8]) -> Result<()> {
        let Some(&code) = cemi.first() else {
            return Ok(());
        };

        let msg_code = CemiMessageCode::from(code);

        if self.complete_local(cemi) {
            return Ok(());
        }

        if !matches!(msg_code, CemiMessageCode::LDataCon | CemiMessageCode::LDataInd) {
            log::trace!("Ignoring cEMI {}", msg_code);

            return Ok(());
        }

        // A malformed frame cannot be attributed to any pending request, so
        // it is dropped and that request runs into its own timeout.
        let Ok(internal) = frames::cemi_to_internal(cemi) else {
            log::debug!("Ignoring malformed cEMI {msg_code}: {cemi:02X?}");

            return Ok(());
        };

        if msg_code == CemiMessageCode::LDataCon {
            self.handle_confirmation(&internal).await
        } else {
            self.handle_indication(&internal).await
        }
    }

    /// L_Data.con: the interface's confirmation of a frame we sent.
    async fn handle_confirmation(&mut self, internal: &[u8]) -> Result<()> {
        let msg = KnxMessageBuffer::from_buffer(internal);
        let mut negative = (internal[offsets::MSG_CONTROL] & 0x01) != 0;

        // A device known to act on frames it does not acknowledge has its
        // connection's frames taken as sent. Only the transport
        // connection to it: whether it answers is then for the transport
        // layer's own timers to find out, as for any frame that was sent.
        if negative
            && matches!(msg.get_tpci(), Some(Tpci::Connect | Tpci::DataConnected(_)))
            && self.unacknowledged_accepted.contains(&self.tl.remote_addr)
            && msg.get_dest_addr() == DestinationAddress::Individual(self.tl.remote_addr)
        {
            negative = false;
        }

        // A confirmed T_Connect is the state machine's E19/E20 (the
        // N_Data_Individual.con for our T_CONNECT_REQ_PDU).
        if msg.get_tpci() == Some(Tpci::Connect)
            && matches!(self.pending, Some(Pending::TlOpen { .. }))
            && msg.get_dest_addr() == DestinationAddress::Individual(self.tl.remote_addr)
        {
            let result = process_event(&mut self.tl, TlEvent::ConnectConfirm { success: !negative }, TlStyle::Style3);

            return self.execute_tl(result, None).await;
        }

        // A negative confirmation of connected data means the bus never
        // carried the frame; the TL ACK timer would retransmit, but the
        // procedure has lost its timing guarantees — fail it now.
        if matches!(msg.get_tpci(), Some(Tpci::DataConnected(_))) {
            // Confirmations also arrive for older or foreign traffic. Only
            // the active transmission may end this exchange; the interface
            // stamps our source address and changes its confirmation bit.
            if negative
                && self.transmission().and_then(|transmission| transmission.frame.as_ref()).is_some_and(|frame| {
                    frame.len() == internal.len()
                        && frame.iter().zip(internal).enumerate().all(|(index, (sent, confirmed))| {
                            if (offsets::MSG_SOURCE_ADDR..offsets::MSG_SOURCE_ADDR + 2).contains(&index) {
                                *confirmed == self.info.assigned_address.0[index - offsets::MSG_SOURCE_ADDR]
                            } else if index == offsets::MSG_CONTROL {
                                sent & !0x01 == confirmed & !0x01
                            } else {
                                sent == confirmed
                            }
                        })
                })
            {
                return self.fail_connected_exchange(Error::NegativeConfirmation).await;
            }

            return Ok(());
        }

        // A broadcast scan is defined by its complete response window, not
        // by the local confirmation of the request. In particular,
        // NM_IndividualAddress_Read requires the client to wait for the
        // timeout and collect every response even when the request's
        // L_Data.con is negative. Ending the scan here races the device's
        // independent A_IndividualAddress_Response and makes a device in
        // programming mode appear absent.
        if negative && matches!(self.pending, Some(Pending::Scan { .. })) {
            return Ok(());
        }

        // A telegram that was sent just before may be confirmed only now, such
        // as a group write that nobody acknowledged.
        if negative
            && matches!(&self.pending, Some(Pending::Unconnected(exchange)) if confirms(internal, &exchange.request))
            && let Some(Pending::Unconnected(exchange)) = self.pending.take()
        {
            self.fail_unconnected(exchange, Error::NegativeConfirmation);
        }

        Ok(())
    }

    /// L_Data.ind: traffic from the bus.
    async fn handle_indication(&mut self, internal: &[u8]) -> Result<()> {
        // The management client and its group subscriptions use ordinary
        // addressing. Reserved/LTE formats cannot feed those handlers.
        if KnxMessageBuffer::from_buffer(internal).ctrl2_field().extended_frame_format() != 0 {
            return Ok(());
        }

        let msg = KnxMessageBuffer::from_buffer(internal);
        let source = msg.get_source_addr();

        match msg.get_dest_addr() {
            DestinationAddress::Group(ga) => {
                let is_secure = decode_apci_code(internal) == Some(ApciCode::SecureService);
                match (self.security.group_key(ga), is_secure) {
                    (Some(&key), true) => {
                        // Replay protection is per sender IA — the same
                        // slot a device keeps in its SIAT; the floor
                        // only moves once the MAC has verified.
                        let floor = self.security.sender_seq_floor(source);
                        match group_unwrap(&key, internal, floor) {
                            Ok((plain, new_floor)) => {
                                self.security.save_sender_seq(source, new_floor)?;
                                if let Some(mut telegram) = GroupTelegram::parse(&plain) {
                                    telegram.secured = true;
                                    // No receivers is fine — nobody subscribed (yet).
                                    let _ = self.group_tx.send(telegram);
                                }
                            }
                            Err(SecureError::Replay { received, expected }) => {
                                // A retransmission carries floor - 1 and
                                // lands here like any older number.
                                log::debug!(
                                    "dropping replayed secure group frame from {source} on {ga} \
                                     (seq {received}, expected >= {expected})"
                                );
                            }
                            Err(e) => {
                                log::warn!("dropping secure group frame from {source} on {ga}: {e}");
                            }
                        }
                    }
                    (Some(_), false) => {
                        // Plaintext on a secured group address is the
                        // downgrade path — devices with a secured group
                        // object drop it, and so do we.
                        log::warn!("dropping plaintext group telegram from {source} on secured {ga}");
                    }
                    (None, true) => {
                        log::debug!("dropping secure group telegram on {ga} (no group key)");
                    }
                    (None, false) => {
                        if let Some(telegram) = GroupTelegram::parse(internal) {
                            // No receivers is fine — nobody subscribed (yet).
                            let _ = self.group_tx.send(telegram);
                        }
                    }
                }

                Ok(())
            }

            DestinationAddress::Broadcast | DestinationAddress::SystemBroadcast
                if self.is_pending_sync_response(source, internal) =>
            {
                self.handle_sync_response(internal).await
            }

            DestinationAddress::Broadcast | DestinationAddress::SystemBroadcast => {
                self.feed_pending_response(internal, false);
                Ok(())
            }

            DestinationAddress::Individual(dest) if dest == self.info.assigned_address => {
                if let Some((_, control)) = connected_device(internal)
                    && self.held.received(source, control, TL_CONNECTION_TIMEOUT)
                {
                    return Ok(());
                }

                match msg.get_tpci() {
                    Some(Tpci::Disconnect) => {
                        let result =
                            process_event(&mut self.tl, TlEvent::ReceivedDisconnect { source }, TlStyle::Style3);
                        self.execute_tl(result, None).await
                    }
                    Some(Tpci::Ack(seq_no)) => {
                        let result =
                            process_event(&mut self.tl, TlEvent::ReceivedAck { source, seq_no }, TlStyle::Style3);
                        self.execute_tl(result, None).await?;
                        let response = self
                            .tl_sync
                            .as_mut()
                            .and_then(|sync| sync.transmission.frame.is_none().then(|| sync.response.take()).flatten());
                        if let Some(response) = response {
                            self.handle_sync_response(&response).await?;
                        }
                        Ok(())
                    }
                    Some(Tpci::Nack(seq_no)) => {
                        let result =
                            process_event(&mut self.tl, TlEvent::ReceivedNack { source, seq_no }, TlStyle::Style3);
                        self.execute_tl(result, None).await
                    }
                    Some(Tpci::DataConnected(seq_no)) => {
                        let is_sync_response = self.is_pending_sync_response(source, internal);
                        let result =
                            process_event(&mut self.tl, TlEvent::ReceivedData { source, seq_no }, TlStyle::Style3);
                        let sync_response_accepted = is_sync_response
                            && result.actions.iter().any(|action| matches!(action, TlAction::IndicateData { .. }));

                        // The TL still has to acknowledge and sequence a
                        // connected sync response, but S-A_Sync has its own
                        // authenticated payload format rather than S-A_Data.
                        self.execute_tl(result, (!is_sync_response).then_some(internal)).await?;

                        if sync_response_accepted { self.handle_sync_response(internal).await } else { Ok(()) }
                    }
                    Some(Tpci::DataIndividual) => {
                        // Standalone point-to-point sync uses RCl rather than
                        // the connected path handled above.
                        if self.is_pending_sync_response(source, internal) {
                            return self.handle_sync_response(internal).await;
                        }

                        if self.connectionless.as_ref().is_some_and(|session| session.peer == source) {
                            return self.handle_connectionless_secure(source, internal);
                        }

                        self.feed_pending_response(internal, false);

                        Ok(())
                    }
                    Some(Tpci::Connect) => {
                        // A client doesn't accept incoming transport
                        // connections; reject unless it belongs to our open
                        // connection's peer (then the state machine decides).
                        if self.tl.state != ConnectionState::Closed && source == self.tl.remote_addr {
                            let result =
                                process_event(&mut self.tl, TlEvent::ReceivedConnect { source }, TlStyle::Style3);
                            self.execute_tl(result, None).await
                        } else {
                            let reject =
                                frames::build_transport_frame(self.info.assigned_address, source, Tpci::Disconnect);
                            self.send_internal(&reject).await
                        }
                    }
                    _ => Ok(()),
                }
            }

            _ => Ok(()),
        }
    }

    /// Authenticate a connectionless frame from the session's peer before
    /// it may answer anything. As on a secure connection, plaintext from
    /// a secured peer would be a downgrade path and is dropped.
    fn handle_connectionless_secure(&mut self, source: IndividualAddress, frame: &[u8]) -> Result<()> {
        if decode_apci_code(frame) != Some(ApciCode::SecureService) {
            log::warn!("dropping plaintext frame from connectionless secure peer {source}");

            return Ok(());
        }

        let is_direct = self.is_direct();
        let session = self.connectionless.as_mut().expect("caller checked the session");

        match unwrap_managed(&mut session.channel, is_direct, frame) {
            Ok((plain, new_table_seq)) => {
                if let Some(serial) = session.channel.serial().copied() {
                    self.security.save_device_seq(&serial, new_table_seq)?;
                }

                self.feed_pending_response(&plain, true);
            }
            Err(SecureError::Replay { received, expected }) => {
                log::warn!("dropping replayed secure frame from {source} (seq {received}, expected >= {expected})");
            }
            // Without a connection there is nothing to tear down, and anyone
            // can put a frame with this source on the bus: a forgery must
            // not end the request, which waits for the authentic answer or
            // its timeout.
            Err(error) => log::warn!("dropping connectionless secure frame from {source}: {error}"),
        }

        Ok(())
    }

    /// Fail a connectionless request. One that rotated the session's key
    /// leaves the session's key unknown, so the session ends with it.
    fn fail_unconnected(&mut self, exchange: UnconnectedExchange, error: Error) {
        if exchange.tool_key_rotation.is_some() {
            self.close_connectionless();
        }

        let _ = exchange.tx.send(Err(error));
    }

    fn is_pending_sync_response(&self, source: IndividualAddress, frame: &[u8]) -> bool {
        self.tl_sync.as_ref().is_some_and(|sync| {
            sync.peer == source && (sync.scope == SyncScope::Connectionless || self.tl.state != ConnectionState::Closed)
        }) && decode_apci_code(frame) == Some(ApciCode::SecureService)
            && frame
                .get(secure::SCF)
                .and_then(|byte| SecurityControlField::parse(*byte).ok())
                .is_some_and(|scf| scf.service == SecureServiceType::SyncResponse)
    }

    /// Connectionless traffic cannot prove a connected exchange completed.
    /// `authenticated` tells whether `internal` is the plaintext of a frame
    /// that verified under the connectionless session; only such a frame
    /// answers a secured request.
    fn feed_pending_response(&mut self, internal: &[u8], authenticated: bool) {
        match self.pending.take() {
            Some(Pending::Unconnected(exchange)) => {
                if exchange.matcher.matches(internal) && exchange.secured == authenticated {
                    self.complete_unconnected(exchange, internal);
                } else {
                    log::debug!("Skipping non-matching frame during unconnected request");
                    self.pending = Some(Pending::Unconnected(exchange));
                }
            }
            Some(Pending::Scan { matcher, deadline, mut collected, answers, tx }) => {
                if matcher.matches(internal) && !repeats_collected(&collected, internal) {
                    if let Some(answers) = &answers {
                        // Whoever does not listen any more has them at the end.
                        let _ = answers.send(internal.to_vec());
                    }
                    collected.push(internal.to_vec());
                }

                self.pending = Some(Pending::Scan { matcher, deadline, collected, answers, tx });
            }
            other => self.pending = other,
        }
    }

    /// Resolve a connectionless request with its answer. A tool-key write
    /// commits the new key only once its authenticated answer confirms
    /// this exact write, as on a connection.
    fn complete_unconnected(&mut self, exchange: UnconnectedExchange, response: &[u8]) {
        let result = match (exchange.tool_key_rotation, exchange.matcher.source) {
            (Some(new_key), Some(peer)) => {
                ExtendedProperty::new(u16::from(InterfaceObjectType::Security), 1, pid::security::TOOL_KEY, 1, 1)
                    .and_then(|property| property.write_response(response))
                    .map(|()| {
                        // The session goes on under the new key, and so
                        // does what the keyring knows of the device.
                        let mut serial = None;

                        if let Some(session) = self.connectionless.as_mut().filter(|session| session.peer == peer) {
                            session.entry.install_tool_key(new_key);
                            serial = session.entry.serial();
                        }

                        self.security.commit_tool_key(peer, serial, new_key);
                        response.to_vec()
                    })
            }
            _ => Ok(response.to_vec()),
        };

        if result.is_err() && exchange.tool_key_rotation.is_some() {
            self.close_connectionless();
        }

        let _ = exchange.tx.send(result);
    }

    /// Only TL-delivered data, authenticated and persisted when required,
    /// reaches this completion boundary. In particular, a matching plaintext
    /// broadcast must never commit a replacement Tool Key.
    fn complete_connected_response(&mut self, internal: &[u8]) {
        if let Some(Pending::TlRequest(exchange)) = &mut self.pending
            && exchange.completion.matches(self.tl.remote_addr, internal)
        {
            exchange.response.get_or_insert_with(|| internal.to_vec());
            self.complete_acknowledged_exchange();
        }
    }

    fn complete_acknowledged_exchange(&mut self) {
        if let Some(Pending::TlRequest(exchange)) = &self.pending
            && exchange.transmission.frame.is_none()
            && (matches!(exchange.completion, Completion::Acknowledgement | Completion::Restart)
                || exchange.response.is_some())
            && let Some(Pending::TlRequest(exchange)) = self.pending.take()
        {
            let response = exchange.response.unwrap_or_default();

            let result = if let Some(new_key) = exchange.tool_key_rotation {
                // A new-key authenticated packet still has to confirm this
                // exact write before it can replace the registered credential.
                ExtendedProperty::new(u16::from(InterfaceObjectType::Security), 1, pid::security::TOOL_KEY, 1, 1)
                    .and_then(|property| property.write_response(&response))
                    .map(|()| {
                        // The connection goes on under the new key, and so
                        // does what the keyring knows of the device.
                        let mut serial = None;

                        if let Some(entry) = self.tl_entry.as_mut() {
                            entry.install_tool_key(new_key);
                            serial = entry.serial();
                        }

                        self.security.commit_tool_key(self.tl.remote_addr, serial, new_key);

                        response
                    })
            } else {
                Ok(response)
            };

            let _ = exchange.tx.send(result);
        }
    }

    fn transmission(&self) -> Option<&Transmission> {
        if let Some(sync) = self.tl_sync.as_ref().filter(|sync| sync.scope == SyncScope::Transport) {
            Some(&sync.transmission)
        } else if let Some(Pending::TlRequest(exchange)) = &self.pending {
            Some(&exchange.transmission)
        } else {
            None
        }
    }

    fn transmission_mut(&mut self) -> Option<&mut Transmission> {
        if let Some(sync) = self.tl_sync.as_mut().filter(|sync| sync.scope == SyncScope::Transport) {
            Some(&mut sync.transmission)
        } else if let Some(Pending::TlRequest(exchange)) = &mut self.pending {
            Some(&mut exchange.transmission)
        } else {
            None
        }
    }

    // ========================================================================
    // TL action execution
    // ========================================================================

    /// Execute the actions of one state-machine step, then apply the
    /// deferred state transition. `data_frame` carries the received frame
    /// for `IndicateData`.
    async fn execute_tl(
        &mut self,
        mut result: zweidraehte_proto::transport::ProcessResult,
        mut data_frame: Option<&[u8]>,
    ) -> Result<()> {
        let us = self.info.assigned_address;
        loop {
            // Set when an action decides the connection must go down (secure
            // unwrap failure); the disconnect is fed to the state machine only
            // after this batch's deferred state transition has been applied.
            let mut abort_connection = false;
            // `ConfirmConnect` is emitted before the state machine's deferred
            // CONNECTING -> OPEN_IDLE transition is applied. A connected sync
            // request is only valid after that transition.
            let mut start_sync_after_transition = false;

            for action in result.actions.iter() {
                match action {
                    TlAction::SendConnect { dest } => {
                        let frame = frames::build_transport_frame(us, dest, Tpci::Connect);
                        self.send_internal(&frame).await?;
                    }
                    TlAction::SendDisconnect { dest } => {
                        let frame = frames::build_transport_frame(us, dest, Tpci::Disconnect);
                        self.send_internal(&frame).await?;
                    }
                    TlAction::SendAck { dest, seq_no } => {
                        let frame = frames::build_transport_frame(us, dest, Tpci::Ack(seq_no));
                        self.send_internal(&frame).await?;
                    }
                    TlAction::SendNack { dest, seq_no } => {
                        let frame = frames::build_transport_frame(us, dest, Tpci::Nack(seq_no));
                        self.send_internal(&frame).await?;
                    }
                    TlAction::SendData { .. } | TlAction::Retransmit { .. } => {
                        if let Some(frame) = self.transmission().and_then(|transmission| transmission.frame.clone()) {
                            self.send_internal(&frame).await?;
                        } else {
                            log::warn!("TL wants to (re)send but no pending frame is stored");
                        }
                    }
                    TlAction::StorePendingMessage => {
                        // The driver stored the stamped frame when the request
                        // was accepted; nothing to do here.
                    }
                    TlAction::ClearPendingMessage => {
                        if let Some(transmission) = self.transmission_mut() {
                            transmission.frame = None;
                        }
                    }
                    TlAction::StartAckTimer => {
                        if let Some(transmission) = self.transmission_mut() {
                            transmission.ack_deadline = Some(Instant::now() + TL_ACK_TIMEOUT);
                        }
                    }
                    TlAction::StopAckTimer => {
                        if let Some(transmission) = self.transmission_mut() {
                            transmission.ack_deadline = None;
                        }
                    }
                    TlAction::StartConnTimer => {
                        self.tl_conn_deadline = Some(Instant::now() + TL_CONNECTION_TIMEOUT);
                    }
                    TlAction::StopConnTimer => {
                        self.tl_conn_deadline = None;
                    }

                    TlAction::ConfirmConnect { success, .. } => {
                        if !success {
                            if let Some(Pending::TlOpen { dest, tx, .. }) = self.pending.take() {
                                let _ = tx.send(Err(Error::TransportConnectFailed(dest)));
                            }
                        } else {
                            match self.secure_pending_open() {
                                Securing::Resolved => {}
                                Securing::Synchronize => start_sync_after_transition = true,
                                Securing::Abort => abort_connection = true,
                            }
                        }
                    }
                    TlAction::ConfirmData { success, .. } => {
                        if self.tl_sync.as_ref().is_some_and(|sync| sync.connected) {
                            if success {
                                // Start the application response timer only after
                                // the peer acknowledged this connected sync PDU.
                                self.tl_sync.as_mut().expect("sync checked above").deadline =
                                    Some(Instant::now() + SYNC_ATTEMPT_TIMEOUT);
                            } else {
                                self.fail_secure_sync(Error::NegativeConfirmation);
                                abort_connection = true;
                            }

                            continue;
                        }

                        if !success {
                            if let Some(pending) = self.pending.take() {
                                pending.fail(Error::NegativeConfirmation);
                            }
                            abort_connection = true;
                        } else if let Some(Pending::TlRequest(exchange)) = &mut self.pending {
                            exchange.response_deadline = Some(Instant::now() + RESPONSE_TIMEOUT);
                            self.complete_acknowledged_exchange();
                        }
                    }
                    TlAction::ConfirmDisconnect { .. } => {
                        // Resolved synchronously by the TlClose command handler.
                    }
                    TlAction::IndicateConnected { source } => {
                        log::debug!("TL connection indication from {} (client role: unexpected)", source);
                    }
                    TlAction::IndicateDisconnected { .. } => {
                        self.clear_secure_state();
                        match self.pending.take() {
                            Some(Pending::TlOpen { dest, tx, .. }) => {
                                drop(tx.send(Err(Error::TransportConnectFailed(dest))))
                            }
                            Some(Pending::TlRequest(exchange)) => drop(exchange.tx.send(Err(Error::TransportClosed))),
                            other => self.pending = other,
                        }
                    }
                    TlAction::IndicateData { .. } => {
                        if let Some(frame) = data_frame {
                            let is_direct = self.is_direct();

                            if let Some(sec) = self.tl_security.as_mut() {
                                match decode_apci_code(frame) {
                                    Some(ApciCode::SecureService) => {
                                        log::trace!(
                                            "received secure connected frame ({} bytes): {:02X?}",
                                            frame.len(),
                                            frame
                                        );

                                        match unwrap_managed(sec, is_direct, frame) {
                                            Ok((plain, new_table_seq)) => {
                                                log::trace!("unwrapped secure connected frame: {plain:02X?}");

                                                if let Some(serial) = sec.serial().copied() {
                                                    self.security.save_device_seq(&serial, new_table_seq)?;
                                                }

                                                self.complete_connected_response(&plain);
                                            }
                                            Err(SecureError::Replay { received, expected }) => {
                                                log::warn!(
                                                    "dropping replayed secure frame (seq {received}, expected >= {expected})"
                                                );
                                            }
                                            Err(e) => {
                                                log::warn!("secure unwrap failed: {e} — closing connection");

                                                if let Some(pending) = self.pending.take() {
                                                    pending.fail(Error::SecurityMacMismatch);
                                                }

                                                // Deferred: we're mid-action-batch, the
                                                // disconnect runs after apply_state.
                                                abort_connection = true;
                                            }
                                        }
                                    }
                                    _ => {
                                        // A device in secure mode never answers
                                        // tool traffic plain; accepting this would
                                        // be a downgrade path.
                                        log::warn!("dropping plaintext frame on secure connection");
                                    }
                                }
                            } else {
                                self.complete_connected_response(frame);
                            }
                        }
                    }
                    TlAction::QueueEvent { .. } | TlAction::DeliverQueuedData { .. } => {
                        // Only reachable with overlapping requests, which the
                        // one-pending-procedure rule prevents.
                        log::warn!("TL queue action with serialized procedures — dropped");
                    }
                }
            }

            result.apply_state(&mut self.tl);

            if self.tl.state == ConnectionState::Closed {
                self.connection = None;
            }

            let follow_up = if abort_connection {
                self.disconnect_transition()
            } else if start_sync_after_transition {
                let peer = self.tl.remote_addr;
                self.start_secure_sync(peer, SyncScope::Transport).await?
            } else {
                None
            };

            let Some(next) = follow_up else { return Ok(()) };

            result = next;
            data_frame = None;
        }
    }

    /// Feed E26 only after the preceding action batch applies its transition.
    fn disconnect_transition(&mut self) -> Option<zweidraehte_proto::transport::ProcessResult> {
        self.clear_secure_state();
        if self.tl.state == ConnectionState::Closed {
            None
        } else {
            let dest = self.tl.remote_addr;
            Some(process_event(&mut self.tl, TlEvent::RequestDisconnect { dest }, TlStyle::Style3))
        }
    }

    async fn close_tl_connection(&mut self) -> Result<()> {
        if let Some(result) = self.disconnect_transition() {
            self.execute_tl(result, None).await?;
        }
        Ok(())
    }

    async fn fail_connected_exchange(&mut self, error: Error) -> Result<()> {
        let pending = self.pending.take();
        let close = self.close_tl_connection().await;
        if let Some(pending) = pending {
            pending.fail(error);
        }
        close
    }

    /// Forget the transport connection's security; the connectionless
    /// session is independent of it.
    fn clear_secure_state(&mut self) {
        self.tl_security = None;
        self.tl_entry = None;

        if self.tl_sync.as_ref().is_some_and(|sync| sync.scope == SyncScope::Transport) {
            self.tl_sync = None;
        }
    }

    /// Initialize the secure channel for a pending transport connection. Complete
    /// the open immediately when no further synchronization is required.
    ///
    /// A secure management connection is not exposed until both peers have
    /// established their sequence state. Only an immediately preceding
    /// sync of this exact credential may suppress another wire exchange.
    fn secure_pending_open(&mut self) -> Securing {
        let Some(Pending::TlOpen { force_sync, entry, .. }) = &self.pending else {
            return Securing::Resolved;
        };

        let force_sync = *force_sync;
        let entry = entry.clone();
        let connection = self.connection.expect("open attempt has an identity");
        let resolve = |pending: &mut Option<Pending>, result: Result<bool>| {
            if let Some(Pending::TlOpen { tx, .. }) = pending.take() {
                let _ = tx.send(result.map(|secure_management| TlOpenResult {
                    connection,
                    secure_management,
                    remote_next_sequence: None,
                }));
            }
        };

        match entry.as_ref().map_or(Ok(None), |entry| self.security.make_channel(entry)) {
            Ok(Some(channel)) => {
                let entry = entry.expect("a channel is made from an entry");
                let reuse_recent_sync = !force_sync && self.security.has_fresh_sync(&entry);

                self.tl_security = Some(channel);
                self.tl_entry = Some(entry);

                if reuse_recent_sync {
                    log::debug!("reusing a recently synchronized secure credential");
                    resolve(&mut self.pending, Ok(true));

                    Securing::Resolved
                } else {
                    Securing::Synchronize
                }
            }
            Ok(None) => {
                resolve(&mut self.pending, Ok(false));
                Securing::Resolved
            }
            Err(error) => {
                if !matches!(error, SecureError::MissingKey) {
                    log::error!("secure channel setup failed: {error}");
                }

                resolve(&mut self.pending, Err(Error::SecurityMissingKey));

                Securing::Abort
            }
        }
    }

    /// The channel a sync of `scope` establishes.
    fn sync_channel(&mut self, scope: SyncScope) -> Option<&mut SecureChannel> {
        match scope {
            SyncScope::Transport => self.tl_security.as_mut(),
            SyncScope::Connectionless => self.connectionless.as_mut().map(|session| &mut session.channel),
        }
    }

    /// Resolve the open a sync of `scope` was started for.
    fn resolve_sync_open(&mut self, scope: SyncScope, result: Result<Option<u64>>) {
        let connection = match (scope, self.pending.take()) {
            (SyncScope::Transport, Some(Pending::TlOpen { tx, .. })) => {
                (tx, self.connection.expect("open attempt has an identity"))
            }
            (SyncScope::Connectionless, Some(Pending::ConnectionlessOpen { tx })) => (tx, ConnectionId::allocate()),
            (_, other) => {
                self.pending = other;

                return;
            }
        };

        let (tx, connection) = connection;
        let _ = tx.send(result.map(|remote_next_sequence| TlOpenResult {
            connection,
            secure_management: true,
            remote_next_sequence,
        }));
    }

    /// Close the connection or session whose synchronization failed.
    async fn abandon_sync_scope(&mut self, scope: SyncScope) -> Result<()> {
        match scope {
            SyncScope::Transport => self.close_tl_connection().await,
            SyncScope::Connectionless => {
                self.close_connectionless();
                Ok(())
            }
        }
    }

    // ========================================================================
    // Data Secure sync handshake
    // ========================================================================

    /// Send an S-A_Sync_Req before exposing a secure connection or
    /// connectionless session to `peer`.
    async fn start_secure_sync(
        &mut self,
        peer: IndividualAddress,
        scope: SyncScope,
    ) -> Result<Option<zweidraehte_proto::transport::ProcessResult>> {
        let mut challenge = [0u8; 6];
        getrandom::fill(&mut challenge).expect("OS CSPRNG is available");

        let connected = scope == SyncScope::Transport && !self.is_factory_access(scope);
        self.tl_sync = Some(SyncPending {
            peer,
            scope,
            challenge,
            retry_count: 0,
            connected,
            transmission: Transmission::default(),
            deadline: None,
            response: None,
        });
        self.send_secure_sync_attempt().await
    }

    /// Application Layer §5.3.2 requires point-to-point sync to use the
    /// existing connection's communication mode: connected inside a
    /// transport connection, `T_Data_Individual` for a connectionless
    /// session (DM_SecureSync_RCl). Only initial FDSK access remains a
    /// serial-addressed system broadcast in either case. A connection to the
    /// device itself carries no broadcast, and there is only that one device
    /// to select, so the FDSK is used point-to-point there.
    fn is_factory_access(&self, scope: SyncScope) -> bool {
        !self.is_direct() && self.sync_entry(scope).is_some_and(SecurityEntry::is_factory_access)
    }

    /// The entry the link of `scope` was opened under.
    fn sync_entry(&self, scope: SyncScope) -> Option<&SecurityEntry> {
        match scope {
            SyncScope::Transport => self.tl_entry.as_ref(),
            SyncScope::Connectionless => self.connectionless.as_ref().map(|session| &session.entry),
        }
    }

    /// The entry a link to `dest` opens under; `None` opens it plain.
    fn link_entry(&self, dest: IndividualAddress, under: LinkCredential) -> Option<SecurityEntry> {
        match under {
            LinkCredential::Keyring => self.security.entry(dest).cloned(),
            LinkCredential::Plain => None,
            LinkCredential::Entry(entry) => Some(*entry),
        }
    }

    async fn send_secure_sync_attempt(&mut self) -> Result<Option<zweidraehte_proto::transport::ProcessResult>> {
        let sync = self.tl_sync.as_ref().expect("sync state exists before sending");
        let frame = self.build_secure_sync_frame(sync);

        if sync.connected {
            let sync = self.tl_sync.as_mut().expect("sync state exists before sending");
            sync.transmission = Transmission { frame: Some(frame), ack_deadline: None };
            sync.deadline = None;

            let dest = self.tl.remote_addr;
            let result = process_event(&mut self.tl, TlEvent::RequestData { dest }, TlStyle::Style3);

            Ok(Some(result))
        } else {
            self.tl_sync.as_mut().expect("sync state exists before sending").deadline =
                Some(Instant::now() + SYNC_ATTEMPT_TIMEOUT);
            self.send_internal(&frame).await?;

            Ok(None)
        }
    }

    /// Initial FDSK access is selected by serial number on system broadcast;
    /// an installed Tool Key uses the ordinary point-to-point form. Both
    /// forms establish the same per-peer sequence state for the open
    /// transport connection or connectionless session.
    fn build_secure_sync_frame(&self, sync: &SyncPending) -> Vec<u8> {
        let (remote, challenge) = (sync.peer, &sync.challenge);
        let sec = match sync.scope {
            SyncScope::Transport => self.tl_security.as_ref(),
            SyncScope::Connectionless => self.connectionless.as_ref().map(|session| &session.channel),
        }
        .expect("secure channel is set before the sync starts");
        let sequence = seq_to_bytes(self.security.client_sequence());
        let factory_serial = self
            .sync_entry(sync.scope)
            .filter(|_| self.is_factory_access(sync.scope))
            .and_then(|entry| entry.serial().map(|serial| (serial, entry.serial_sync())));

        match factory_serial {
            Some((serial, serial_sync)) => {
                log::debug!("starting serial-addressed broadcast S-A_Sync for FDSK access ({serial_sync:?})");
                frames::build_serial_sync_req_frame(
                    self.info.assigned_address,
                    &serial,
                    sec.key(),
                    &sequence,
                    challenge,
                    serial_sync,
                )
            }
            None => {
                let tpci = match sync.scope {
                    SyncScope::Transport => Tpci::DataConnected(self.tl.seq_no_send),
                    SyncScope::Connectionless => Tpci::DataIndividual,
                };

                let serial = sec.serial().copied().unwrap_or([0; 6]);

                log::debug!("starting serial-qualified point-to-point S-A_Sync");
                let build = |source, dest, tpci| {
                    frames::build_sync_req_frame(source, dest, tpci, &serial, sec.key(), &sequence, challenge)
                };

                if !self.is_direct() {
                    return build(self.info.assigned_address, remote, tpci);
                }

                // Secured without addressing, which the transport layer
                // then needs all the same.
                let nowhere = IndividualAddress([0, 0]);
                let mut frame = build(nowhere, nowhere, Tpci::DataIndividual);
                let mut message = KnxMessageBuffer::from_buffer(frame.as_mut_slice());
                message.set_dest_addr(DestinationAddress::Individual(remote));
                message.set_tpci(tpci);

                frame
            }
        }
    }

    fn fail_secure_sync(&mut self, error: Error) {
        self.tl_sync = None;
        match self.pending.take() {
            Some(Pending::TlOpen { tx, .. }) => drop(tx.send(Err(error))),
            other => self.pending = other,
        }
    }

    /// Verify the `S-A_Sync_Res`, adopt both counters, and resolve the pending
    /// open or explicit synchronization.
    ///
    /// `seq_nr_remote` is deliberately kept in two forms. The channel and
    /// durable store retain a forward-only next-acceptable floor. The caller
    /// receives the exact authenticated wire value for project-image generation,
    /// even though 03/03/07 describes a live S-AL's receiver state as
    /// `SeqNrremote - 1`.
    async fn handle_sync_response(&mut self, frame: &[u8]) -> Result<()> {
        if let Some(sync) = &mut self.tl_sync
            && sync.transmission.frame.is_some()
        {
            // Keep the request bytes and ACK timer until transport completes,
            // even when the application response wins the receive race.
            sync.response.get_or_insert_with(|| frame.to_vec());

            return Ok(());
        }

        let Some(sync) = self.tl_sync.take() else {
            return Ok(());
        };

        let scope = sync.scope;

        let key = match self.sync_channel(scope) {
            Some(sec) => *sec.key(),
            None => return Ok(()),
        };

        let mut frame = frame.to_vec();
        if self.is_direct() {
            TakenAddressing::take(&mut frame);
        }

        let verified = SyncResRef::parse(&frame).ok().and_then(|res| {
            // Random = our challenge XOR the response's
            // challenge_xor_random; it is the CCM nonce of the response
            // (03/03/07 §5.3.2).
            let cxr = res.challenge_xor_random();
            let mut random = [0u8; 6];

            for i in 0..6 {
                random[i] = sync.challenge[i] ^ cxr[i];
            }

            let mut payload = res.payload_enc();
            ccm::verify_and_decrypt_sync_res(
                &key,
                &random,
                res.src(),
                res.dst(),
                res.ctrl2_field().ccm_at(),
                res.tpci_apci(),
                res.scf_byte(),
                &mut payload,
                &res.mac(),
            )
            .ok()
            .map(|()| payload)
        });

        let Some(payload) = verified else {
            log::warn!("S-A_Sync_Res verification failed — wrong key or malformed frame");
            self.resolve_sync_open(scope, Err(Error::SecurityMacMismatch));

            return self.abandon_sync_scope(scope).await;
        };

        let seq_nr_remote = seq_from_bytes(&payload[0..6].try_into().expect("6-byte slice"));
        let seq_nr_local = seq_from_bytes(&payload[6..12].try_into().expect("6-byte slice"));

        let (serial, adopted) = {
            let sec = self.sync_channel(scope).expect("checked above");
            (sec.serial().copied(), sec.apply_remote_sync(seq_nr_remote))
        };
        let client_seq = self.security.advance_client_sequence(seq_nr_local)?;

        let table_seq = match (adopted, serial) {
            (Ok(table_seq), _) => table_seq,
            // The response is authentic, as it answers this sync's challenge,
            // but every later frame of the device would be dropped. The open
            // fails here with the reason, rather than its first request with a
            // timeout.
            (Err(SecureError::Replay { received: reported, expected }), Some(serial)) => {
                log::warn!("the device continues at sequence number {reported}, below the expected {expected}");
                self.security.forget_sync(&serial);
                self.resolve_sync_open(scope, Err(Error::SecuritySequenceBehind { serial, reported, expected }));

                return self.abandon_sync_scope(scope).await;
            }
            // A channel without a serial number starts at the lowest number
            // with every sync, so nothing is behind it.
            (Err(error), _) => {
                log::error!("a new secure channel refused its first sequence number: {error}");
                self.resolve_sync_open(scope, Err(Error::Parse("S-A_Sync_Res sequence number")));

                return self.abandon_sync_scope(scope).await;
            }
        };

        if let Some(serial) = serial {
            self.security.save_device_seq(&serial, table_seq)?;
        }

        if let Some(entry) = self.sync_entry(scope).cloned() {
            self.security.mark_synchronized(&entry);
        }

        log::debug!("secure sync complete: client_seq={client_seq}, device_seq={table_seq}");
        self.resolve_sync_open(scope, Ok(Some(seq_nr_remote)));

        Ok(())
    }

    // ========================================================================
    // Timeouts
    // ========================================================================

    async fn handle_timeouts(&mut self) -> Result<()> {
        let now = Instant::now();

        if let Some(deadline) = self.transmission().and_then(|transmission| transmission.ack_deadline)
            && now >= deadline
        {
            self.transmission_mut().expect("active ACK timer").ack_deadline = None;

            if self.tl_sync.is_none()
                && let Some(Pending::TlRequest(exchange)) = &self.pending
                && exchange.completion == Completion::Restart
            {
                // The device restarted without acknowledging: the restart
                // is done, not repeated. The connection is closed from
                // this side, with the T_Disconnect the device no longer
                // sends.
                let Some(Pending::TlRequest(exchange)) = self.pending.take() else {
                    unreachable!("the pending restart was matched above")
                };

                let _ = exchange.tx.send(Ok(Vec::new()));
                let dest = self.tl.remote_addr;
                let result = process_event(&mut self.tl, TlEvent::RequestDisconnect { dest }, TlStyle::Style3);
                self.execute_tl(result, None).await?;
                self.clear_secure_state();
            } else {
                let result = process_event(&mut self.tl, TlEvent::AckTimeout, TlStyle::Style3);
                self.execute_tl(result, None).await?;
            }
        }

        if let Some(deadline) = self.tl_conn_deadline
            && now >= deadline
        {
            self.tl_conn_deadline = None;

            let result = process_event(&mut self.tl, TlEvent::ConnectionTimeout, TlStyle::Style3);
            self.execute_tl(result, None).await?;
        }

        if let Some(deadline) = self.tl_sync.as_ref().and_then(|sync| sync.deadline)
            && now >= deadline
            && let Some(mut sync) = self.tl_sync.take()
        {
            sync.deadline = None;
            let scope = sync.scope;
            let can_retry = sync.retry_count == 0
                && (scope == SyncScope::Connectionless || self.tl.state != ConnectionState::Closed);

            if can_retry {
                // One retry with a fresh challenge — the first attempt
                // may have fallen into the device's 1 s sync-response
                // rate-limit window.
                sync.retry_count = 1;
                getrandom::fill(&mut sync.challenge).expect("OS CSPRNG is available");
                self.tl_sync = Some(sync);

                if let Some(result) = self.send_secure_sync_attempt().await? {
                    self.execute_tl(result, None).await?;
                }
            } else {
                log::warn!("S-A_Sync handshake timed out");
                self.resolve_sync_open(scope, Err(Error::SecuritySyncTimeout));

                // Nothing owns the connection once the open failed —
                // close it rather than leaving it to hit ConnectionBusy.
                self.abandon_sync_scope(scope).await?;
            }
        }

        match self.pending.take() {
            Some(Pending::Unconnected(exchange)) => {
                if now >= exchange.deadline {
                    self.fail_unconnected(exchange, Error::Timeout);
                } else {
                    self.pending = Some(Pending::Unconnected(exchange));
                }
            }
            Some(Pending::Scan { matcher, deadline, collected, answers, tx }) => {
                if now >= deadline {
                    let _ = tx.send(Ok(collected));
                } else {
                    self.pending = Some(Pending::Scan { matcher, deadline, collected, answers, tx });
                }
            }
            Some(Pending::Local(exchange)) => {
                if now >= exchange.deadline {
                    let _ = exchange.tx.send(Err(Error::Timeout));
                } else {
                    self.pending = Some(Pending::Local(exchange));
                }
            }
            Some(Pending::TlRequest(exchange)) => {
                if exchange.response_deadline.is_some_and(|d| now >= d) {
                    // A late response cannot be correlated with a later request
                    // for the same APCI. End this conversation before reuse.
                    let close = self.close_tl_connection().await;
                    let _ = exchange.tx.send(Err(Error::Timeout));
                    close?;
                } else {
                    self.pending = Some(Pending::TlRequest(exchange));
                }
            }
            other => self.pending = other,
        }

        Ok(())
    }

    // ========================================================================
    // Sending
    // ========================================================================

    /// Send a message that is not from one of our own builders, and change as
    /// little of it as possible.
    ///
    /// With a `key` it is secured. The source is part of what is authenticated,
    /// so that comes after it was filled in.
    async fn send_by_hand(&mut self, mut cemi: Vec<u8>, key: Option<SecretBytes>) -> Result<()> {
        match cemi.first().map(|&code| CemiMessageCode::from(code)) {
            Some(CemiMessageCode::LDataReq) => {}
            // It has no confirmation (03/06/03 §4.1.7.5).
            Some(CemiMessageCode::MResetReq) if key.is_none() && self.info.local.is_some() => {
                return self.connector.send_cemi(&cemi).await;
            }
            Some(CemiMessageCode::MResetReq) if key.is_none() => {
                return Err(Error::Unsupported("the interface offers no local device management"));
            }
            _ => return Err(Error::Unsupported("not a request for the bus or the interface")),
        }

        let internal = frames::cemi_to_internal(&cemi).map_err(|_| Error::Parse("incomplete L_Data.req"))?;
        let connected = connected_device(&internal);

        if let Some((device, _)) = connected
            && self.tl.state != ConnectionState::Closed
            && self.tl.remote_addr == device
        {
            return Err(Error::ConnectionInUse(device));
        }

        // Behind the message code, the additional information with its length,
        // and both control octets.
        let source = 4 + usize::from(cemi[1]);
        if cemi[source..source + 2] == [0, 0] {
            cemi[source..source + 2].copy_from_slice(self.info.assigned_address.as_bytes());
        }

        if let Some(key) = key {
            cemi = self.secure_by_hand(&cemi, &key)?;
        }

        // Whoever fills in additional information decides how it is sent.
        if let Some(kind) = self.rf_multi
            && cemi[1] == 0
        {
            cemi = frames::with_additional_info(cemi, &kind.additional_info());
        }

        self.connector.send_cemi(&cemi).await?;

        if let Some((device, control)) = connected {
            self.held.sent(device, control, TL_CONNECTION_TIMEOUT);
        }

        Ok(())
    }

    /// Put the telegram in `cemi`, whose source is filled in, into an
    /// `S-A_Data`. The recipient decides about the flags: only a group address
    /// is written to without tool access.
    fn secure_by_hand(&mut self, cemi: &[u8], key: &SecretBytes) -> Result<Vec<u8>> {
        let own = self.info.assigned_address;
        let internal = frames::cemi_to_internal(cemi).map_err(|_| Error::Parse("incomplete L_Data.req"))?;
        check_securable(&internal, own)?;

        let key = key.key16_ref().expect("the caller had 16 octets");
        let sequence = self.security.reserve_sending_sequence()?;
        let source = u16::from_be_bytes(own.0);
        let secured = match KnxMessageBuffer::from_buffer(internal.as_slice()).get_dest_addr() {
            DestinationAddress::Group(_) => group_wrap(key, sequence, source, &internal),
            DestinationAddress::Broadcast | DestinationAddress::SystemBroadcast => {
                broadcast_wrap(key, sequence, source, &internal)
            }
            // A connection number is never in a cEMI message.
            DestinationAddress::Individual(_) | DestinationAddress::ConnectionNr(_) => {
                self.wrap_managed(&SecureChannel::new_unpersisted(*key, 1), sequence, internal)
            }
        };

        let additional_info = &cemi[2..2 + usize::from(cemi[1])];
        Ok(frames::internal_to_cemi_with(&secured, CemiMessageCode::LDataReq, additional_info))
    }

    /// Convert an internal-format frame to cEMI and send it, stamping the
    /// connector's assigned address as the source — API-layer builders use
    /// a zero placeholder so only one place knows the real address.
    async fn send_internal(&mut self, internal: &[u8]) -> Result<()> {
        let mut frame = internal.to_vec();
        frame[offsets::MSG_SOURCE_ADDR..offsets::MSG_SOURCE_ADDR + 2]
            .copy_from_slice(self.info.assigned_address.as_bytes());

        let cemi = match self.rf_multi {
            Some(kind) => frames::internal_to_cemi_with(&frame, CemiMessageCode::LDataReq, &kind.additional_info()),
            None => frames::internal_to_cemi(&frame, CemiMessageCode::LDataReq),
        };

        self.connector.send_cemi(&cemi).await
    }
}

/// Whether `confirmation` is that of the telegram `sent`, both in the internal
/// format. The control flags, the source and the hop count are the interface's
/// to change; the recipient and the content are not.
fn confirms(confirmation: &[u8], sent: &[u8]) -> bool {
    const HOP_COUNT: u8 = 0x70;

    let recipient = |telegram: &[u8]| {
        (KnxMessageBuffer::from_buffer(telegram).get_dest_addr(), telegram[offsets::MSG_ADDR_TYPE] & !HOP_COUNT)
    };

    recipient(confirmation) == recipient(sent) && confirmation[offsets::MSG_TPCI..] == sent[offsets::MSG_TPCI..]
}

/// Verify and decrypt a management frame from the peer of `channel`, which on
/// a direct connection secured it without any addressing.
fn unwrap_managed(
    channel: &mut SecureChannel,
    is_direct: bool,
    frame: &[u8],
) -> std::result::Result<(Vec<u8>, u64), SecureError> {
    if !is_direct {
        return channel.unwrap(frame);
    }

    let mut frame = frame.to_vec();
    let addressing = TakenAddressing::take(&mut frame);
    let (mut plain, sequence) = channel.unwrap(&frame)?;
    addressing.put_back(&mut plain);

    Ok((plain, sequence))
}

/// A deadline that never fires, for the disabled select arm.
fn far_future() -> Instant {
    Instant::now() + Duration::from_secs(86400 * 365)
}

/// Whether `frame` is the link layer's repetition of an answer that a scan
/// already has.
///
/// Two answers from one address mean two devices with that address, so a scan
/// keeps both. The client "shall not evaluate Layer-2 repetitions" as such a
/// second answer (03/05/02 §2.2, NM_IndividualAddress_Read). A repeated frame
/// whose original never arrived is the only trace of its device and is kept.
fn repeats_collected(collected: &[Vec<u8>], frame: &[u8]) -> bool {
    /// The repeat flag of the control octet.
    const REPEAT_FLAG: u8 = 0x20;

    if KnxMessageBuffer::from_buffer(frame).ctrl_field().r() != Repetition::WasRepeated {
        return false;
    }

    // The repetition differs from its original in the repeat flag alone.
    let same_but_for_flag = |original: &Vec<u8>| {
        original.len() == frame.len()
            && original.iter().zip(frame).enumerate().all(|(index, (original, repeated))| {
                let ignored = if index == offsets::MSG_CONTROL { REPEAT_FLAG } else { 0 };
                (original ^ repeated) & !ignored == 0
            })
    };

    collected.iter().any(same_but_for_flag)
}
