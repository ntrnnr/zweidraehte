//! Bridges the zweidraehte-client library onto a conformance DUT.
//!
//! The client speaks cEMI through its [`KnxConnector`] trait; the DUT
//! child speaks the postcard IPC protocol carrying its medium's frames.
//! This module owns the [`ChildLifecycle`] in a pump task and exposes
//! both sides:
//!
//! - [`DutConnector`] — a `KnxConnector` the client's `KnxBus` runs
//!   on. `send_cemi` becomes an `Inject` step; every frame the DUT
//!   emits (step replies and unsolicited retransmits alike) comes
//!   back as an `L_Data.ind`. Like a real bus interface, the bridge
//!   answers each accepted `L_Data.req` with a positive `L_Data.con`
//!   echo — the client's TL state machine feeds on those.
//! - [`DutControl`] — the out-of-band levers a scenario needs that
//!   have no bus-side form: programming mode, factory reset, and the
//!   DUT-initiated group triggers. It also lends out further
//!   connectors for a client that opens its own `KnxBus`, such as a
//!   project batch: the lent connector receives the DUT's frames until
//!   it is closed or dropped, then they return to the previous one.
//!
//! One pump task serializes everything: the IPC protocol is strictly
//! request/response, and a single owner is what makes the
//! "inject → captured frames" attribution reliable. Unsolicited
//! frames (DUT-side TL retransmits) are picked up whenever the pump
//! is idle for ~20 ms — far inside the client's spec-level timeouts.
//!
//! The bridge plays the bus interface of one medium ([`BridgeMedium`]). On
//! TP1 it exchanges frames without checksum. On KNX-RF it is an RF
//! interface configured for one domain: it sends domain-addressed telegrams
//! in that domain, and system broadcasts under its own serial number, and
//! hears only the DUT's telegrams in that domain and its system
//! broadcasts. A DUT outside the domain is reachable by system broadcast
//! only, as on air. On KNX/IP it is a KNXnet/IP router on one routing
//! multicast address, exchanging UDP datagrams with the DUT's own
//! KNXnet/IP link layer in the same way.
//!
//! It is an ordinary tokio task: [`ChildLifecycle`] is runtime-
//! agnostic (async-io reactor, no executor coupling), so the pump and
//! the client share one runtime with no bridging thread. Embassy
//! lives in the DUT child process, where the device stack is.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use zweidraehte_client::connector::KnxConnector;
use zweidraehte_client::{BusError as ClientError, BusResult as ClientResult};
use zweidraehte_proto::encoding::cemi::{CemiMessageCode, cemi_to_knx_message, knx_to_cemi_message};
use zweidraehte_proto::encoding::{rf, tp1};

use super::lifecycle::ChildLifecycle;
use crate::ipc::datagram::Datagram;
use crate::ipc::protocol::RunnerMessage;

// ============================================================================
// cEMI ⇄ internal ⇄ TP1 conversion
// ============================================================================

/// Internal-format KNX message → cEMI with the given message code.
/// (Same shape as the client's own `core::frames::internal_to_cemi`.)
fn internal_to_cemi(internal: &[u8], msg_code: CemiMessageCode) -> Vec<u8> {
    let mut buf = vec![0u8; internal.len() + 3];
    buf[..internal.len()].copy_from_slice(internal);
    let final_len = knx_to_cemi_message(&mut buf, 0, internal.len(), msg_code);
    buf.truncate(final_len);
    buf
}

/// The medium whose bus interface the bridge plays.
#[derive(Debug, Clone, Copy)]
pub enum BridgeMedium {
    /// TP1 frames without checksum.
    Tp1,
    /// CRC-stripped KNX-RF Ready telegrams, from an interface configured
    /// for `domain` whose KNX Serial Number is `serial`.
    Rf { domain: [u8; 6], serial: [u8; 6] },
    /// KNXnet/IP routing datagrams, from a router at `address` on the
    /// routing multicast address `multicast`.
    Ip { multicast: Ipv4Addr, address: SocketAddrV4 },
}

/// Whether an internal-format frame is a system broadcast: destination
/// 0000h, group address type, SB bit clear.
fn is_system_broadcast(internal: &[u8]) -> bool {
    internal[5] & 0x80 != 0 && internal[3] == 0 && internal[4] == 0 && internal[0] & 0x10 == 0
}

/// KNX/IP system broadcasts go to the system setup multicast address
/// whatever the routing multicast address (03/02/06 §4.3.5.3.1).
const SYSTEM_BROADCAST_MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 23, 12);

/// The KNXnet/IP port.
const KNX_PORT: u16 = 3671;

/// KNXnet/IP header: length 06h, protocol version 10h.
const KNXNETIP_HEADER: [u8; 2] = [0x06, 0x10];
const KNXNETIP_HEADER_LEN: usize = 6;
const ROUTING_INDICATION: u16 = 0x0530;
const ROUTING_SYSTEM_BROADCAST: u16 = 0x0533;

/// The bridge's side of the medium: what it puts on the wire and what it
/// hears.
struct Wire {
    medium: BridgeMedium,
    /// The RF Link-layer Frame Number of the last telegram sent. The DUT
    /// suppresses a repeated (sender, LFN) pair as a duplicate, so every
    /// telegram takes the next one.
    lfn: u8,
}

/// RF telegrams carry at most a 55-octet APDU; this is room for any.
const RF_FRAME_BUF: usize = 96;

/// The RF repetition counter of an end device (03/02/05 §6.1.4.2.3).
const RF_REPETITION_COUNTER: u8 = 6;

impl Wire {
    /// An internal-format frame as the wire carries it.
    fn encode(&mut self, internal: &[u8]) -> io::Result<Vec<u8>> {
        match self.medium {
            BridgeMedium::Tp1 => Ok(tp1::knx_to_tp1_vec_no_checksum(internal)),
            BridgeMedium::Rf { domain, serial } => {
                // A system broadcast leaves the domain and names the
                // interface by its serial number; everything else carries
                // the domain.
                let (aet, block1) = if is_system_broadcast(internal) { (false, serial) } else { (true, domain) };

                self.lfn = (self.lfn + 1) & 0x07;

                let mut telegram = [0u8; RF_FRAME_BUF];
                let len = rf::knx_message_to_rf(
                    internal,
                    &block1,
                    aet,
                    self.lfn,
                    RF_REPETITION_COUNTER,
                    false,
                    &mut telegram,
                )
                .map_err(|error| io::Error::other(format!("RF encoding: {error:?}")))?;

                Ok(telegram[..len].to_vec())
            }
            BridgeMedium::Ip { multicast, address } => {
                // A system broadcast goes out as ROUTING_SYSTEM_BROADCAST to
                // the system setup multicast address, which every KNX/IP
                // device hears; everything else as ROUTING_INDICATION to the
                // router's routing multicast address.
                let (service, group) = if is_system_broadcast(internal) {
                    (ROUTING_SYSTEM_BROADCAST, SYSTEM_BROADCAST_MULTICAST)
                } else {
                    (ROUTING_INDICATION, multicast)
                };

                let cemi = internal_to_cemi(internal, CemiMessageCode::LDataInd);
                let total = u16::try_from(KNXNETIP_HEADER_LEN + cemi.len()).expect("one frame is short");
                let mut payload = KNXNETIP_HEADER.to_vec();
                payload.extend_from_slice(&service.to_be_bytes());
                payload.extend_from_slice(&total.to_be_bytes());
                payload.extend_from_slice(&cemi);

                Ok(Datagram { destination: SocketAddrV4::new(group, KNX_PORT), source: address, payload }.encode())
            }
        }
    }

    /// A DUT frame as cEMI `L_Data.ind`, or `None` when the interface does
    /// not hear it.
    fn captured_to_cemi(&self, data: &[u8]) -> Option<Vec<u8>> {
        let internal = match self.medium {
            // The router hears routing datagrams on its own routing
            // multicast address and system broadcasts; their cEMI frames
            // pass through unchanged.
            BridgeMedium::Ip { multicast, .. } => {
                let Some(datagram) = Datagram::decode(data) else {
                    log::warn!("bridge: DUT frame is no datagram");

                    return None;
                };

                let payload = &datagram.payload;
                if payload.len() <= KNXNETIP_HEADER_LEN || payload[..2] != KNXNETIP_HEADER {
                    return None;
                }

                let service = u16::from_be_bytes([payload[2], payload[3]]);
                let group = *datagram.destination.ip();

                let heard = (service == ROUTING_INDICATION && group == multicast)
                    || (service == ROUTING_SYSTEM_BROADCAST && group == SYSTEM_BROADCAST_MULTICAST);
                if !heard {
                    log::debug!("bridge: DUT datagram {service:04X} to {} dropped", datagram.destination);

                    return None;
                }

                return Some(payload[KNXNETIP_HEADER_LEN..].to_vec());
            }
            BridgeMedium::Tp1 => tp1::tp1_to_knx_vec_no_checksum(data),
            BridgeMedium::Rf { domain, .. } => {
                let mut internal = [0u8; RF_FRAME_BUF];

                let meta = match rf::rf_to_knx_message(data, &mut internal) {
                    Ok(meta) => meta,
                    Err(error) => {
                        log::warn!("bridge: undecodable RF telegram from the DUT dropped: {error:?}");

                        return None;
                    }
                };

                // Another installation's telegram.
                if meta.aet && meta.sn_or_doa != domain {
                    log::debug!("bridge: DUT telegram in domain {:02X?} dropped", meta.sn_or_doa);

                    return None;
                }

                internal[..meta.internal_len].to_vec()
            }
        };

        Some(internal_to_cemi(&internal, CemiMessageCode::LDataInd))
    }
}

// ============================================================================
// Bridge plumbing
// ============================================================================

enum BridgeCmd {
    /// Inject an internal-format L_Data frame into the DUT.
    Inject {
        internal: Vec<u8>,
        done: oneshot::Sender<io::Result<()>>,
    },
    SetProgrammingMode {
        enabled: bool,
        done: oneshot::Sender<io::Result<()>>,
    },
    /// Kill → default snapshot → respawn: a factory-fresh DUT.
    FullReset {
        done: oneshot::Sender<io::Result<()>>,
    },
    /// Exercise the DUT's local master-reset implementation and reboot the
    /// persisted result. Unlike `FullReset`, this does not reinstall the
    /// conformance setup.
    MasterReset {
        erase_code: u8,
        done: oneshot::Sender<io::Result<()>>,
    },
    /// Reboot the persisted image without replacing either configuration or
    /// sequence state, as on a power interruption.
    PowerCycle {
        done: oneshot::Sender<io::Result<()>>,
    },
    /// Make the DUT transmit a GroupValue_Write on the given ASAP.
    TriggerGroupWrite {
        asap: u16,
        done: oneshot::Sender<io::Result<()>>,
    },
    Close {
        done: oneshot::Sender<()>,
    },
    /// Send the DUT's frames to a lent connector until it detaches.
    Attach {
        frame_tx: mpsc::Sender<Vec<u8>>,
        done: oneshot::Sender<io::Result<()>>,
    },
    /// Return the DUT's frames to the connector the last lent one replaced.
    Detach,
}

/// The client-side half: a [`KnxConnector`] over the pump.
pub struct DutConnector {
    cmd_tx: mpsc::Sender<BridgeCmd>,
    frame_rx: mpsc::Receiver<Vec<u8>>,
    /// A lent connector detaches when closed or dropped; the original
    /// one kills the DUT when closed.
    lent: bool,
    detached: bool,
}

/// The scenario-side half: out-of-band DUT control. Cloneable.
#[derive(Clone)]
pub struct DutControl {
    cmd_tx: mpsc::Sender<BridgeCmd>,
}

/// Spawn the pump around a lifecycle whose child is already running
/// (`spawn_and_wait_roi` done). Returns the connector to hand to
/// `KnxBus::builder().attach` and the control handle for scenarios.
pub fn spawn(lifecycle: ChildLifecycle) -> (DutConnector, DutControl) {
    spawn_on(lifecycle, BridgeMedium::Tp1)
}

/// [`spawn`] for a DUT on `medium`.
pub fn spawn_on(lifecycle: ChildLifecycle, medium: BridgeMedium) -> (DutConnector, DutControl) {
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (frame_tx, frame_rx) = mpsc::channel(64);
    tokio::spawn(pump(lifecycle, Wire { medium, lfn: 0 }, cmd_rx, frame_tx));
    (DutConnector { cmd_tx: cmd_tx.clone(), frame_rx, lent: false, detached: false }, DutControl { cmd_tx })
}

impl DutControl {
    async fn command(&self, make: impl FnOnce(oneshot::Sender<io::Result<()>>) -> BridgeCmd) -> io::Result<()> {
        let (done, wait) = oneshot::channel();
        self.cmd_tx.send(make(done)).await.map_err(|_| io::Error::other("bridge pump gone"))?;
        wait.await.map_err(|_| io::Error::other("bridge pump gone"))?
    }

    pub async fn set_programming_mode(&self, enabled: bool) -> io::Result<()> {
        self.command(|done| BridgeCmd::SetProgrammingMode { enabled, done }).await
    }

    pub async fn full_reset(&self) -> io::Result<()> {
        self.command(|done| BridgeCmd::FullReset { done }).await
    }

    pub async fn master_reset(&self, erase_code: u8) -> io::Result<()> {
        self.command(|done| BridgeCmd::MasterReset { erase_code, done }).await
    }

    pub async fn power_cycle(&self) -> io::Result<()> {
        self.command(|done| BridgeCmd::PowerCycle { done }).await
    }

    pub async fn trigger_group_write(&self, asap: u16) -> io::Result<()> {
        self.command(|done| BridgeCmd::TriggerGroupWrite { asap, done }).await
    }

    /// A further connector to the same DUT, for a client that opens its own
    /// bus. It receives every DUT frame until it is closed or dropped; the
    /// connector in use before it receives nothing meanwhile.
    pub async fn connector(&self) -> io::Result<DutConnector> {
        let (frame_tx, frame_rx) = mpsc::channel(64);
        self.command(|done| BridgeCmd::Attach { frame_tx, done }).await?;

        Ok(DutConnector { cmd_tx: self.cmd_tx.clone(), frame_rx, lent: true, detached: false })
    }
}

impl Drop for DutConnector {
    fn drop(&mut self) {
        if self.lent && !self.detached {
            // Best effort: the pump may already be gone.
            let _ = self.cmd_tx.try_send(BridgeCmd::Detach);
        }
    }
}

impl KnxConnector for DutConnector {
    async fn send_cemi(&mut self, cemi: &[u8]) -> ClientResult<()> {
        // The connectors only ever carry L_Data; anything else would
        // be a client-side regression worth failing loudly on.
        let internal = cemi_to_knx_message(cemi.to_vec()).map_err(|_| ClientError::Parse("malformed cEMI"))?;
        let (done, wait) = oneshot::channel();
        self.cmd_tx.send(BridgeCmd::Inject { internal, done }).await.map_err(|_| ClientError::WorkerGone)?;
        wait.await.map_err(|_| ClientError::WorkerGone)?.map_err(ClientError::Io)
    }

    async fn recv_cemi(&mut self) -> ClientResult<Vec<u8>> {
        self.frame_rx.recv().await.ok_or(ClientError::WorkerGone)
    }

    async fn close(&mut self) -> ClientResult<()> {
        if self.lent {
            if !self.detached {
                self.detached = true;
                let _ = self.cmd_tx.send(BridgeCmd::Detach).await;
            }

            return Ok(());
        }

        let (done, wait) = oneshot::channel();

        if self.cmd_tx.send(BridgeCmd::Close { done }).await.is_ok() {
            let _ = wait.await;
        }

        Ok(())
    }
}

// ============================================================================
// The pump
// ============================================================================

/// How long the pump waits for a command before giving the IPC socket
/// a chance to deliver unsolicited DUT frames (TL retransmits).
const IDLE_POLL: Duration = Duration::from_millis(20);

async fn pump(
    mut lifecycle: ChildLifecycle,
    mut wire: Wire,
    mut cmd_rx: mpsc::Receiver<BridgeCmd>,
    frame_tx: mpsc::Sender<Vec<u8>>,
) {
    // The connector receiving frames is the last one attached.
    let mut receivers = vec![frame_tx];

    loop {
        let frame_tx = receivers.last().expect("the original connector is never detached").clone();

        // Whatever the DUT produced so far goes to the client first —
        // frames precede any new command's effects.
        drain_frames(&mut lifecycle, &wire, &frame_tx).await;

        let command = match tokio::time::timeout(IDLE_POLL, cmd_rx.recv()).await {
            Ok(command) => command,
            Err(_elapsed) => {
                // No command: let the socket deliver DUT-initiated
                // frames (timer-driven TL retransmits, delayed scan
                // responses). A short window keeps command latency
                // negligible. `next_frame` hands the frame it read to
                // us rather than buffering it, so forward it here.
                if let Ok(Some(tagged)) = lifecycle.next_frame(Duration::from_millis(2)).await
                    && let Some(cemi) = wire.captured_to_cemi(&tagged.message.data)
                {
                    let _ = frame_tx.send(cemi).await;
                }

                continue;
            }
        };

        match command {
            Some(BridgeCmd::Inject { internal, done }) => {
                let frame = match wire.encode(&internal) {
                    Ok(frame) => frame,
                    Err(error) => {
                        let _ = done.send(Err(error));

                        continue;
                    }
                };

                let result = lifecycle.step(|seq| RunnerMessage::Inject { seq, data: frame.clone() }).await;

                if result.is_ok() {
                    // The interface-side confirmation: the frame made
                    // it onto the "bus". Sent before the DUT's
                    // response frames, mirroring real timing.
                    let con = internal_to_cemi(&internal, CemiMessageCode::LDataCon);
                    let _ = frame_tx.send(con).await;
                    drain_frames(&mut lifecycle, &wire, &frame_tx).await;
                }

                let _ = done.send(result.map(|_| ()));
            }
            Some(BridgeCmd::SetProgrammingMode { enabled, done }) => {
                let result = lifecycle.step(|seq| RunnerMessage::SetProgrammingMode { seq, enabled }).await;
                let _ = done.send(result.map(|_| ()));
            }
            Some(BridgeCmd::FullReset { done }) => {
                let result = lifecycle.full_reset().await;
                let _ = done.send(result);
            }
            Some(BridgeCmd::MasterReset { erase_code, done }) => {
                let result = async {
                    lifecycle.step_exiting(RunnerMessage::MasterReset { erase_code }, Duration::from_secs(2)).await?;
                    lifecycle.auto_respawn_if_dead(false).await
                }
                .await;
                let _ = done.send(result);
            }
            Some(BridgeCmd::PowerCycle { done }) => {
                let result = async {
                    lifecycle.step_exiting(RunnerMessage::PowerCycle, Duration::from_secs(2)).await?;
                    lifecycle.auto_respawn_if_dead(false).await
                }
                .await;
                let _ = done.send(result);
            }
            Some(BridgeCmd::TriggerGroupWrite { asap, done }) => {
                let result = lifecycle.step(|seq| RunnerMessage::TriggerWrite { seq, asap }).await;

                if result.is_ok() {
                    drain_frames(&mut lifecycle, &wire, &frame_tx).await;
                }

                let _ = done.send(result.map(|_| ()));
            }
            Some(BridgeCmd::Attach { frame_tx, done }) => {
                receivers.push(frame_tx);

                let _ = done.send(Ok(()));
            }
            Some(BridgeCmd::Detach) => {
                if receivers.len() > 1 {
                    receivers.pop();
                }
            }
            Some(BridgeCmd::Close { done }) => {
                lifecycle.kill().await;

                let _ = done.send(());

                return;
            }
            None => {
                // Client side dropped everything — tear the DUT down.
                lifecycle.kill().await;

                return;
            }
        }
    }
}

/// Forward every buffered DUT frame the interface hears to the client as
/// `L_Data.ind`.
async fn drain_frames(lifecycle: &mut ChildLifecycle, wire: &Wire, frame_tx: &mpsc::Sender<Vec<u8>>) {
    while let Some(tagged) = lifecycle.pop_unsolicited() {
        let Some(cemi) = wire.captured_to_cemi(&tagged.message.data) else {
            continue;
        };

        if frame_tx.send(cemi).await.is_err() {
            // Client gone; the pump's command loop will notice on the
            // next recv and shut down.
            return;
        }
    }
}
