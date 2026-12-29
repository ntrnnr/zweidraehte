//! The root bus handle.
//!
//! # Errors
//!
//! Every bus, device-connection and network-management operation returns
//! [`BusError`]. Connectors report transport failures as a `BusError` too, so
//! no other error type crosses this boundary.

use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;

use zweidraehte_proto::address::{GroupAddress, IndividualAddress};
use zweidraehte_proto::messages::apdu::group_value::{
    GroupValueEncoding, GroupValueReadRequest, GroupValueWriteRequest,
};
use zweidraehte_proto::messages::knx::ApciCode;

use self::error::{BusError as Error, BusResult as Result};
use crate::bus::driver::{BusCommand, BusTask, Commands, LinkCredential, SharedAddress, StopCause};
use crate::bus::group::GroupTelegram;
use crate::connector::{BusMedium, BusTarget, ConnectorInfo, Direction, KnxConnector, Tap, Tapped};
mod error;
use crate::security::{SecurityEntry, SecurityStore};
pub use device::{DeviceConnection, MemorySpace, RestartAck, WriteCheck};
#[cfg(feature = "download")]
pub use device_management::{BusDeviceManagement, DirectSwitch};
pub use error::{BusError, BusResult};
pub use management::{FunctionPropertyResult, PropertyAddress, PropertyDescription};
pub use network::{
    AddressTarget, BroadcastForm, DevicePresence, NetworkManagement, ProgrammingModeDevice, Protection, ScannedCoupler,
    SerialAddressAssignment,
};
#[cfg(feature = "download")]
pub use network_configuration::BusNetworkConfiguration;
pub use segment::SegmentRegistration;

/// Options for opening a [`KnxBus`], from [`KnxBus::builder`].
///
/// Data Secure starts disabled: an empty keyring and in-memory sequence
/// counters. Supply a prepared [`SecurityStore`] with
/// [`with_security`](Self::with_security) so secure traffic cannot start
/// from a counter that is not durable.
#[derive(Default)]
#[must_use = "a builder opens nothing until `connect` or `attach`"]
pub struct KnxBusBuilder {
    security: SecurityStore,
    tap: Option<Tap>,
}

impl std::fmt::Debug for KnxBusBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The security store holds device keys.
        f.debug_struct("KnxBusBuilder").finish_non_exhaustive()
    }
}

impl KnxBusBuilder {
    /// Keyring entries and a caller-owned sequence-number store.
    pub fn with_security(mut self, security: SecurityStore) -> Self {
        self.security = security;
        self
    }

    /// Give `tap` a copy of each cEMI message that goes over the connection, as
    /// for a bus monitor. It is called by the task that drives the connection,
    /// which waits for it, and dropped when that ends: also if the connection
    /// is lost. [`KnxBus::disconnect`] then says why.
    ///
    /// Messages are as they go to the bus: what is secured is encrypted.
    /// A connection to a device itself shows them as if a bus was between, and
    /// not as they are on the network.
    pub fn with_tap(mut self, tap: impl Fn(Direction, &[u8], Option<BusMedium>) + Send + 'static) -> Self {
        self.tap = Some(Box::new(tap));
        self
    }

    /// Open a built-in endpoint.
    pub async fn connect(self, target: &BusTarget) -> Result<KnxBus> {
        target.open(self).await
    }

    /// Run the bus over an already opened custom connector.
    pub fn attach<C: KnxConnector>(self, connector: C, info: ConnectorInfo) -> KnxBus {
        match self.tap {
            Some(tap) => KnxBus::start(Tapped { connector, medium: info.medium, tap }, info, self.security),
            None => KnxBus::start(connector, info, self.security),
        }
    }
}

/// Capacity of the command channel between API handles and the bus task.
const COMMAND_CHANNEL_CAPACITY: usize = 8;

/// Capacity of the group-telegram broadcast channel. Slow subscribers see
/// `RecvError::Lagged` once they fall this far behind.
const GROUP_CHANNEL_CAPACITY: usize = 64;

/// Process-local identity for binding prepared commissioning work to the bus
/// session which performed its discovery.
static NEXT_BUS_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// A connection to a KNX installation through some bus access (KNX/IP
/// tunnel, USB interface, ...).
///
/// The bus handle is the root of the API: group traffic happens directly
/// on it, device management goes through [`connect_device`]
/// (KnxBus::connect_device), network management through
/// [`network_management`](KnxBus::network_management). The background task
/// driving the connector is spawned internally and stops when
/// [`disconnect`](KnxBus::disconnect) is called or the handle is dropped.
pub struct KnxBus {
    instance_id: u64,
    cmd_tx: Commands,
    group_tx: broadcast::Sender<GroupTelegram>,
    info: ConnectorInfo,
    /// Current bus source address, including changes made by local management.
    /// `info.assigned_address` records the initial value.
    address: SharedAddress,
    /// The interface's own address: the sending one, or the device's on a
    /// connection to the device itself.
    interface: SharedAddress,
    task: JoinHandle<Result<()>>,
    /// Whether the interface is an RF Multi interface the caller set up
    /// as one ([`Self::set_rf_multi_frames`]).
    rf_multi: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for KnxBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Distinguish concurrent sessions without exposing driver credentials.
        f.debug_struct("KnxBus")
            .field("instance_id", &self.instance_id())
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl KnxBus {
    /// Configure a bus connection before opening it.
    ///
    /// ```no_run
    /// use zweidraehte_client::{BusTarget, KnxBus, SecurityStore};
    ///
    /// # async fn open_bus(security: SecurityStore) -> Result<(), Box<dyn std::error::Error>> {
    /// let target = BusTarget::Ip("192.168.1.100:3671".parse()?);
    /// let bus = KnxBus::builder().with_security(security).connect(&target).await?;
    /// // Use group communication or device management through the bus.
    /// bus.disconnect().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> KnxBusBuilder {
        KnxBusBuilder::default()
    }

    /// Connect to a built-in endpoint with an empty security store and
    /// in-memory sequence counters.
    pub async fn connect(target: &BusTarget) -> Result<Self> {
        Self::builder().connect(target).await
    }

    /// Connect through a KNX/IP interface via tunneling, with an empty
    /// security store.
    pub async fn connect_ip(server: SocketAddrV4) -> Result<Self> {
        Self::connect(&BusTarget::Ip(server)).await
    }

    /// Spawn the bus task over an opened connector. Every public
    /// constructor ends here.
    pub(crate) fn start<C: KnxConnector>(connector: C, info: ConnectorInfo, security: SecurityStore) -> Self {
        // A prepared commissioning value is meaningful only on the live bus
        // which discovered it. Relaxed ordering is sufficient because the ID
        // carries identity, not synchronization between bus tasks.
        let instance_id = NEXT_BUS_INSTANCE_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| current.checked_add(1))
            .expect("KNX bus instance ID space is exhausted");
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let (group_tx, _) = broadcast::channel(GROUP_CHANNEL_CAPACITY);

        let stopped = StopCause::default();
        let address = SharedAddress::new(info.assigned_address);
        let interface = SharedAddress::new(Self::interface_of(&info));
        let task = tokio::spawn(
            BusTask::new(
                connector,
                info,
                address.clone(),
                interface.clone(),
                cmd_rx,
                stopped.clone(),
                group_tx.clone(),
                security,
            )
            .run(),
        );

        Self {
            instance_id,
            cmd_tx: Commands::new(cmd_tx, stopped),
            group_tx,
            info,
            address,
            interface,
            task,
            rf_multi: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The interface's own address at the start: the device's on a
    /// connection to the device itself, else the address the bus sends
    /// from.
    fn interface_of(info: &ConnectorInfo) -> IndividualAddress {
        info.local.and_then(|local| local.direct).unwrap_or(info.assigned_address)
    }

    /// The interface's own address, where it offers local management:
    /// the address it sends from, or on a connection to a device itself,
    /// that device's. A local write of it changes it.
    pub fn interface_address(&self) -> Option<IndividualAddress> {
        self.info.local.map(|_| self.interface.get())
    }

    pub(crate) const fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// The individual address this bus access sends from.
    ///
    /// That is where the bus opened, unless a local write gave the
    /// interface another address since ([`Self::set_interface_address`]).
    pub fn assigned_address(&self) -> IndividualAddress {
        self.address.get()
    }

    /// The interface-side maximum APDU length. The effective limit towards
    /// a target device is `min(this, device max APDU from PID 56)`.
    pub fn max_apdu(&self) -> u16 {
        self.info.max_apdu
    }

    /// Bus medium reported by the interface, if available.
    pub fn medium(&self) -> Option<crate::connector::BusMedium> {
        self.info.medium
    }

    /// Whether the bus is reached through KNXnet/IP routing.
    pub fn is_routing(&self) -> bool {
        self.info.routing
    }

    // ========================================================================
    // Group communication
    // ========================================================================

    /// Send an `A_GroupValue_Write`.
    ///
    /// `Short` encoding packs a single value ≤ 6 bits into the APCI byte
    /// (DPT 1.x, 2.x, 3.x); `Full` carries `data` after the APCI. Which one
    /// a group object expects follows from its DPT.
    pub async fn group_write(&self, group: GroupAddress, data: &[u8], encoding: GroupValueEncoding) -> Result<()> {
        self.send_group_value(group, ApciCode::GroupValueWrite, data, encoding).await
    }

    /// Send an `A_GroupValue_Response` without having been asked, to stand in
    /// for a device that would answer a read. The value is as for
    /// [`group_write`](Self::group_write).
    pub async fn group_respond(&self, group: GroupAddress, data: &[u8], encoding: GroupValueEncoding) -> Result<()> {
        self.send_group_value(group, ApciCode::GroupValueResponse, data, encoding).await
    }

    /// Both services have the same form (03/03/07 §3.1).
    async fn send_group_value(
        &self,
        group: GroupAddress,
        service: ApciCode,
        data: &[u8],
        encoding: GroupValueEncoding,
    ) -> Result<()> {
        let frame = match encoding {
            GroupValueEncoding::Short => {
                let [value] = data else {
                    return Err(Error::Parse("short group encoding takes exactly one byte"));
                };

                if *value > 0x3F {
                    return Err(Error::Parse("short group encoding takes a 6-bit value"));
                }

                let value = *value;
                frames::build_group_frame(
                    self.assigned_address(),
                    group,
                    service,
                    GroupValueWriteRequest::SHORT_MSG_LEN,
                    move |buf| GroupValueWriteRequest::write_short(buf, value),
                )
            }
            GroupValueEncoding::Full => frames::build_group_frame(
                self.assigned_address(),
                group,
                service,
                GroupValueWriteRequest::full_msg_len(data.len()),
                |buf| GroupValueWriteRequest::write_full(buf, data),
            ),
        };

        self.send_only(frame).await
    }

    /// Send an `A_GroupValue_Read`. The answering device's
    /// `A_GroupValue_Response` arrives through [`group_events`]
    /// (KnxBus::group_events), like any other group traffic.
    pub async fn group_read(&self, group: GroupAddress) -> Result<()> {
        let frame = frames::build_group_frame(
            self.assigned_address(),
            group,
            ApciCode::GroupValueRead,
            GroupValueReadRequest::MSG_LEN,
            GroupValueReadRequest::write,
        );
        self.send_only(frame).await
    }

    /// Subscribe to all group telegrams observed on the bus.
    pub fn group_events(&self) -> broadcast::Receiver<GroupTelegram> {
        self.group_tx.subscribe()
    }

    // ========================================================================
    // Management surfaces
    // ========================================================================

    /// Open a connection-oriented management session (RCo) with a device.
    ///
    /// One transport connection at a time: a second call while one is open
    /// fails with [`Error::ConnectionBusy`].
    pub async fn connect_device(&self, addr: IndividualAddress) -> Result<DeviceConnection> {
        self.connect_device_with_sync(addr, false).await
    }

    /// Open secure management and force a fresh S-A_Sync before returning.
    ///
    /// Ordinary secure connections also synchronize before returning, but may
    /// reuse the same credential's sync from the preceding two seconds. This
    /// method bypasses that cache for state-query and recovery workflows.
    pub async fn connect_device_synchronized(&self, addr: IndividualAddress) -> Result<DeviceConnection> {
        self.connect_device_with_sync(addr, true).await
    }

    async fn connect_device_with_sync(&self, addr: IndividualAddress, force_sync: bool) -> Result<DeviceConnection> {
        self.connect_device_under(addr, LinkCredential::Keyring, force_sync).await
    }

    /// Open a management connection under `under` rather than under the
    /// keyring's entry for `addr`, which is neither read nor changed.
    pub(crate) async fn connect_device_under(
        &self,
        addr: IndividualAddress,
        under: LinkCredential,
        force_sync: bool,
    ) -> Result<DeviceConnection> {
        let result =
            driver::request(&self.cmd_tx, |tx| BusCommand::TlOpen { dest: addr, force_sync, under, tx }).await??;

        Ok(DeviceConnection::new(
            addr,
            self.cmd_tx.clone(),
            result.secure_management,
            result.remote_next_sequence,
            result.connection,
        ))
    }

    /// Take connected frames to the device at `addr` as sent although the
    /// interface reports them unacknowledged, for as long as this bus is
    /// open. For the few products that act on frames they do not
    /// acknowledge: a connection to one fails as it opens otherwise.
    #[cfg(feature = "download")]
    pub(crate) async fn accept_unacknowledged(&self, addr: IndividualAddress) {
        // A bus whose task is gone fails the connect that follows.
        let _ = driver::request(&self.cmd_tx, |tx| BusCommand::AcceptUnacknowledged { dest: addr, tx }).await;
    }

    /// Send every later frame in `frames` through an RF Multi interface:
    /// each carries the cEMI additional information that says how it is
    /// sent (AN186 3.1.7). `None` sends as a plain RF interface does, in
    /// RF Ready frames. The bus is an RF Multi interface from the first
    /// call with a kind on.
    ///
    /// Whether the interface is one, and set up as one (its
    /// `PID_RF_MULTI_TYPE`, AN186 2.4.1), is the caller's to know.
    // TODO: read the interface's RF Multi type from its local device.
    pub async fn set_rf_multi_frames(&self, frames: Option<RfMultiFrames>) -> Result<()> {
        self.rf_multi.store(frames.is_some(), Ordering::Relaxed);
        driver::request(&self.cmd_tx, |tx| BusCommand::RfMultiFrames { frames, tx }).await
    }

    /// Whether the interface sends as an RF Multi interface
    /// ([`Self::set_rf_multi_frames`]).
    pub fn is_rf_multi(&self) -> bool {
        self.rf_multi.load(Ordering::Relaxed)
    }

    /// Network-management operations (NM_*: programming-mode addressing,
    /// scanning, connectionless management).
    pub fn network_management(&self) -> NetworkManagement<'_> {
        NetworkManagement::new(&self.cmd_tx, self.assigned_address())
    }

    // ========================================================================
    // Data Secure
    // ========================================================================

    /// Register or replace a device's Data Secure keyring entry.
    ///
    /// A subsequent [`connect_device`](Self::connect_device) to an IA
    /// whose entry has [`DeviceSecurityMode::Secure`]
    /// (crate::DeviceSecurityMode::Secure) wraps management traffic under
    /// the entry's active key. A Tool-Key session with authoritative stored
    /// counters synchronizes before it is exposed to the caller. Only an
    /// immediately preceding synchronization of the same credential may be
    /// reused to avoid the device's response rate limit. Entries with
    /// mode `Plain` document known keys without enabling security —
    /// required for secure-capable devices whose security mode is
    /// switched off.
    ///
    /// Takes effect for connections opened afterwards, not for one
    /// already open.
    pub async fn set_device_security(&self, ia: IndividualAddress, entry: SecurityEntry) -> Result<()> {
        driver::request(&self.cmd_tx, |tx| BusCommand::SetDeviceSecurity { ia, entry, tx }).await
    }

    /// Move a registered security entry after changing a device's IA.
    pub async fn move_device_security(&self, previous: IndividualAddress, current: IndividualAddress) -> Result<()> {
        driver::request(&self.cmd_tx, |tx| BusCommand::MoveDeviceSecurity { previous, current, tx }).await
    }

    /// Remove a device security entry so subsequent connections are plain.
    pub async fn remove_device_security(&self, ia: IndividualAddress) -> Result<()> {
        driver::request(&self.cmd_tx, |tx| BusCommand::RemoveDeviceSecurity { ia, tx }).await
    }

    /// Register or replace the Data Secure key for a group address.
    ///
    /// Subsequent outgoing group telegrams are protected with this key.
    /// Incoming secure telegrams are authenticated with it, while plaintext
    /// traffic on the same address is rejected as a downgrade.
    pub async fn set_group_key(&self, group: GroupAddress, key: [u8; 16]) -> Result<()> {
        driver::request(&self.cmd_tx, |tx| BusCommand::SetGroupKey { group, key, tx }).await
    }

    /// Return the durable next sequence number expected from a managed
    /// device. The programming pipeline combines this observation with the
    /// live PID 59 value before advancing the device.
    pub async fn device_sequence_floor(&self, serial: [u8; 6]) -> Result<u64> {
        driver::request(&self.cmd_tx, |tx| BusCommand::DeviceSequenceFloor { serial, tx }).await
    }

    /// Accept secure frames of the device with `serial` from sequence number
    /// `next` on, although it sent higher ones before.
    ///
    /// This answers [`BusError::SecuritySequenceBehind`], whose `reported`
    /// number is the one to give, and gives up part of the replay protection:
    /// frames recorded from the device with numbers from `next` on are
    /// accepted once more. 03/03/07 §5.3.2 (comparison 1, option 2) therefore
    /// asks for the user's confirmation first.
    ///
    /// It holds until this bus is closed. The stored number stays, as the
    /// device's other receivers may know it too.
    pub async fn accept_device_sequence(&self, serial: [u8; 6], next: u64) -> Result<()> {
        driver::request(&self.cmd_tx, |tx| BusCommand::AcceptDeviceSequence { serial, next, tx }).await
    }

    // ========================================================================
    // Lifecycle
    // ========================================================================

    /// Close the bus connection and stop the background task.
    ///
    /// A bus whose task already stopped on a failure reports that failure
    /// ([`BusError::Stopped`]) rather than only that the task is gone.
    pub async fn disconnect(self) -> Result<()> {
        let shutdown = driver::request(&self.cmd_tx, |tx| BusCommand::Shutdown { tx }).await;

        // The task has ended either way: by the shutdown it just answered,
        // or before the shutdown could reach it.
        let stopped = match self.task.await {
            Ok(result) => result,
            Err(join) => Err(Error::Stopped(format!("the bus task did not end by itself: {join}"))),
        };

        match shutdown {
            // What closing the connector said, unless the task has worse to
            // report.
            Ok(closed) => stopped.and(closed),
            // The task was gone before it was asked: its own end says why,
            // also where it ended without leaving a cause (a panic).
            Err(error) => stopped.and(Err(error)),
        }
    }

    // ========================================================================
    // Internal
    // ========================================================================

    async fn send_only(&self, frame: Vec<u8>) -> Result<()> {
        driver::request(&self.cmd_tx, |tx| BusCommand::SendOnly { frame, tx }).await?
    }
}

// No Drop impl: dropping the handle drops `cmd_tx`, the bus task sees the
// closed command channel and tears the tunnel down gracefully on its own
// (the detached `JoinHandle` lets it run to completion).

pub(crate) mod access;
mod by_hand;
#[cfg(feature = "download")]
mod couplers;
mod device;
#[cfg(feature = "download")]
mod device_management;
pub(crate) mod driver;
pub(crate) mod frames;
pub use frames::RfMultiFrames;
pub(crate) mod group;
mod local;
pub(crate) mod management;
mod network;
#[cfg(feature = "download")]
mod network_configuration;
pub(crate) mod reads;
#[cfg(test)]
mod secure_tests;
mod segment;

#[cfg(all(test, feature = "download"))]
mod scripted {
    use super::*;

    impl KnxBus {
        /// A scripted peer observes the real DeviceConnection's encoded requests.
        pub(crate) fn scripted(info: ConnectorInfo) -> (Self, mpsc::Receiver<BusCommand>) {
            let (cmd_tx, cmd_rx) = Commands::scripted(COMMAND_CHANNEL_CAPACITY);
            let (group_tx, _) = broadcast::channel(GROUP_CHANNEL_CAPACITY);
            let task = tokio::spawn(async { Ok(()) });

            let instance_id = NEXT_BUS_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
            (
                Self {
                    instance_id,
                    cmd_tx,
                    group_tx,
                    info,
                    address: SharedAddress::new(info.assigned_address),
                    interface: SharedAddress::new(Self::interface_of(&info)),
                    task,
                    rf_multi: std::sync::atomic::AtomicBool::new(false),
                },
                cmd_rx,
            )
        }
    }
}
