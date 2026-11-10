//! A KNX/IP DUT's UDP sockets over the IPC channel.
//!
//! The KNX/IP DUT runs the device stack's own KNXnet/IP link layer, which
//! sends and receives through an [`IpTransport`]. [`IpcIpTransport`] is that
//! transport with the IPC channel in place of the network: every socket the
//! link layer binds is registered here with the multicast groups it joins,
//! an injected datagram reaches the sockets that would receive it, and every
//! datagram a socket sends becomes a captured frame ([`DatagramPort`]).
//!
//! Group membership is what makes the routing multicast address observable.
//! When a domain write moves the device to another routing multicast group,
//! the link layer leaves the old group and joins the new one here, and from
//! then on only datagrams to the new group reach it. System broadcasts keep
//! arriving at `224.0.23.12`, which discovery joins for good.

use core::cell::RefCell;
use core::net::{Ipv4Addr, SocketAddrV4};

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;

use zweidraehte_platform::{AsyncUdpSocket, IpTransport, NeverTcpListener, NeverTcpStream, UdpSocketOptions};

use super::link::IpcPort;
use crate::ipc::datagram::Datagram;
use crate::ipc::protocol::CapturedFrame;

/// More sockets than any KNX/IP feature set binds.
const MAX_SOCKETS: usize = 4;

/// Datagrams one socket holds before the link layer reads them.
const INBOX_DEPTH: usize = 8;

/// Datagrams the DUT may send before the endpoint captures them.
const OUTBOX_DEPTH: usize = 16;

/// A bound socket: its local endpoint and the groups it joined.
struct Bound {
    local: SocketAddrV4,
    groups: heapless::Vec<Ipv4Addr, 4>,
}

impl Bound {
    /// Whether the network delivers a datagram for `destination` to this
    /// socket.
    fn receives(&self, destination: SocketAddrV4) -> bool {
        if destination.port() != self.local.port() {
            return false;
        }

        let ip = *destination.ip();

        if ip.is_multicast() {
            self.groups.contains(&ip)
        } else {
            self.local.ip().is_unspecified() || *self.local.ip() == ip || ip.is_broadcast()
        }
    }
}

static SOCKETS: Mutex<CriticalSectionRawMutex, RefCell<heapless::Vec<Bound, MAX_SOCKETS>>> =
    Mutex::new(RefCell::new(heapless::Vec::new()));

static INBOXES: [Channel<CriticalSectionRawMutex, Datagram, INBOX_DEPTH>; MAX_SOCKETS] =
    [const { Channel::new() }; MAX_SOCKETS];

static OUTBOX: Channel<CriticalSectionRawMutex, Datagram, OUTBOX_DEPTH> = Channel::new();

/// The DUT's interface address: the source of what it sends from a socket
/// bound to the unspecified address.
static INTERFACE: Mutex<CriticalSectionRawMutex, RefCell<Ipv4Addr>> = Mutex::new(RefCell::new(Ipv4Addr::UNSPECIFIED));

/// Set the DUT's interface address. Call it before the stack binds its
/// sockets.
pub fn set_interface_address(address: Ipv4Addr) {
    INTERFACE.lock(|interface| *interface.borrow_mut() = address);
}

/// The KNX/IP transport over the IPC channel. UDP only: the DUTs it serves
/// have no TCP.
#[derive(Debug, Clone, Copy)]
pub struct IpcIpTransport;

impl IpTransport for IpcIpTransport {
    type UdpSocket = IpcUdpSocket;
    type TcpListener = NeverTcpListener<()>;
    type TcpStream = NeverTcpStream;
}

/// Why a socket operation failed.
#[derive(Debug)]
pub enum IpcSocketError {
    /// More sockets were bound than [`MAX_SOCKETS`].
    TooManySockets,
    /// A socket joined more groups than it has room for.
    TooManyGroups,
    /// A datagram did not fit the receive buffer.
    BufferTooSmall,
}

/// A UDP socket registered with the IPC transport.
pub struct IpcUdpSocket {
    index: usize,
    local: SocketAddrV4,
}

impl AsyncUdpSocket for IpcUdpSocket {
    type Error = IpcSocketError;
    type Context = ();

    fn bind(_ctx: &(), options: UdpSocketOptions) -> Result<Self, Self::Error> {
        let local = options.bind_addr;
        let index = SOCKETS.lock(|sockets| {
            let mut sockets = sockets.borrow_mut();
            sockets.push(Bound { local, groups: heapless::Vec::new() }).map_err(|_| IpcSocketError::TooManySockets)?;

            Ok(sockets.len() - 1)
        })?;

        Ok(Self { index, local })
    }

    fn join_multicast(&self, group: Ipv4Addr, _interface: Ipv4Addr) -> Result<(), Self::Error> {
        SOCKETS.lock(|sockets| {
            let mut sockets = sockets.borrow_mut();
            let groups = &mut sockets[self.index].groups;

            if !groups.contains(&group) {
                groups.push(group).map_err(|_| IpcSocketError::TooManyGroups)?;
            }

            Ok(())
        })
    }

    fn leave_multicast(&self, group: Ipv4Addr, _interface: Ipv4Addr) -> Result<(), Self::Error> {
        SOCKETS.lock(|sockets| sockets.borrow_mut()[self.index].groups.retain(|joined| *joined != group));
        Ok(())
    }

    fn set_broadcast(&self, _broadcast: bool) -> Result<(), Self::Error> {
        Ok(())
    }

    fn local_endpoint(&self) -> SocketAddrV4 {
        self.local
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddrV4, Option<Ipv4Addr>), Self::Error> {
        let datagram = INBOXES[self.index].receive().await;
        let len = datagram.payload.len();
        buf.get_mut(..len).ok_or(IpcSocketError::BufferTooSmall)?.copy_from_slice(&datagram.payload);

        Ok((len, datagram.source, Some(*datagram.destination.ip())))
    }

    async fn send_to(&self, buf: &[u8], addr: SocketAddrV4) -> Result<usize, Self::Error> {
        let source = if self.local.ip().is_unspecified() {
            SocketAddrV4::new(INTERFACE.lock(|interface| *interface.borrow()), self.local.port())
        } else {
            self.local
        };

        OUTBOX.send(Datagram { destination: addr, source, payload: buf.to_vec() }).await;

        Ok(buf.len())
    }
}

/// The IPC endpoint's port for a KNX/IP DUT: injected frames are datagrams
/// for its sockets, captured frames the datagrams they send.
pub struct DatagramPort;

impl IpcPort for DatagramPort {
    type Outgoing = Datagram;

    // The routing server paces its frames (a busy server retries a few
    // milliseconds later), so the response to a restarting request can
    // leave after the request's step has drained.
    const EXIT_SETTLE_MS: u64 = 50;

    async fn deliver(&mut self, seq: u32, data: Vec<u8>) {
        let Some(datagram) = Datagram::decode(&data) else {
            log::warn!("IPC IP inject seq={}: not a datagram", seq);

            return;
        };

        let receivers: heapless::Vec<usize, MAX_SOCKETS> = SOCKETS.lock(|sockets| {
            sockets
                .borrow()
                .iter()
                .enumerate()
                .filter(|(_, socket)| socket.receives(datagram.destination))
                .map(|(index, _)| index)
                .collect()
        });
        log::debug!("IPC IP inject seq={}: {} to {:?}", seq, datagram.destination, receivers);

        for index in receivers {
            // A full inbox drops the datagram, as a full socket buffer does.
            if INBOXES[index].try_send(datagram.clone()).is_err() {
                log::warn!("IPC IP: socket {} dropped a datagram to {}", index, datagram.destination);
            }
        }
    }

    async fn wait_outgoing(&mut self) -> Datagram {
        OUTBOX.receive().await
    }

    fn try_outgoing(&mut self) -> Option<Datagram> {
        OUTBOX.try_receive().ok()
    }

    async fn capture(&mut self, datagram: Datagram) -> CapturedFrame {
        // UDP has no confirmation; the service type is unused for datagrams.
        CapturedFrame { service_type: 0, data: datagram.encode() }
    }
}
