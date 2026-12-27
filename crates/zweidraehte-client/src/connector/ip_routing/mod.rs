//! KNXnet/IP routing connector (03/08/05): the client joins the routing
//! multicast group and exchanges cEMI frames with every KNX IP device and
//! KNXnet/IP router on it, without a connection to any of them.
//!
//! Routing differs from tunnelling in three ways the driver must not see:
//!
//! - There is no interface. The client sends from an individual address of
//!   its own, chosen by the operator, and nothing reports a maximum APDU or
//!   a bus medium. KNX IP carries extended frames and KNXnet/IP routers
//!   route them like standard ones (03/08/05 §3.1), so the limit towards a
//!   device is its own maximum APDU.
//! - The routing services are unconfirmed. The driver waits for an
//!   L_Data.con of every frame it sends (a transport connection opens on
//!   the positive confirmation of its T_Connect), so the connector confirms
//!   a frame positively once it is on the network.
//! - Receivers that cannot keep up ask every sender to pause with
//!   ROUTING_BUSY. The connector follows that flow control (§2.3.5) before
//!   it sends; [`FlowControl`] holds its timing.
//!
//! A secured group (03/08/09 §2.2.2) wraps every routing indication in a
//! multicast SECURE_WRAPPER under the backbone key and synchronises a
//! group timer; [`secure`] holds that part. The connection then waits until
//! the client knows the group's time, since before that it may neither send
//! nor deliver anything.

mod secure;

#[cfg(feature = "keyring")]
pub use secure::KeyringRoutingError;
pub use secure::RoutingSecurity;

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::knxip::{
    KNXNETIP_HEADER_SIZE, KNXnetIPServiceType, RoutingBusy, RoutingIndicationBuilder, RoutingLostMessage,
    peek_service_type,
};
use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};

use self::secure::McTimer;
use crate::bus::{BusError as Error, BusResult as Result};
use crate::connector::{BusMedium, Captured, ConnectorInfo, KnxConnector};

/// The KNXnet/IP port, and the system setup multicast address every KNX IP
/// device listens on for system broadcasts (03/08/05 §2.3.2), which is
/// also the default routing multicast address.
pub const KNXNETIP_PORT: u16 = 3671;
pub const SYSTEM_SETUP_MULTICAST_ADDRESS: Ipv4Addr = Ipv4Addr::new(224, 0, 23, 12);

/// The largest APDU a KNX IP frame carries (an extended frame).
const MAX_APDU: u16 = 254;
/// Maximum size of a KNXnet/IP packet we expect to receive.
const MAX_PACKET_SIZE: usize = 512;

/// cEMI message codes the connector translates between: the driver sends
/// L_Data.req and expects L_Data.con; routing carries L_Data.ind.
const L_DATA_REQ: u8 = 0x11;
const L_DATA_IND: u8 = 0x29;
const L_DATA_CON: u8 = 0x2E;

/// Local interface and individual address used for KNXnet/IP routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingTarget {
    /// The individual address the client sends from.
    pub address: IndividualAddress,
    /// The routing multicast address of the KNX IP line.
    pub group: Ipv4Addr,
    /// The address of the host interface to route on; unspecified for the
    /// one the host's default multicast route names.
    pub interface: Ipv4Addr,
    /// The group's KNX IP Secure configuration, if routing is secured.
    pub security: Option<RoutingSecurity>,
}

impl RoutingTarget {
    /// Plain routing on the default multicast address, sending from
    /// `address`.
    pub fn new(address: IndividualAddress) -> Self {
        Self { address, group: SYSTEM_SETUP_MULTICAST_ADDRESS, interface: Ipv4Addr::UNSPECIFIED, security: None }
    }
}

/// The connector: a tokio I/O shell that executes [`RoutingState`]'s
/// decisions on the multicast socket.
pub struct IpRoutingConnector {
    socket: UdpSocket,
    state: RoutingState,
}

/// Everything routing decides without a socket: which datagrams become
/// frames for the driver, how a frame is sent and confirmed, and when.
struct RoutingState {
    target: RoutingTarget,
    flow: FlowControl,
    /// The group timer, if routing is secured.
    timer: Option<McTimer>,
    /// Received cEMI frames and local confirmations awaiting `recv_cemi`.
    inbox: VecDeque<Vec<u8>>,
    /// TIMER_NOTIFY frames to send to the routing group.
    outbox: VecDeque<Vec<u8>>,
    /// Whether frames from the target's own address are delivered too.
    keeps_own_frames: bool,
    /// Frames that routers reported as lost, until somebody asks.
    lost: u16,
}

impl IpRoutingConnector {
    /// Join the routing group and the system setup group on the target's
    /// interface, and send on it. A secured group is joined once the
    /// client's timer is authentic: at the latest after the acquisition
    /// window, about 6.6 s with the default tolerances (§2.2.2.3.2.8).
    pub async fn connect(target: RoutingTarget) -> Result<(Self, ConnectorInfo)> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;

        // Other KNX software on this host may already listen on the
        // KNXnet/IP port; the port is shared, as KNX IP devices share it.
        // macOS and the BSDs share a UDP port only with SO_REUSEPORT.
        socket.set_reuse_address(true)?;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        socket.set_reuse_port(true)?;

        // Multicast loopback stays on: a router or test device on this host
        // must receive what the client sends. The client's own frames come
        // back and are dropped by their source address.
        socket.set_multicast_loop_v4(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, KNXNETIP_PORT)).into())?;

        // Outgoing multicast follows the default route unless pinned
        // (IP_MULTICAST_IF); joining on an interface does not pin it.
        if !target.interface.is_unspecified() {
            socket.set_multicast_if_v4(&target.interface)?;
        }

        socket.join_multicast_v4(&target.group, &target.interface)?;

        if target.group != SYSTEM_SETUP_MULTICAST_ADDRESS {
            socket.join_multicast_v4(&SYSTEM_SETUP_MULTICAST_ADDRESS, &target.interface)?;
        }

        let socket = UdpSocket::from_std(socket.into())?;
        let info = ConnectorInfo::new(target.address, MAX_APDU).with_medium(Some(BusMedium::Ip)).with_routing(true);

        let mut connector = Self { socket, state: RoutingState::new(target, Instant::now()) };

        if target.security.is_some() {
            log::info!("Secure routing: acquiring the group's timer...");

            while !connector.state.timer.as_ref().is_some_and(McTimer::is_authentic) {
                connector.receive_or_tick().await?;
            }

            // Frames received meanwhile were withheld; nothing else waits.
            connector.state.inbox.clear();
        }

        Ok((connector, info))
    }

    /// Deliver frames from the target's own address too. They are echoes to a
    /// connector that sends; to one that only listens they come from another
    /// program under the same address.
    pub(super) fn keep_own_frames(&mut self) {
        self.state.keeps_own_frames = true;
    }

    /// The next frame, or a report of routers that lost some. Cancel-safe.
    pub(super) async fn recv_captured(&mut self) -> Result<Captured> {
        loop {
            if let Some(cemi) = self.state.inbox.pop_front() {
                return Ok(Captured::Frame(cemi));
            }

            if self.state.lost > 0 {
                return Ok(Captured::Lost(Some(std::mem::take(&mut self.state.lost))));
            }

            self.receive_or_tick().await?;
        }
    }

    /// Receive one datagram and act on it, or act on the group timer when
    /// it is due, then send what that produced. Cancel-safe: tokio's
    /// `recv_from` loses no datagram when dropped, and the timer's
    /// notifies wait in the outbox until sent.
    async fn receive_or_tick(&mut self) -> Result<()> {
        let mut buf = [0u8; MAX_PACKET_SIZE];
        let deadline = self.state.timer.as_ref().map(McTimer::next_deadline);
        let tick = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            received = self.socket.recv_from(&mut buf) => {
                let (len, _) = received?;
                self.state.handle_datagram(&buf[..len], Instant::now(), random_unit());
            }
            () = tick => {}
        }
        self.state.poll(Instant::now());
        self.flush().await
    }

    /// Send the group timer's notifies.
    async fn flush(&mut self) -> Result<()> {
        while let Some(packet) = self.state.outbox.front() {
            self.socket.send_to(packet, SocketAddrV4::new(self.state.target.group, KNXNETIP_PORT)).await?;
            self.state.outbox.pop_front();
        }

        Ok(())
    }
}

impl RoutingState {
    fn new(target: RoutingTarget, now: Instant) -> Self {
        Self {
            target,
            flow: FlowControl::default(),
            timer: target.security.map(|security| McTimer::start(security, now, secure::os_random)),
            inbox: VecDeque::new(),
            outbox: VecDeque::new(),
            keeps_own_frames: false,
            lost: 0,
        }
    }

    /// Act on one received datagram; `random` is a uniform number in
    /// [0, 1] for a busy's random wait.
    fn handle_datagram(&mut self, data: &[u8], now: Instant, random: f64) {
        let Some(timer) = &mut self.timer else {
            self.handle_routing(data, now, random);

            return;
        };

        match peek_service_type(data) {
            Ok(KNXnetIPServiceType::TimerNotify) => timer.on_timer_notify(data, now),
            Ok(KNXnetIPServiceType::SecureWrapper) => {
                if let Some(inner) = timer.unwrap(data, now) {
                    // Only the routing family travels wrapped on multicast
                    // (§2.2.1.4.5).
                    match peek_service_type(&inner) {
                        Ok(
                            KNXnetIPServiceType::RoutingIndication
                            | KNXnetIPServiceType::RoutingBusy
                            | KNXnetIPServiceType::RoutingLostMessage,
                        ) => self.handle_routing(&inner, now, random),
                        _ => log::debug!("Secure routing: wrapped non-routing frame discarded"),
                    }
                }
            }
            // A secured group carries no plain Routing.ind. System
            // broadcasts stay plain (03/02/06 §4.3.5.3.1), and so may the
            // flow-control frames, which carry no KNX data.
            Ok(KNXnetIPServiceType::RoutingIndication) => {
                log::debug!("Secure routing: plain ROUTING_INDICATION discarded");
            }
            _ => self.handle_routing(data, now, random),
        }
    }

    /// Act on the time: send the group timer's notifies when due.
    fn poll(&mut self, now: Instant) {
        if let Some(notify) = self.timer.as_mut().and_then(|timer| timer.poll(now)) {
            self.outbox.push_back(notify);
        }
    }

    /// Wrap a routing indication for a secured group, just before it is
    /// sent, so its timer value is current. System broadcasts stay plain.
    fn seal(&mut self, packet: Vec<u8>, now: Instant) -> Vec<u8> {
        let Some(timer) = &mut self.timer else { return packet };

        if peek_service_type(&packet) != Ok(KNXnetIPServiceType::RoutingIndication) {
            return packet;
        }

        timer.wrap(&packet, now).expect("connect returns once the timer is authentic, and it stays so")
    }

    /// Act on one plain routing frame.
    fn handle_routing(&mut self, data: &[u8], now: Instant, random: f64) {
        match peek_service_type(data) {
            // A system broadcast arrives as ROUTING_SYSTEM_BROADCAST with the
            // same payload as an indication.
            Ok(KNXnetIPServiceType::RoutingIndication | KNXnetIPServiceType::RoutingSystemBroadcast) => {
                let Some(cemi) = data.get(KNXNETIP_HEADER_SIZE..) else { return };

                if cemi.first() == Some(&L_DATA_IND)
                    && (self.keeps_own_frames || source(cemi) != Some(self.target.address))
                {
                    self.inbox.push_back(cemi.to_vec());
                }
            }
            // A busy with a routing busy control field other than 0000h is
            // meant for selected devices; a device that does not interpret
            // the field pauses all the same (§2.3.5).
            Ok(KNXnetIPServiceType::RoutingBusy) => match { data }.parse::<RoutingBusy>() {
                Ok(busy) => self.flow.on_busy(now, Duration::from_millis(u64::from(busy.wait_time)), random),
                Err(_) => log::debug!("Ignoring malformed ROUTING_BUSY: {data:02X?}"),
            },
            Ok(KNXnetIPServiceType::RoutingLostMessage) => {
                if let Ok(lost) = { data }.parse::<RoutingLostMessage>() {
                    log::warn!("A KNXnet/IP router lost {} frames towards KNX", lost.lost_message_count);
                    self.lost = self.lost.saturating_add(lost.lost_message_count);
                }
            }
            _ => {}
        }
    }

    /// The routing datagram that carries the driver's L_Data.req `cemi`,
    /// and the group it goes to. Routing carries L_Data.ind; a system
    /// broadcast goes as ROUTING_SYSTEM_BROADCAST to the system setup
    /// multicast address, whatever the routing multicast address
    /// (03/08/05 §2.3.2).
    fn outgoing(&self, cemi: &[u8]) -> Result<(Vec<u8>, Ipv4Addr)> {
        if cemi.first() != Some(&L_DATA_REQ) {
            return Err(Error::Unsupported("routing sends only L_Data.req frames"));
        }

        let mut indication = cemi.to_vec();
        indication[0] = L_DATA_IND;

        let (service, group) = if is_system_broadcast(&indication) {
            (KNXnetIPServiceType::RoutingSystemBroadcast, SYSTEM_SETUP_MULTICAST_ADDRESS)
        } else {
            (KNXnetIPServiceType::RoutingIndication, self.target.group)
        };

        let builder = RoutingIndicationBuilder::new(&indication);
        let mut packet = vec![0u8; builder.bytes_len()];
        {
            let mut slice: &mut [u8] = &mut packet;
            slice.serialize(&builder);
        }

        // The two services share their payload; only the service type
        // differs.
        packet[2..4].copy_from_slice(&u16::from(service).to_be_bytes());

        Ok((packet, group))
    }

    /// The frame is on the network: queue its positive L_Data.con
    /// (Control Field 1, bit 0 clear).
    fn confirm(&mut self, cemi: &[u8]) {
        let mut confirmation = cemi.to_vec();
        confirmation[0] = L_DATA_CON;

        let control1 = 2 + usize::from(confirmation[1]);

        if let Some(control1) = confirmation.get_mut(control1) {
            *control1 &= !0x01;
        }

        self.inbox.push_back(confirmation);
    }
}

/// The source address of a cEMI L_Data frame.
fn source(cemi: &[u8]) -> Option<IndividualAddress> {
    let at = 2 + usize::from(*cemi.get(1)?) + 2;
    let bytes = cemi.get(at..at + 2)?;

    Some(IndividualAddress::from_bytes(bytes))
}

/// Whether a cEMI L_Data frame is a system broadcast: a group destination
/// with the broadcast bit (Control Field 1, bit 4) clear.
fn is_system_broadcast(cemi: &[u8]) -> bool {
    let additional = cemi.get(1).map_or(0, |length| usize::from(*length));

    match (cemi.get(2 + additional), cemi.get(3 + additional)) {
        (Some(control1), Some(control2)) => control2 & 0x80 != 0 && control1 & 0x10 == 0,
        _ => false,
    }
}

/// A uniform random number in [0, 1] for the random part of the wait.
fn random_unit() -> f64 {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).expect("OS CSPRNG is available");
    f64::from(u16::from_be_bytes(bytes)) / f64::from(u16::MAX)
}

impl KnxConnector for IpRoutingConnector {
    async fn send_cemi(&mut self, cemi: &[u8]) -> Result<()> {
        let (packet, group) = self.state.outgoing(cemi)?;

        // Flow control first; ROUTING_BUSY arriving meanwhile extends the
        // wait.
        loop {
            let now = Instant::now();

            let at = self.state.flow.earliest_send(now);
            if at <= now {
                break;
            }

            tokio::select! {
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(at)) => {}
                received = self.receive_or_tick() => received?,
            }
        }

        let packet = self.state.seal(packet, Instant::now());
        self.socket.send_to(&packet, SocketAddrV4::new(group, KNXNETIP_PORT)).await?;
        self.state.flow.on_sent(Instant::now());
        self.state.confirm(cemi);

        Ok(())
    }

    async fn recv_cemi(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(cemi) = self.state.inbox.pop_front() {
                return Ok(cemi);
            }

            self.receive_or_tick().await?;
        }
    }

    async fn close(&mut self) -> Result<()> {
        // Routing holds no connection; leaving the groups is the socket's
        // close.
        Ok(())
    }
}

// ================================================================================
// Flow control (03/08/05 §2.3.5)
// ================================================================================

/// When the client may send its next ROUTING_INDICATION.
///
/// A ROUTING_BUSY stops sending for its wait time `tw`; a later one before
/// that time ends keeps the later end. Sending resumes after a further
/// random `trandom` in `0…N × 50 ms`, then for `tslowduration = N × 100 ms`
/// frames are at least `tslow = 5 ms` apart. N counts busy frames that
/// arrive at least 10 ms after the previous one, and drops by one every
/// `tbd = 5 ms` once the slow phase is over.
#[derive(Debug, Default)]
struct FlowControl {
    /// Busy frames counted (N).
    busy_count: u32,
    last_busy: Option<Instant>,
    /// When the busy wait `tw` ends.
    blocked_until: Option<Instant>,
    /// When sending resumes: `tw` plus `trandom`.
    resume_at: Option<Instant>,
    /// When the slow phase ends; afterwards, N decays from here.
    slow_until: Option<Instant>,
    last_sent: Option<Instant>,
}

const BUSY_COUNT_INTERVAL: Duration = Duration::from_millis(10);
const RANDOM_WAIT_STEP: Duration = Duration::from_millis(50);
const SLOW_DURATION_STEP: Duration = Duration::from_millis(100);
const SLOW_SPACING: Duration = Duration::from_millis(5);
const BUSY_DECAY: Duration = Duration::from_millis(5);

impl FlowControl {
    /// A ROUTING_BUSY with wait time `wait` arrived at `now`; `random` is a
    /// uniform number in [0, 1].
    fn on_busy(&mut self, now: Instant, wait: Duration, random: f64) {
        self.decay(now);

        if self.last_busy.is_none_or(|last| now.duration_since(last) >= BUSY_COUNT_INTERVAL) {
            self.busy_count += 1;
        }

        self.last_busy = Some(now);

        let blocked_until = (now + wait).max(self.blocked_until.filter(|until| *until > now).unwrap_or(now));
        self.blocked_until = Some(blocked_until);

        let resume_at = blocked_until + RANDOM_WAIT_STEP.mul_f64(random * f64::from(self.busy_count));
        self.resume_at = Some(resume_at);
        self.slow_until = Some(resume_at + SLOW_DURATION_STEP * self.busy_count);
    }

    /// A frame was sent at `now`.
    fn on_sent(&mut self, now: Instant) {
        self.last_sent = Some(now);
    }

    /// The earliest time from `now` on at which the next frame may go out.
    fn earliest_send(&mut self, now: Instant) -> Instant {
        self.decay(now);

        if let Some(resume_at) = self.resume_at.filter(|at| *at > now) {
            return resume_at;
        }

        match (self.slow_until, self.last_sent) {
            (Some(slow_until), Some(last_sent)) if now < slow_until => now.max(last_sent + SLOW_SPACING),
            _ => now,
        }
    }

    /// Count N down by one for every `tbd` since the slow phase ended.
    fn decay(&mut self, now: Instant) {
        let Some(slow_until) = self.slow_until.filter(|until| *until < now) else { return };

        let steps = (now.duration_since(slow_until).as_millis() / BUSY_DECAY.as_millis()) as u32;
        self.busy_count = self.busy_count.saturating_sub(steps);
        self.slow_until = Some(slow_until + BUSY_DECAY * steps);

        if self.busy_count == 0 {
            *self = Self { last_sent: self.last_sent, last_busy: self.last_busy, ..Self::default() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn a_busy_stops_sending_for_its_wait_and_the_random_part() {
        let start = Instant::now();
        let mut flow = FlowControl::default();

        assert_eq!(flow.earliest_send(start), start);

        // N = 1: the random part is at most 50 ms; half of it here.
        flow.on_busy(start, 40 * MS, 0.5);

        assert_eq!(flow.earliest_send(start), start + 65 * MS);

        // A shorter wait from a second busy within 10 ms keeps the end and N.
        flow.on_busy(start + 5 * MS, 20 * MS, 0.5);

        assert_eq!(flow.busy_count, 1);
        assert_eq!(flow.earliest_send(start + 5 * MS), start + 65 * MS);
    }

    #[test]
    fn after_a_busy_frames_are_paced_for_the_slow_duration() {
        let start = Instant::now();
        let mut flow = FlowControl::default();
        flow.on_busy(start, 20 * MS, 0.0);

        // Resume at 20 ms; slow phase until 120 ms (N = 1).
        let resumed = start + 20 * MS;
        assert_eq!(flow.earliest_send(resumed), resumed);

        flow.on_sent(resumed);

        assert_eq!(flow.earliest_send(resumed + MS), resumed + 5 * MS);

        // After the slow phase N decays and sending is unpaced.
        let later = start + 130 * MS;
        assert_eq!(flow.earliest_send(later), later);
        assert_eq!(flow.busy_count, 0);
    }

    #[test]
    fn busy_frames_10_ms_apart_raise_n_and_the_waits_it_scales() {
        let start = Instant::now();
        let mut flow = FlowControl::default();
        flow.on_busy(start, 20 * MS, 1.0);
        flow.on_busy(start + 15 * MS, 20 * MS, 1.0);

        assert_eq!(flow.busy_count, 2);

        // tw ends at 35 ms; trandom = 2 × 50 ms.
        assert_eq!(flow.earliest_send(start + 15 * MS), start + 135 * MS);
        assert_eq!(flow.slow_until, Some(start + 335 * MS));
    }

    /// 1.0.250 sends A_IndividualAddress_Read (system broadcast) and a
    /// connected frame to 1.1.1; L_Data.req, no additional information.
    const SYSTEM_BROADCAST: [u8; 11] = [L_DATA_REQ, 0, 0xA0, 0xE0, 0x10, 0xFA, 0, 0, 1, 0x01, 0x00];
    const INDIVIDUAL: [u8; 10] = [L_DATA_REQ, 0, 0xB0, 0x60, 0x10, 0xFA, 0x11, 0x01, 0, 0x80];

    fn state() -> RoutingState {
        let mut target = RoutingTarget::new(IndividualAddress::new(1, 0, 250));
        target.group = Ipv4Addr::new(239, 192, 0, 1);
        RoutingState::new(target, Instant::now())
    }

    #[test]
    fn a_frame_goes_out_as_an_indication_and_is_confirmed_locally() {
        let mut state = state();
        let (packet, group) = state.outgoing(&INDIVIDUAL).expect("an L_Data.req is sent");

        assert_eq!(group, Ipv4Addr::new(239, 192, 0, 1));
        assert_eq!(packet[..6], [0x06, 0x10, 0x05, 0x30, 0x00, 16]);
        assert_eq!(packet[6], L_DATA_IND);
        assert_eq!(packet[7..], INDIVIDUAL[1..]);

        state.confirm(&[L_DATA_REQ, 0, 0xB1, 0x60, 0x10, 0xFA, 0x11, 0x01, 0, 0x80]);
        let confirmation = state.inbox.pop_front().expect("a confirmation is queued");
        assert_eq!(confirmation[0], L_DATA_CON);
        assert_eq!(confirmation[2], 0xB0);

        assert!(state.outgoing(&[0x2B, 0]).is_err());
    }

    #[test]
    fn a_system_broadcast_goes_to_the_system_setup_address() {
        let (packet, group) = state().outgoing(&SYSTEM_BROADCAST).expect("an L_Data.req is sent");

        assert_eq!(group, SYSTEM_SETUP_MULTICAST_ADDRESS);
        assert_eq!(packet[2..4], [0x05, 0x33]);
    }

    #[test]
    fn indications_from_others_reach_the_driver_and_a_busy_pauses_sending() {
        let mut state = state();
        let now = Instant::now();
        let from = |source: [u8; 2], service: [u8; 2]| {
            let mut packet = vec![0x06, 0x10, service[0], service[1], 0, 16, L_DATA_IND, 0, 0xB0, 0x60];
            packet.extend_from_slice(&source);
            packet.extend_from_slice(&[0x10, 0xFA, 0, 0xC2]);

            packet
        };
        state.handle_datagram(&from([0x11, 0x01], [0x05, 0x30]), now, 0.0);
        state.handle_datagram(&from([0x11, 0x01], [0x05, 0x33]), now, 0.0);

        // Its own frames come back over multicast loopback.
        state.handle_datagram(&from([0x10, 0xFA], [0x05, 0x30]), now, 0.0);

        assert_eq!(state.inbox.len(), 2);

        // To one that only listens they are not its own.
        state.keeps_own_frames = true;
        state.handle_datagram(&from([0x10, 0xFA], [0x05, 0x30]), now, 0.0);
        assert_eq!(state.inbox.len(), 3);

        // ROUTING_LOST_MESSAGE, 5 frames; two reports add up.
        for _ in 0..2 {
            state.handle_datagram(&[0x06, 0x10, 0x05, 0x31, 0x00, 0x0A, 0x04, 0x00, 0x00, 5], now, 0.0);
        }
        assert_eq!(state.lost, 10);

        // ROUTING_BUSY, wait time 30 ms, control field 0000h.
        state.handle_datagram(&[0x06, 0x10, 0x05, 0x32, 0x00, 0x0C, 0x06, 0x00, 0x00, 30, 0x00, 0x00], now, 0.0);

        assert_eq!(state.flow.earliest_send(now), now + 30 * MS);
    }

    #[test]
    fn system_broadcasts_are_told_from_broadcasts_by_control_field_1() {
        // L_Data.req, no additional info, system broadcast vs broadcast.
        let system = [L_DATA_REQ, 0, 0xA0, 0xE0, 0x11, 0xFA, 0, 0, 1, 0, 0];
        let broadcast = [L_DATA_REQ, 0, 0xB0, 0xE0, 0x11, 0xFA, 0, 0, 1, 0, 0];
        let individual = [L_DATA_REQ, 0, 0xA0, 0x60, 0x11, 0xFA, 0x11, 0x01, 1, 0, 0];

        assert!(is_system_broadcast(&system));
        assert!(!is_system_broadcast(&broadcast));
        assert!(!is_system_broadcast(&individual));
        assert_eq!(source(&system), Some(IndividualAddress::new(1, 1, 250)));
    }

    #[test]
    fn a_secured_group_carries_routing_indications_wrapped_and_system_broadcasts_plain() {
        use zweidraehte_proto::crypto::ip_secure_ccm::{self, IpSecureNonce};
        use zweidraehte_proto::messages::knxip::{
            SecureWrapper, SecureWrapperBuilder, TimerNotify, TimerNotifyBuilder,
        };

        const KEY: [u8; 16] = [0x85; 16];
        const CLIENT: [u8; 6] = [0x00, 0xFA, 0, 0, 0, 0x01];
        const MEMBER: [u8; 6] = [0x00, 0xFA, 0, 0, 0, 0x02];
        fn bytes(builder: &impl SerializablePacket) -> Vec<u8> {
            let mut packet = vec![0u8; builder.bytes_len()];
            { &mut packet[..] }.serialize(builder);

            packet
        }

        let now = Instant::now();

        let mut target = RoutingTarget::new(IndividualAddress::new(1, 0, 250));
        target.security = Some(RoutingSecurity::with_latency_tolerance(KEY, Duration::from_secs(2), CLIENT));

        let mut state = RoutingState::new(target, now);

        // The announcement, answered by a member with the group's time.
        state.poll(now);
        let announcement = state.outbox.pop_front().expect("an immediate TIMER_NOTIFY");
        let tag = { &announcement[..] }.parse::<TimerNotify>().expect("a TIMER_NOTIFY").message_tag;

        let group_time = [0, 0, 0, 0x07, 0xA1, 0x20];
        let mac = ip_secure_ccm::timer_notify_mac(&KEY, &group_time, &CLIENT, &tag);
        let echo = TimerNotifyBuilder { timer_value: group_time, serial_number: CLIENT, message_tag: tag, mac };
        state.handle_datagram(&bytes(&echo), now, 0.0);

        assert!(state.timer.as_ref().is_some_and(McTimer::is_authentic));

        // A plain indication from 1.1.1 is no member's; a wrapped one is.
        let mut plain = vec![0x06, 0x10, 0x05, 0x30, 0, 16, L_DATA_IND, 0, 0xB0, 0x60, 0x11, 0x01, 0x10, 0xFA, 0, 0xC2];
        state.handle_datagram(&plain, now, 0.0);

        assert!(state.inbox.is_empty());

        let nonce = IpSecureNonce { seq_info: group_time, serial_number: MEMBER, message_tag: [7, 7] };
        let assoc = SecureWrapper::associated_data(0, plain.len());
        let mac = ip_secure_ccm::wrap_secure(&KEY, &nonce, &assoc, &mut plain);
        let wrapper = SecureWrapperBuilder::new(0, group_time, MEMBER, [7, 7], &plain, mac);
        state.handle_datagram(&bytes(&wrapper), now, 0.0);

        assert_eq!(state.inbox.pop_front().map(|cemi| cemi[0]), Some(L_DATA_IND));

        let (packet, _) = state.outgoing(&INDIVIDUAL).expect("an L_Data.req is sent");

        assert_eq!(state.seal(packet, now)[2..4], [0x09, 0x50]);

        let (packet, group) = state.outgoing(&SYSTEM_BROADCAST).expect("an L_Data.req is sent");

        assert_eq!((group, &state.seal(packet, now)[2..4]), (SYSTEM_SETUP_MULTICAST_ADDRESS, &[0x05, 0x33][..]));
    }
}
