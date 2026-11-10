//! KNX IP Secure routing (03/08/09 §2.2.2): every member of a secured
//! routing group shares one backbone key, and multicast SECURE_WRAPPERs
//! carry a group-wide 48-bit millisecond timer instead of a sequence
//! number. A receiver discards a frame whose timer value lags its own by
//! more than the latency tolerance, which is what makes a replay fail.
//!
//! The members keep their timers synchronised with TIMER_NOTIFY: a timer
//! only ever moves forward, to the greatest authentic value seen, and a
//! member that sees an outdated value answers with its own. [`McTimer`]
//! runs that state machine (§2.2.2.3.2) without a socket or a clock; the
//! connector feeds it datagrams and the time, and sends what it returns.
//!
//! The client keeps no timer across runs, so it starts at 0 and must learn
//! the group's time before it may send or deliver anything (§2.2.2.3.2.8):
//! it announces its timer at once, and the group answers the outdated
//! value with the current one, repeating the client's serial number and
//! message tag. That echo makes the timer authentic. Without an echo, the
//! greatest timer value seen within the acquisition window is taken.

use std::fmt;
use std::time::{Duration, Instant};

use zweidraehte_proto::crypto::ip_secure_ccm::{self, IpSecureNonce};
use zweidraehte_proto::messages::knxip::{SecureWrapper, SecureWrapperBuilder, TimerNotify, TimerNotifyBuilder};
use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};

/// Security parameters for a KNXnet/IP routing group.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RoutingSecurity {
    /// The group's Secure Backbone Key (PID_BACKBONE_KEY).
    pub backbone_key: [u8; 16],
    /// Frames lagging the local timer by more than this are replays
    /// (PID_MULTICAST_LATENCY_TOLERANCE).
    pub latency_tolerance: Duration,
    /// The common-case latency, a fraction of the latency tolerance
    /// (PID_SYNC_LATENCY_FRACTION).
    pub sync_latency_tolerance: Duration,
    /// The KNX serial number in the client's frames. It names the sender
    /// to the group, and a member's answer to an outdated timer repeats it.
    pub serial: [u8; 6],
}

impl RoutingSecurity {
    /// The default tolerances (2 s, and 10 % of it, §2.2.2.3.2.2) and a
    /// random serial number: the client is no commissioned device, and a
    /// serial of its own keeps its nonces apart from every other sender's.
    pub fn new(backbone_key: [u8; 16]) -> Self {
        let mut serial = [0u8; 6];
        getrandom::fill(&mut serial).expect("OS CSPRNG is available");
        Self::with_latency_tolerance(backbone_key, Duration::from_millis(2000), serial)
    }

    /// The tolerances for a group configured with `latency_tolerance`; the
    /// sync latency tolerance is the default 10 % of it.
    pub fn with_latency_tolerance(backbone_key: [u8; 16], latency_tolerance: Duration, serial: [u8; 6]) -> Self {
        Self { backbone_key, latency_tolerance, sync_latency_tolerance: latency_tolerance / 10, serial }
    }
}

/// Why an ETS keyring does not describe a secured routing group.
#[cfg(feature = "keyring")]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyringRoutingError {
    #[error("the keyring holds no backbone key")]
    NoBackboneKey,
    #[error("the keyring's routing multicast address '{0}' is not an IPv4 multicast address")]
    MulticastAddress(String),
}

#[cfg(feature = "keyring")]
impl RoutingSecurity {
    /// The secured routing group an ETS keyring describes: its backbone
    /// key and latency tolerance, and its multicast address, if recorded.
    pub fn from_keyring(
        keyring: &crate::security::Keyring,
    ) -> Result<(Self, Option<std::net::Ipv4Addr>), KeyringRoutingError> {
        let backbone = keyring.backbone.as_ref();
        let key = *backbone.and_then(|backbone| backbone.key()).ok_or(KeyringRoutingError::NoBackboneKey)?;

        let group = match backbone.and_then(|backbone| backbone.multicast_address.as_deref()) {
            Some(address) => Some(
                address
                    .parse::<std::net::Ipv4Addr>()
                    .ok()
                    .filter(std::net::Ipv4Addr::is_multicast)
                    .ok_or_else(|| KeyringRoutingError::MulticastAddress(address.to_owned()))?,
            ),
            None => None,
        };

        let mut security = Self::new(key);

        if let Some(latency) = backbone.and_then(|backbone| backbone.latency_ms) {
            security = Self::with_latency_tolerance(key, Duration::from_millis(latency.into()), security.serial);
        }

        Ok((security, group))
    }
}

impl fmt::Debug for RoutingSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutingSecurity")
            .field("backbone_key", &"<redacted>")
            .field("latency_tolerance", &self.latency_tolerance)
            .field("sync_latency_tolerance", &self.sync_latency_tolerance)
            .field("serial", &self.serial)
            .finish()
    }
}

/// The notify delays of §2.2.2.3.2.2, derived from the tolerances.
#[derive(Debug, Clone, Copy)]
struct Windows {
    periodic_keeper: (Duration, Duration),
    periodic_follower: (Duration, Duration),
    update_keeper: (Duration, Duration),
    update_follower: (Duration, Duration),
    /// How long the authenticity acquisition waits after the first frame:
    /// maxDelayTimeFollowerUpdateNotify + 2 × latencyTolerance.
    acquisition: Duration,
}

impl Windows {
    fn new(security: &RoutingSecurity) -> Self {
        let sync = security.sync_latency_tolerance;
        let min_periodic_keeper = Duration::from_secs(10);
        let max_periodic_keeper = min_periodic_keeper + 3 * sync;
        let min_periodic_follower = max_periodic_keeper + sync;
        let max_periodic_follower = min_periodic_follower + 10 * sync;

        let min_update_keeper = Duration::from_millis(100);
        let max_update_keeper = min_update_keeper + sync;
        let min_update_follower = max_update_keeper + sync;
        let max_update_follower = min_update_follower + 10 * sync;

        Self {
            periodic_keeper: (min_periodic_keeper, max_periodic_keeper),
            periodic_follower: (min_periodic_follower, max_periodic_follower),
            update_keeper: (min_update_keeper, max_update_keeper),
            update_follower: (min_update_follower, max_update_follower),
            acquisition: max_update_follower + 2 * security.latency_tolerance,
        }
    }
}

/// How a received timer value compares to the local one (Figure 10):
/// events E01–E04 for TIMER_NOTIFY, E05–E08 for SECURE_WRAPPER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Age {
    /// Ahead of the local timer (E01/E05).
    Newer,
    /// Within the sync latency tolerance (E02/E06).
    Fresh,
    /// Within the latency tolerance (E03/E07).
    Outdated,
    /// Beyond it: a replay (E04/E08).
    Replay,
}

/// The multicast timer and its synchronisation (§2.2.2.3.2).
pub(super) struct McTimer {
    security: RoutingSecurity,
    windows: Windows,
    /// mc_timer is `base` plus the time since `epoch`.
    base: u64,
    epoch: Instant,
    /// SCHED_UPDATE rather than SCHED_PERIODIC: an update notify answers
    /// the outdated frame whose serial number and tag are remembered.
    update: Option<([u8; 6], [u8; 2])>,
    time_keeper: bool,
    /// When the next TIMER_NOTIFY goes out (event E10).
    notify_at: Instant,
    /// The tag of the client's announcements until its timer is authentic.
    own_tag: [u8; 2],
    authentic: bool,
    /// When the acquisition ends without an echo; armed by the first frame
    /// sent or received.
    acquisition_ends: Option<Instant>,
    /// The client's last TIMER_NOTIFY, to tell it from the group's when
    /// multicast loopback returns it.
    last_notify: Option<[u8; 14]>,
    /// Fills a buffer with random octets; a fixed source in tests.
    random: fn(&mut [u8]),
}

impl McTimer {
    /// Start the synchronisation at `now`, with an immediate announcement:
    /// the client needs the group's time to send at all (§2.2.2.3.1.1 a).
    pub(super) fn start(security: RoutingSecurity, now: Instant, random: fn(&mut [u8])) -> Self {
        let mut own_tag = [0u8; 2];
        random(&mut own_tag);

        Self {
            windows: Windows::new(&security),
            security,
            base: 0,
            epoch: now,
            update: None,
            time_keeper: false,
            notify_at: now,
            own_tag,
            authentic: false,
            acquisition_ends: None,
            last_notify: None,
            random,
        }
    }

    /// Whether the timer is the group's, so frames may be sent and
    /// delivered (§2.2.2.3.2.8).
    pub(super) fn is_authentic(&self) -> bool {
        self.authentic
    }

    /// When [`poll`](Self::poll) next has something to do.
    pub(super) fn next_deadline(&self) -> Instant {
        self.acquisition_ends.map_or(self.notify_at, |ends| ends.min(self.notify_at))
    }

    /// Act on the time: end the acquisition, and return the TIMER_NOTIFY
    /// that is due, if any.
    pub(super) fn poll(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.acquisition_ends.is_some_and(|ends| ends <= now) {
            // Every newer value seen has been adopted (A1), so the timer
            // already holds the most recent one.
            log::debug!("Secure routing: no echo of the timer announcement; taking the group's latest timer");
            self.authentic = true;
            self.acquisition_ends = None;
        }

        if self.notify_at > now {
            return None;
        }

        // E10: A5 from SCHED_PERIODIC (own serial number), A6 from
        // SCHED_UPDATE (the outdated sender's); both then A8 + A3.
        let (serial, tag) = match self.update.take() {
            Some(remembered) => remembered,
            None if !self.authentic => (self.security.serial, self.own_tag),
            None => (self.security.serial, self.random_tag()),
        };

        let timer_value = seq_info(self.current(now));
        let mac = ip_secure_ccm::timer_notify_mac(&self.security.backbone_key, &timer_value, &serial, &tag);

        let mut identity = [0u8; 14];
        identity[..6].copy_from_slice(&timer_value);
        identity[6..12].copy_from_slice(&serial);
        identity[12..].copy_from_slice(&tag);
        self.last_notify = Some(identity);
        self.arm_acquisition(now);
        self.time_keeper = true;
        self.schedule_periodic(now);

        Some(packet(&TimerNotifyBuilder { timer_value, serial_number: serial, message_tag: tag, mac }))
    }

    /// A TIMER_NOTIFY arrived (events E01–E04).
    pub(super) fn on_timer_notify(&mut self, frame: &[u8], now: Instant) {
        let Ok(notify) = { frame }.parse::<TimerNotify>() else {
            log::debug!("Secure routing: malformed TIMER_NOTIFY discarded");

            return;
        };

        let key = &self.security.backbone_key;

        let (value, serial, tag) = (&notify.timer_value, &notify.serial_number, &notify.message_tag);
        if ip_secure_ccm::verify_timer_notify_mac(key, value, serial, tag, &notify.mac).is_err() {
            log::debug!("Secure routing: TIMER_NOTIFY failed authentication, discarded");

            return;
        }

        if self.last_notify.is_some_and(|sent| sent[..6] == *value && sent[6..12] == *serial && sent[12..] == *tag) {
            return;
        }

        let received = timer_value(value);
        self.arm_acquisition(now);

        // A member answering the announcement repeats its serial number
        // and tag with the group's time: the acquisition is complete.
        if !self.authentic && *serial == self.security.serial && *tag == self.own_tag {
            self.adopt(received, now);
            self.authentic = true;
            self.acquisition_ends = None;
            log::debug!("Secure routing: timer {received} authentic, echoed by the group");
        }

        match self.age(received, now) {
            // E01: A1 + A9 + A3; E02: A9 + A3. Both end in SCHED_PERIODIC.
            age @ (Age::Newer | Age::Fresh) => {
                if age == Age::Newer {
                    self.adopt(received, now);
                }

                self.time_keeper = false;
                self.update = None;
                self.schedule_periodic(now);
            }
            // E03: A0.
            Age::Outdated => {}
            // E04: A4 from SCHED_PERIODIC, A0 from SCHED_UPDATE.
            Age::Replay => self.schedule_update(*serial, *tag, now),
        }
    }

    /// A multicast SECURE_WRAPPER arrived (events E05–E08): the inner
    /// KNXnet/IP frame, if it is authentic, timely, not the client's own,
    /// and the timer is authentic.
    pub(super) fn unwrap(&mut self, frame: &[u8], now: Instant) -> Option<Vec<u8>> {
        let mut rest = frame;

        let Ok(wrapper) = rest.parse::<SecureWrapper>() else {
            log::debug!("Secure routing: malformed SECURE_WRAPPER discarded");

            return None;
        };

        // Multicast wrappers carry session 0000h (§2.2.1.4.5); the client's
        // own come back over multicast loopback.
        if wrapper.session_id != 0 || wrapper.serial_number == self.security.serial {
            return None;
        }

        let mut inner = rest[..wrapper.payload_len].to_vec();
        let mac: [u8; 16] = rest[wrapper.payload_len..wrapper.payload_len + 16].try_into().ok()?;

        let nonce = IpSecureNonce {
            seq_info: wrapper.seq_info,
            serial_number: wrapper.serial_number,
            message_tag: wrapper.message_tag,
        };

        let assoc = SecureWrapper::associated_data(0, wrapper.payload_len);
        if ip_secure_ccm::unwrap_secure(&self.security.backbone_key, &nonce, &assoc, &mut inner, &mac).is_err() {
            log::debug!("Secure routing: SECURE_WRAPPER failed authentication, discarded");

            return None;
        }

        // Even an outdated value feeds the state machine, so the MAC is
        // checked first (§2.2.1.3.3).
        let received = timer_value(&wrapper.seq_info);
        self.arm_acquisition(now);

        let accepted = match self.age(received, now) {
            // E05: A1 + A2 (+ A3 in SCHED_PERIODIC). A newer wrapper does
            // not end time keeping; only a TIMER_NOTIFY does (NOTE 2).
            Age::Newer => {
                self.adopt(received, now);
                self.reschedule_periodic(now);
                true
            }
            // E06: A2 (+ A3 in SCHED_PERIODIC).
            Age::Fresh => {
                self.reschedule_periodic(now);
                true
            }
            // E07: A2.
            Age::Outdated => true,
            // E08: A4 from SCHED_PERIODIC, A0 from SCHED_UPDATE; discarded.
            Age::Replay => {
                self.schedule_update(wrapper.serial_number, wrapper.message_tag, now);
                log::debug!("Secure routing: SECURE_WRAPPER with timer {received} is a replay, discarded");
                false
            }
        };

        (accepted && self.authentic).then_some(inner)
    }

    /// Wrap an outgoing KNXnet/IP routing frame (event E09). `None` until
    /// the timer is authentic.
    pub(super) fn wrap(&mut self, plain: &[u8], now: Instant) -> Option<Vec<u8>> {
        if !self.authentic {
            return None;
        }

        let seq_info = seq_info(self.current(now));

        // The tag tells apart two frames of one sender in one millisecond.
        let message_tag = self.random_tag();
        let nonce = IpSecureNonce { seq_info, serial_number: self.security.serial, message_tag };
        let assoc = SecureWrapper::associated_data(0, plain.len());
        let mut payload = plain.to_vec();
        let mac = ip_secure_ccm::wrap_secure(&self.security.backbone_key, &nonce, &assoc, &mut payload);
        self.arm_acquisition(now);

        // E09: A3 in SCHED_PERIODIC, A0 in SCHED_UPDATE (NOTE 3).
        self.reschedule_periodic(now);

        Some(packet(&SecureWrapperBuilder::new(0, seq_info, self.security.serial, message_tag, &payload, mac)))
    }

    fn current(&self, now: Instant) -> u64 {
        self.base + now.saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// A1, never decreasing the timer (§2.2.2.2.2).
    fn adopt(&mut self, value: u64, now: Instant) {
        if value > self.current(now) {
            self.base = value;
            self.epoch = now;
        }
    }

    /// Compare in signed arithmetic: early on, `mc_timer − tolerance` is
    /// negative, and saturating it at 0 would make fresh frames replays.
    fn age(&self, received: u64, now: Instant) -> Age {
        let (received, current) = (received as i128, self.current(now) as i128);

        if received > current {
            Age::Newer
        } else if received > current - self.security.sync_latency_tolerance.as_millis() as i128 {
            Age::Fresh
        } else if received > current - self.security.latency_tolerance.as_millis() as i128 {
            Age::Outdated
        } else {
            Age::Replay
        }
    }

    /// The acquisition window opens with the first frame sent or received.
    fn arm_acquisition(&mut self, now: Instant) {
        if !self.authentic && self.acquisition_ends.is_none() {
            self.acquisition_ends = Some(now + self.windows.acquisition);
        }
    }

    /// A3.
    fn schedule_periodic(&mut self, now: Instant) {
        let window = if self.time_keeper { self.windows.periodic_keeper } else { self.windows.periodic_follower };

        self.notify_at = now + self.random_delay(window);
    }

    /// A3, but only in SCHED_PERIODIC: a pending update notify stays.
    fn reschedule_periodic(&mut self, now: Instant) {
        if self.update.is_none() {
            self.schedule_periodic(now);
        }
    }

    /// A4 from SCHED_PERIODIC; in SCHED_UPDATE an update notify for an
    /// earlier outdated frame is already scheduled.
    fn schedule_update(&mut self, serial: [u8; 6], tag: [u8; 2], now: Instant) {
        if self.update.is_some() {
            return;
        }

        self.update = Some((serial, tag));

        let window = if self.time_keeper { self.windows.update_keeper } else { self.windows.update_follower };

        self.notify_at = now + self.random_delay(window);
    }

    fn random_delay(&self, (min, max): (Duration, Duration)) -> Duration {
        let mut bytes = [0u8; 4];
        (self.random)(&mut bytes);
        min + (max - min).mul_f64(f64::from(u32::from_be_bytes(bytes)) / f64::from(u32::MAX))
    }

    fn random_tag(&self) -> [u8; 2] {
        let mut tag = [0u8; 2];
        (self.random)(&mut tag);

        tag
    }
}

/// The OS random source for [`McTimer::start`].
pub(super) fn os_random(buffer: &mut [u8]) {
    getrandom::fill(buffer).expect("OS CSPRNG is available");
}

/// A timer value as 48-bit big-endian sequence information.
fn seq_info(value: u64) -> [u8; 6] {
    let bytes = value.to_be_bytes();
    bytes[2..].try_into().expect("the low six octets of a u64")
}

fn timer_value(seq_info: &[u8; 6]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[2..].copy_from_slice(seq_info);
    u64::from_be_bytes(bytes)
}

fn packet(builder: &impl SerializablePacket) -> Vec<u8> {
    let mut packet = vec![0u8; builder.bytes_len()];
    {
        let mut slice: &mut [u8] = &mut packet;
        slice.serialize(builder);
    }

    packet
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_proto::messages::knxip::{KNXnetIPServiceType, peek_service_type};

    const KEY: [u8; 16] = [0x85; 16];
    const CLIENT: [u8; 6] = [0x00, 0xFA, 0x00, 0x00, 0x00, 0x01];
    const MEMBER: [u8; 6] = [0x00, 0xFA, 0x00, 0x00, 0x00, 0x02];
    const MS: Duration = Duration::from_millis(1);

    /// A fixed random source: delays fall at 35 % of their window.
    fn fixed(buffer: &mut [u8]) {
        buffer.fill(0x5A);
    }

    fn timer(serial: [u8; 6], now: Instant) -> McTimer {
        McTimer::start(RoutingSecurity::with_latency_tolerance(KEY, 2000 * MS, serial), now, fixed)
    }

    /// A group member at `value`, already authentic.
    fn member(value: u64, now: Instant) -> McTimer {
        let mut member = timer(MEMBER, now);
        member.base = value;
        member.authentic = true;
        member.notify_at = now + Duration::from_secs(60);

        member
    }

    fn notify(value: u64, serial: [u8; 6], tag: [u8; 2]) -> Vec<u8> {
        let timer_value = seq_info(value);
        let mac = ip_secure_ccm::timer_notify_mac(&KEY, &timer_value, &serial, &tag);
        packet(&TimerNotifyBuilder { timer_value, serial_number: serial, message_tag: tag, mac })
    }

    fn parse(frame: &[u8]) -> TimerNotify {
        let notify = { frame }.parse::<TimerNotify>().expect("a TIMER_NOTIFY");
        let (value, serial, tag) = (&notify.timer_value, &notify.serial_number, &notify.message_tag);

        assert!(ip_secure_ccm::verify_timer_notify_mac(&KEY, value, serial, tag, &notify.mac).is_ok());

        notify
    }

    /// A ROUTING_INDICATION with an A_GroupValue_Write from 1.0.250.
    const ROUTED: [u8; 17] =
        [0x06, 0x10, 0x05, 0x30, 0x00, 0x11, 0x29, 0x00, 0xBC, 0xE0, 0x10, 0xFA, 0x00, 0x01, 0x01, 0x00, 0x81];

    #[test]
    fn the_group_echo_of_the_announcement_makes_the_timer_authentic() {
        let start = Instant::now();
        let mut client = timer(CLIENT, start);

        // The announcement goes out at once, with the client's timer.
        let announcement = client.poll(start).expect("an immediate TIMER_NOTIFY");
        let sent = parse(&announcement);

        assert_eq!((timer_value(&sent.timer_value), sent.serial_number), (0, CLIENT));
        assert!(!client.is_authentic());

        // Multicast loopback returns it; that proves nothing.
        client.on_timer_notify(&announcement, start + MS);

        assert!(!client.is_authentic());

        // A member answers the outdated value with the group's time,
        // repeating the client's serial number and tag (A6).
        client.on_timer_notify(&notify(500_000, CLIENT, sent.message_tag), start + 2 * MS);

        assert!(client.is_authentic());
        assert!(client.current(start + 2 * MS) >= 500_000);
    }

    #[test]
    fn without_an_echo_the_latest_timer_seen_is_taken_after_the_window() {
        let start = Instant::now();
        let mut client = timer(CLIENT, start);
        client.poll(start).expect("the announcement");

        client.on_timer_notify(&notify(80_000, MEMBER, [1, 2]), start + 10 * MS);

        assert!(!client.is_authentic());

        let window = Windows::new(&client.security).acquisition;

        assert!(client.poll(start + window - MS).is_none() && !client.is_authentic());

        client.poll(start + window);

        assert!(client.is_authentic());
        assert!(client.current(start + window) >= 80_000);
    }

    #[test]
    fn wrapped_frames_reach_another_member_only_once_both_timers_are_authentic() {
        let start = Instant::now();
        let mut client = timer(CLIENT, start);
        assert!(client.wrap(&ROUTED, start).is_none(), "nothing is sent before the timer is authentic");

        let mut sender = member(500_000, start);
        let wrapped = sender.wrap(&ROUTED, start).expect("an authentic member wraps");
        assert_eq!(peek_service_type(&wrapped), Ok(KNXnetIPServiceType::SecureWrapper));
        assert!(client.unwrap(&wrapped, start).is_none(), "withheld until authentic");

        client.authentic = true;

        let wrapped = sender.wrap(&ROUTED, start + MS).expect("an authentic member wraps");
        assert_eq!(client.unwrap(&wrapped, start + MS).as_deref(), Some(&ROUTED[..]));

        // The client's own wrappers come back over loopback and are dropped.
        let own = client.wrap(&ROUTED, start + 2 * MS).expect("authentic");
        assert!(client.unwrap(&own, start + 2 * MS).is_none());

        let mut receiver = member(0, start);
        assert_eq!(receiver.unwrap(&own, start + 2 * MS).as_deref(), Some(&ROUTED[..]));
    }

    #[test]
    fn a_replayed_wrapper_is_discarded_and_answered_with_the_current_time() {
        let start = Instant::now();
        let mut old = member(10_000, start);
        let replay = old.wrap(&ROUTED, start).expect("authentic");

        let mut client = timer(CLIENT, start);
        client.authentic = true;
        client.base = 100_000;
        client.notify_at = start + Duration::from_secs(60);

        assert!(client.unwrap(&replay, start).is_none());

        // E08 → A4: an update notify for the outdated sender is scheduled
        // within the follower update window, and repeats its serial number.
        let (min, max) = Windows::new(&client.security).update_follower;

        assert!(client.notify_at >= start + min && client.notify_at <= start + max);

        let answer = parse(&client.poll(client.notify_at).expect("the update notify"));
        assert_eq!(answer.serial_number, MEMBER);
        assert!(timer_value(&answer.timer_value) >= 100_000);
        assert!(client.time_keeper, "a device that answers becomes time keeper (A8)");
    }

    #[test]
    fn a_tampered_or_foreign_key_frame_is_ignored() {
        let start = Instant::now();
        let mut client = timer(CLIENT, start);
        client.authentic = true;

        let mut wrapped = member(0, start).wrap(&ROUTED, start).expect("authentic");
        let last = wrapped.len() - 1;
        wrapped[last] ^= 1;

        assert!(client.unwrap(&wrapped, start).is_none());

        let mut foreign = notify(900_000, MEMBER, [3, 4]);
        foreign[30] ^= 1;
        client.on_timer_notify(&foreign, start);

        assert!(client.current(start) < 900_000, "an unauthenticated timer value is not adopted");
    }

    #[test]
    fn a_newer_notify_makes_a_time_keeper_a_follower() {
        let start = Instant::now();
        let mut client = timer(CLIENT, start);
        client.poll(start).expect("the announcement");

        assert!(client.time_keeper);

        client.on_timer_notify(&notify(5_000, MEMBER, [5, 6]), start + MS);

        assert!(!client.time_keeper);

        let (min, max) = Windows::new(&client.security).periodic_follower;

        assert!(client.notify_at >= start + MS + min && client.notify_at <= start + MS + max);
    }
}
