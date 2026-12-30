//! The capture against a tunnelling server on the loopback interface.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Instant;

use zweidraehte_client::{BusMedium, Direction, GroupAddress, IndividualAddress, KnxBus, SecuredServices};
use zweidraehte_dissect::{Dissector, Keys, Value};
use zweidraehte_download::access::Credential;
use zweidraehte_inspect::{Findings, InProgrammingMode, MemoryService, Presence, Reading};
use zweidraehte_project::ProjectStore;
use zweidraehte_proto::crypto::ccm;
use zweidraehte_proto::messages::apdu::secure::{self, SyncReqRef};
use zweidraehte_proto::messages::knxip::substructs::{CRD, CRI, HPAI, TunnelingCRD, TunnelingLayer};
use zweidraehte_proto::messages::knxip::{
    ConnectRequest, ConnectResponseBuilder, ConnectionStatus, DisconnectRequestBuilder, DisconnectResponseBuilder,
    KNXnetIPServiceType, TunnelingAckBuilder, TunnelingFeatureResponseBuilder, TunnelingRequest,
    TunnelingRequestBuilder, peek_service_type, tunneling_feature_id,
};
use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};
use zweidraehte_util::secret::SecretBytes;

use super::*;
use crate::fixture::bench;

const CHANNEL: u8 = 7;
/// Far more than any step takes. Only a test that fails waits for it.
const PATIENCE: Duration = Duration::from_secs(20);

/// `A_GroupValue_Write` 1 from 1.1.5 to 1/2/3.
const TELEGRAM: [u8; 11] = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x81];
/// An acknowledgement in bus monitor mode, after which frames were lost.
const ACKNOWLEDGE_AFTER_A_GAP: [u8; 6] = [0x2B, 0x03, 0x03, 0x01, 0x08, 0xCC];

/// What the server says of itself: an APDU of 254 octets, and mask 07B0h, which
/// is on TP1.
const FEATURES: [(u8, [u8; 2]); 2] = [
    (tunneling_feature_id::MAX_APDU_LENGTH, [0x00, 0xFE]),
    (tunneling_feature_id::HOST_DEVICE_DESCRIPTOR_TYPE_0, [0x07, 0xB0]),
];

/// What the server does with one connection request.
enum Answer {
    Refuse(ConnectionStatus),
    /// Deliver the frames, then end the connection from its side.
    Vanish(Vec<Vec<u8>>),
    /// Deliver the frames, and keep the connection until the client ends it.
    Stay(Vec<Vec<u8>>),
    /// Take the connection, and answer nothing after that.
    Ignore,
    /// Confirm as many telegrams of the client as there are items, each
    /// followed by the answer of a device if there is one. Then stay.
    Confirm(Vec<Option<Vec<u8>>>),
    /// Confirm all telegrams, and have a [`SmallDevice`] on the bus.
    Converse(SmallDevice),
}

/// A device that holds a connection, and has nothing but a device object with
/// its type.
#[derive(Default)]
struct SmallDevice {
    next: u8,
    /// It takes a connection, and says nothing.
    is_mute: bool,
    /// It has Data Secure, and answers a synchronisation under its tool key.
    secured: Option<SecuredDevice>,
}

/// What a [`SmallDevice`] with Data Secure knows.
struct SecuredDevice {
    key: [u8; 16],
    serial: [u8; 6],
    /// The sequence number of what it sends next.
    sends: u64,
    /// The lowest one that it takes from us.
    takes: u64,
}

impl SecuredDevice {
    /// The S-A_Sync_Res to a cEMI message with an S-A_Sync_Req (03/03/07
    /// §5.3.2), as its `numbered` telegram on the connection.
    fn synchronize(&self, telegram: &[u8], numbered: u8) -> Vec<u8> {
        // The parts of the frame are in another order than in cEMI.
        let request = [&telegram[2..3], &telegram[4..8], &telegram[3..4], &telegram[9..]].concat();
        let request = SyncReqRef::parse(&request).expect("an S-A_Sync_Req");
        assert_eq!(request.knx_serial_number(), self.serial);
        let mut challenge: [u8; 6] = request.challenge().try_into().expect("a challenge has 6 octets");
        ccm::verify_and_decrypt_sync_req(
            &self.key,
            &request.ccm_context(),
            request.scf_byte(),
            &self.serial,
            &mut challenge,
            &request.mac(),
        )
        .expect("it is secured with the tool key");

        const TOOL_KEY_SYNC_RESPONSE: u8 = 0x93;
        let random = [0xAA; 6];
        let (ours, theirs) = (request.src(), u16::from_be_bytes([telegram[6], telegram[7]]));
        // 48 bits each.
        let mut numbers = [&self.sends.to_be_bytes()[2..], &self.takes.to_be_bytes()[2..]].concat();
        let mac = ccm::encrypt_and_mac_sync_res(
            &self.key,
            &random,
            theirs,
            ours,
            0,
            u16::from_be_bytes([numbered | 0x03, 0xF1]),
            TOOL_KEY_SYNC_RESPONSE,
            &mut numbers,
        );

        let mut response = [0; secure::sync::FRAME_LEN];
        let end = secure::build_sync_response(
            &mut response,
            0x30,
            theirs,
            ours,
            0x60,
            numbered,
            TOOL_KEY_SYNC_RESPONSE,
            &std::array::from_fn(|at| challenge[at] ^ random[at]),
            numbers[..6].try_into().expect("6 octets"),
            numbers[6..].try_into().expect("6 octets"),
        );
        response[end..].copy_from_slice(&mac);

        let length = response.len() as u8 - 7;
        [&[0x29, 0, response[0], response[5]], &response[1..5], &[length], &response[6..]].concat()
    }
}

/// `A_IndividualAddress_Read`, a broadcast.
const ADDRESS_READ: [u8; 2] = [0x01, 0x00];

impl SmallDevice {
    /// What it says to a cEMI message with a standard frame.
    fn answer(&mut self, telegram: &[u8]) -> Vec<Vec<u8>> {
        let send = |tpdu: &[u8]| {
            let head = [0x29, 0x00, 0xB0, 0x60, telegram[6], telegram[7], 0x11, 0xFA, tpdu.len() as u8 - 1];

            [&head[..], tpdu].concat()
        };

        let (control, data) = (telegram[9], telegram.get(11..).unwrap_or_default());
        if control == 0x80 {
            self.next = 0;
        }
        // Its programming mode is on. It is too old to give its serial number.
        if telegram[9..] == ADDRESS_READ {
            return vec![vec![0x29, 0x00, 0xB0, 0xE0, 0x11, 0x05, 0x00, 0x00, 0x01, 0x01, 0x40]];
        }
        if self.is_mute || control & 0xC0 != 0x40 {
            return Vec::new();
        }

        let apci = u16::from(control & 0x03) << 8 | u16::from(telegram[10]);
        if let (0x3F1, Some(secured)) = (apci, &self.secured) {
            let response = secured.synchronize(telegram, 0x40 | self.next << 2);
            self.next = (self.next + 1) % 16;

            return vec![send(&[0xC2 | control & 0x3C]), response];
        }
        let (response, data): (u16, Vec<u8>) = match (apci, data) {
            (0x300, _) => (0x340, vec![0x07, 0xB0]),
            (0x3D5, [0, 1, 0x10, 1]) => (0x3D6, vec![0, 1, 0x10, 1, 0, 0]),
            (0x3D5, [object, property, _, start]) => (0x3D6, vec![*object, *property, 0, *start]),
            (0x3D8, [0, 0, 0]) => (0x3D9, vec![0, 1, 0, 0x04, 0, 1, 0x30]),
            (0x3D8, [object, property, index]) => (0x3D9, vec![*object, *property, *index, 0, 0, 0, 0]),
            _ => return vec![send(&[0x81])],
        };

        let [high, low] = response.to_be_bytes();
        let numbered = 0x40 | self.next << 2 | high;
        self.next = (self.next + 1) % 16;

        vec![send(&[0xC2 | control & 0x3C]), send(&[&[numbered, low], &data[..]].concat())]
    }
}

fn octets(packet: &impl SerializablePacket) -> Vec<u8> {
    let mut octets = vec![0; packet.bytes_len()];
    let mut slice: &mut [u8] = &mut octets;
    slice.serialize(packet);

    octets
}

/// A server that gives `answers` one after the other, and ends after the last.
/// Its thread returns the layers that were asked for, once every connection it
/// was to keep is closed by the client.
fn serve(answers: Vec<Answer>) -> (BusTarget, JoinHandle<Vec<TunnelingLayer>>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback socket");
    socket.set_read_timeout(Some(PATIENCE)).expect("a timeout can be set");
    let SocketAddr::V4(at) = socket.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

    let serving = std::thread::spawn(move || {
        let here = HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() };
        let mut layers = Vec::new();

        for answer in answers {
            let (request, client) = wait_for(&socket, KNXnetIPServiceType::ConnectRequest);
            let connect = { &request[..] }.parse::<ConnectRequest>().expect("a CONNECT_REQUEST");
            let CRI::Tunnel(tunnel) = connect.cri else { panic!("a tunnel") };
            layers.push(tunnel.knx_layer);

            let send = |packet: Vec<u8>| {
                socket.send_to(&packet, client).expect("the client is on this machine");
            };
            let ignores = matches!(answer, Answer::Ignore);
            let mut device = None;
            let (frames, confirmed, stays) = match answer {
                Answer::Refuse(status) => {
                    send(octets(&ConnectResponseBuilder::new(0, status, here, None)));
                    continue;
                }
                Answer::Ignore => (Vec::new(), Vec::new(), true),
                Answer::Vanish(frames) => (frames, Vec::new(), false),
                Answer::Stay(frames) => (frames, Vec::new(), true),
                Answer::Confirm(answers) => (Vec::new(), answers, true),
                Answer::Converse(small) => {
                    device = Some(small);
                    (Vec::new(), Vec::new(), true)
                }
            };

            let crd = CRD::Tunnel(TunnelingCRD::new(IndividualAddress::new(1, 1, 250)));
            send(octets(&ConnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError, here, Some(crd))));

            // A client that may send asks for the APDU length and the medium
            // first, and has a connection only then. The answers count as
            // frames do.
            let mut answered = 0;
            if tunnel.knx_layer == TunnelingLayer::LinkLayer {
                for (feature, value) in FEATURES {
                    wait_for(&socket, KNXnetIPServiceType::TunnelingFeatureGet);
                    let response =
                        TunnelingFeatureResponseBuilder::with_value(CHANNEL, answered, feature, 0x00, &value);
                    send(octets(&response));
                    wait_for(&socket, KNXnetIPServiceType::TunnelingAck);
                    answered += 1;
                }
            }

            if ignores {
                continue;
            }

            for (sequence, frame) in (answered..).zip(&frames) {
                send(octets(&TunnelingRequestBuilder::with_payload(CHANNEL, sequence, frame)));
                wait_for(&socket, KNXnetIPServiceType::TunnelingAck);
            }

            for answer in confirmed {
                let (request, _) = wait_for(&socket, KNXnetIPServiceType::TunnelingRequest);
                let mut telegram = &request[..];
                let header = telegram.parse::<TunnelingRequest>().expect("a TUNNELING_REQUEST");
                let no_error = ConnectionStatus::NoError;
                send(octets(&TunnelingAckBuilder::new(CHANNEL, header.sequence_counter, no_error)));

                let mut confirmation = telegram.to_vec();
                confirmation[0] = CemiMessageCode::LDataCon.into();
                for frame in [confirmation].into_iter().chain(answer) {
                    send(octets(&TunnelingRequestBuilder::with_payload(CHANNEL, answered, &frame)));
                    wait_for(&socket, KNXnetIPServiceType::TunnelingAck);
                    answered += 1;
                }
            }

            // Everything until the client ends the tunnel, which is confirmed
            // below.
            while let Some(device) = &mut device {
                let mut datagram = [0; 512];
                let (length, _) = socket.recv_from(&mut datagram).expect("the client goes on");
                let datagram = &datagram[..length];
                match u16::from_be_bytes([datagram[2], datagram[3]]) {
                    0x0209 => {
                        send(octets(&DisconnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError)));
                        break;
                    }
                    0x0420 => {}
                    _ => continue,
                }

                let telegram = &datagram[10..];
                send(octets(&TunnelingAckBuilder::new(CHANNEL, datagram[8], ConnectionStatus::NoError)));
                let mut confirmation = telegram.to_vec();
                confirmation[0] = CemiMessageCode::LDataCon.into();
                for frame in [confirmation].into_iter().chain(device.answer(telegram)) {
                    send(octets(&TunnelingRequestBuilder::with_payload(CHANNEL, answered, &frame)));
                    answered = answered.wrapping_add(1);
                }
            }
            if device.is_some() {
                continue;
            }

            if stays {
                wait_for(&socket, KNXnetIPServiceType::DisconnectRequest);
                send(octets(&DisconnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError)));
            } else {
                send(octets(&DisconnectRequestBuilder::new(CHANNEL, here)));
                wait_for(&socket, KNXnetIPServiceType::DisconnectResponse);
            }
        }

        layers
    });

    (BusTarget::Ip(at), serving)
}

/// The next datagram of `service`. Others, such as the question for the medium
/// ahead of a bus monitor tunnel, stay without an answer.
fn wait_for(socket: &UdpSocket, service: KNXnetIPServiceType) -> (Vec<u8>, SocketAddr) {
    let mut datagram = [0; 256];
    let deadline = Instant::now() + PATIENCE;

    // A client that asks again and again for something else is no progress.
    while Instant::now() < deadline {
        let (length, client) = socket.recv_from(&mut datagram).expect("the client goes on");

        if peek_service_type(&datagram[..length]) == Ok(service) {
            return (datagram[..length].to_vec(), client);
        }
    }

    panic!("the client sent no {service}");
}

/// A capture that does not wait long before it tries again.
fn capture(limit: usize) -> Capture {
    let mut capture = Capture::with_limit(limit);
    capture.retry_pause = Duration::from_millis(10);

    capture
}

/// Poll `capture` as a front end does: only when it was notified.
fn poll_until(capture: &mut Capture, notified: &Receiver<()>, is_reached: impl Fn(&Capture) -> bool) {
    let deadline = Instant::now() + PATIENCE;

    loop {
        capture.poll();

        if is_reached(capture) {
            return;
        }

        let left = deadline.saturating_duration_since(Instant::now());
        notified.recv_timeout(left).unwrap_or_else(|_| {
            panic!("{:?} with {:?}", capture.state(), described(capture));
        });
    }
}

fn start(capture: &mut Capture, target: BusTarget, mode: CaptureMode) -> Receiver<()> {
    let (notify, notified) = channel();
    capture.start(target, mode, move || {
        let _ = notify.send(());
    });

    notified
}

/// The entries in short.
fn described(capture: &Capture) -> Vec<String> {
    capture
        .recording()
        .iter()
        .map(|entry| match &entry.event {
            Event::Connected(source) => format!("connected, {:?}", source.mode),
            Event::Frame(frame) => format!("frame {:02X}", frame.octets[0]),
            Event::FramesLost(count) => format!("lost {count:?}"),
            Event::Disconnected(error) => format!("disconnected: {error}"),
        })
        .collect()
}

#[test]
fn a_server_that_goes_and_comes_back_is_captured_again() {
    let (target, serving) = serve(vec![
        Answer::Vanish(vec![TELEGRAM.to_vec(), TELEGRAM.to_vec()]),
        // It is there again, but not ready yet. That is no line of its own.
        Answer::Refuse(ConnectionStatus::NoMoreConnections),
        Answer::Stay(vec![TELEGRAM.to_vec()]),
    ]);
    let label = target_label(&target);

    let mut capture = capture(ENTRY_LIMIT);
    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    assert!(capture.state().is_running());

    poll_until(&mut capture, &notified, |capture| capture.recording().len() == 6);
    assert_eq!(described(&capture), [
        "connected, Telegrams",
        "frame 29",
        "frame 29",
        "disconnected: the bus stopped on a failure: tunnel disconnected by server",
        "connected, Telegrams",
        "frame 29",
    ]);
    assert!(matches!(capture.state(), CaptureState::Receiving));

    let Event::Connected(source) = &capture.recording().get(0).expect("six entries").event else { panic!("it was") };
    assert_eq!(source.interface, label);
    let Event::Frame(frame) = &capture.recording().get(1).expect("six entries").event else { panic!("it was") };
    assert_eq!(*frame.octets, TELEGRAM);
    assert_eq!(frame.medium, Some(BusMedium::Tp1));

    // The server ends only once the client has closed its tunnel.
    capture.stop();
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Stopped));
    assert_eq!(serving.join().expect("the server ran"), [TunnelingLayer::LinkLayer; 3]);
    assert_eq!(capture.recording().len(), 6);
}

#[test]
fn a_refused_bus_monitor_is_an_answer_and_not_tried_again() {
    let (target, serving) = serve(vec![Answer::Refuse(ConnectionStatus::LayerNotSupported)]);

    let mut capture = capture(ENTRY_LIMIT);
    let notified = start(&mut capture, target, CaptureMode::BusMonitor);

    poll_until(&mut capture, &notified, |capture| !capture.state().is_running());
    let CaptureState::Failed(error) = capture.state() else { panic!("{:?}", capture.state()) };
    assert!(matches!(*error, BusError::BusMonitorRefused));
    assert!(capture.recording().is_empty());
    assert_eq!(serving.join().expect("the server ran"), [TunnelingLayer::BusMonitor]);
}

#[test]
fn a_gap_that_the_interface_reports_comes_before_the_frame_after_it() {
    let (target, serving) = serve(vec![Answer::Stay(vec![ACKNOWLEDGE_AFTER_A_GAP.to_vec()])]);

    let mut capture = capture(ENTRY_LIMIT);
    let notified = start(&mut capture, target, CaptureMode::BusMonitor);

    poll_until(&mut capture, &notified, |capture| capture.recording().len() == 3);
    assert_eq!(described(&capture), ["connected, BusMonitor", "lost None", "frame 2B"]);

    drop(capture);
    assert_eq!(serving.join().expect("the server ran"), [TunnelingLayer::BusMonitor]);
}

/// Only one connection may monitor the bus: the second capture has to wait
/// until the first is closed, or it would be refused.
#[test]
fn another_start_gives_the_interface_back_first_and_keeps_the_recording() {
    let (target, serving) =
        serve(vec![Answer::Stay(vec![TELEGRAM.to_vec()]), Answer::Stay(vec![ACKNOWLEDGE_AFTER_A_GAP.to_vec()])]);

    let mut capture = capture(ENTRY_LIMIT);
    let notified = start(&mut capture, target.clone(), CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| capture.recording().len() == 2);

    let notified = start(&mut capture, target, CaptureMode::BusMonitor);
    poll_until(&mut capture, &notified, |capture| capture.recording().len() == 5);
    assert_eq!(described(&capture), [
        "connected, Telegrams",
        "frame 29",
        "connected, BusMonitor",
        "lost None",
        "frame 2B"
    ]);

    // Dropping it closes the connection as well, or the server would not end.
    drop(capture);
    assert_eq!(serving.join().expect("the server ran"), [TunnelingLayer::LinkLayer, TunnelingLayer::BusMonitor]);
}

/// A hidden window does not poll. What is recorded meanwhile is bounded too,
/// and it is known how much went.
#[test]
fn a_front_end_that_does_not_look_gets_the_last_entries() {
    let frames = (0..20)
        .map(|value| {
            let mut frame = TELEGRAM.to_vec();
            frame.extend([value]);
            frame
        })
        .collect();
    let (target, serving) = serve(vec![Answer::Vanish(frames), Answer::Refuse(ConnectionStatus::LayerNotSupported)]);

    let mut capture = capture(5);
    let _notified = start(&mut capture, target, CaptureMode::Telegrams);

    // The server has sent everything and seen the client come back.
    serving.join().expect("the server ran");
    capture.poll();

    // 1 connection, 20 frames and the end of the connection.
    assert_eq!(capture.recording().len(), 5);
    assert_eq!(capture.recording().dropped(), 22 - 5);

    let last = capture.recording().iter().filter_map(|entry| match &entry.event {
        Event::Frame(frame) => frame.octets.last().copied(),
        _ => None,
    });
    assert_eq!(last.collect::<Vec<_>>(), [16, 17, 18, 19]);

    capture.clear();
    assert_eq!((capture.recording().len(), capture.recording().dropped()), (0, 0));
}

/// What is listened through depends on what the interface offers without a
/// secret. A secured tunnel never falls back to something plain.
#[test]
fn an_interface_is_listened_to_through_what_it_offers() {
    let control: SocketAddrV4 = "192.0.2.1:3671".parse().expect("literal is an address");
    let group = Ipv4Addr::new(224, 0, 23, 12);
    let offering = |tunnelling: bool, routing: Option<Ipv4Addr>, secures_tunnels: bool, secures_routing: bool| {
        let mut secured = SecuredServices::default();
        secured.tunnelling = secures_tunnels;
        secured.routing = secures_routing;

        let access = InterfaceAccess::Ip { control, tunnelling, routing, device_management: None, secured };
        FoundInterface::new("Router", access)
    };
    let credentials = SecureCredentials { user_id: 2, password_hash: [7; 16], device_authentication_code: None };

    let plain = capture_target(&offering(true, Some(group), false, false), None);
    assert!(matches!(plain, Some(BusTarget::Ip(address)) if address == control), "{plain:?}");

    let secured = offering(true, Some(group), true, false);
    assert!(capture_target(&secured, None).is_none());
    let secured = capture_target(&secured, Some(&credentials));
    assert!(matches!(secured, Some(BusTarget::IpSecureTunnel(_))), "{secured:?}");

    let routed = capture_target(&offering(false, Some(group), false, false), None);
    assert!(matches!(&routed, Some(BusTarget::IpRouting(target)) if target.group == group), "{routed:?}");
    assert!(capture_target(&offering(false, Some(group), false, true), Some(&credentials)).is_none());

    assert!(capture_target(&offering(false, None, false, false), None).is_none());
}

/// What an operation says to a device is not passed on to a second connection,
/// so it is recorded where it is said.
#[test]
fn the_traffic_of_our_own_connection_is_recorded_without_a_capture() {
    let (target, serving) = serve(vec![Answer::Stay(vec![TELEGRAM.to_vec()])]);
    let mut capture = capture(10);
    let traffic = capture.own_traffic();

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
    runtime.block_on(async {
        let tap = move |direction, cemi: &[u8], medium| traffic.record(direction, cemi, medium);
        let bus = KnxBus::builder().with_tap(tap).connect(&target).await.expect("the server takes it");

        let deadline = Instant::now() + PATIENCE;
        while !capture.poll() {
            assert!(Instant::now() < deadline, "nothing was recorded");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        bus.disconnect().await.expect("the server confirms it");
    });
    serving.join().expect("the server saw what it expected");

    let entry = capture.recording().get(0).expect("it is recorded");
    let Event::Frame(frame) = &entry.event else { panic!("it is a frame") };
    assert_eq!(*frame, Frame::own(TELEGRAM, Some(BusMedium::Tp1)));
    assert!(matches!(capture.state(), CaptureState::Stopped));
}

#[test]
fn a_request_is_recorded_once_and_only_if_that_is_wanted() {
    let mut capture = capture(10);
    let traffic = capture.own_traffic();
    let exchange = || {
        for (direction, code) in [
            (Direction::Sent, 0x11),
            (Direction::Received, 0x2E),
            (Direction::Received, 0x29),
            // Reading a property of the interface has an answer of its own.
            (Direction::Sent, 0xFC),
            (Direction::Received, 0xFB),
        ] {
            traffic.record(direction, &[code, 0x00], None);
        }
    };

    exchange();
    capture.poll();
    assert_eq!(described(&capture), ["frame 2E", "frame 29", "frame FC", "frame FB"]);

    capture.set_records_own(false);
    exchange();
    assert!(!capture.poll());
}

/// An interface that was just programmed restarts, and refuses until it is
/// ready.
#[test]
fn a_capture_that_goes_on_waits_for_its_interface() {
    let refuse = || Answer::Refuse(ConnectionStatus::NoMoreConnections);
    let (target, serving) = serve(vec![refuse(), refuse(), Answer::Stay(vec![TELEGRAM.to_vec()])]);

    let mut capture = capture(10);
    let (notify, notified) = channel();
    capture.resume(target, CaptureMode::Telegrams, move || {
        let _ = notify.send(());
    });

    poll_until(&mut capture, &notified, |capture| capture.recording().len() == 2);
    assert_eq!(described(&capture), ["connected, Telegrams", "frame 29"]);
    drop(capture);
    serving.join().expect("the server ran");
}

// ================================================================================
// Sending
// ================================================================================

fn request(service: GroupCommand) -> GroupRequest {
    GroupRequest { group: GroupAddress::from_three_level(1, 2, 3), service }
}

/// The octets of every telegram, and whether it is our own.
fn telegrams(capture: &Capture) -> Vec<(bool, Vec<u8>)> {
    let frames = capture.recording().iter().filter_map(|entry| match &entry.event {
        Event::Frame(frame) => Some((frame.is_own, frame.octets.to_vec())),
        _ => None,
    });

    frames.collect()
}

#[test]
fn a_telegram_goes_over_the_connection_that_is_listened_to() {
    let response = [&TELEGRAM[..10], &[0x41]].concat();
    let (target, serving) = serve(vec![Answer::Confirm(vec![Some(response.clone()), None, None])]);
    let mut capture = capture(10);
    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Receiving));
    assert!(matches!(capture.sending(), Sending::Idle));

    for (service, recorded) in [
        (GroupCommand::Read, 2),
        (GroupCommand::Write(Value::Short(1)), 3),
        (GroupCommand::Respond(Value::Octets(vec![0x0C, 0x33])), 4),
    ] {
        capture.send(request(service)).expect("the interface is connected");
        poll_until(&mut capture, &notified, |capture| {
            telegrams(capture).len() == recorded && matches!(capture.sending(), Sending::Done)
        });
    }

    // The tunnel has the address 1.1.250.
    let confirmed = |length, apdu: &[u8]| {
        let head = [0x2E, 0x00, 0xBC, 0xE0, 0x11, 0xFA, 0x0A, 0x03, length, 0x00];

        (true, [&head[..], apdu].concat())
    };
    assert_eq!(telegrams(&capture), [
        confirmed(1, &[0x00]),
        (false, response),
        confirmed(1, &[0x81]),
        confirmed(3, &[0x40, 0x0C, 0x33]),
    ]);

    drop(capture);
    assert_eq!(serving.join().expect("the server ran"), [TunnelingLayer::LinkLayer]);
}

#[test]
fn a_whole_message_goes_out_as_it_is() {
    let (target, serving) = serve(vec![Answer::Confirm(vec![None])]);
    let mut capture = capture(10);
    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Receiving));

    // `A_DeviceDescriptor_Read` to 1.1.5, without a source.
    let read = [0x11, 0x00, 0xB0, 0x60, 0x00, 0x00, 0x11, 0x05, 0x01, 0x03, 0x00];
    capture.send(SendRequest::Message(read.to_vec())).expect("the interface is connected");
    poll_until(&mut capture, &notified, |capture| {
        telegrams(capture).len() == 1 && matches!(capture.sending(), Sending::Done)
    });
    let confirmed = vec![0x2E, 0x00, 0xB0, 0x60, 0x11, 0xFA, 0x11, 0x05, 0x01, 0x03, 0x00];
    assert_eq!(telegrams(&capture), [(true, confirmed.clone())]);

    // The stand-in for an interface does the same.
    assert_eq!(SendRequest::Message(read.to_vec()).confirmation(), Some(confirmed));

    // A tunnel has nothing to say about the interface itself.
    capture.send(SendRequest::Message(vec![0xF1])).expect("the interface is connected");
    poll_until(&mut capture, &notified, |capture| matches!(capture.sending(), Sending::Failed(_)));
    assert_eq!(telegrams(&capture).len(), 1);

    drop(capture);
    serving.join().expect("the server ran");
}

/// The keys of the project open it again, as they do for the devices.
#[test]
fn a_secured_telegram_takes_its_number_from_the_project() {
    let (_directory, mut editor) = bench();
    editor.save(None).expect("the save makes the keys");
    let ring = editor.key_ring().expect("the keys read");
    let lights = GroupAddress::from_three_level(1, 0, 1);
    let key = SecretBytes::from(*ring.of_group(lights).first().expect("it is secured").key);
    let write = GroupRequest { group: lights, service: GroupCommand::Write(Value::Short(1)) };
    let write = write.secured(key).expect("it is short enough");
    assert_eq!(format!("{write:?}"), "Secured(11 octets)");

    let (target, serving) = serve(vec![Answer::Confirm(vec![None, None])]);
    let mut capture = capture(10);
    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Receiving));

    // It is not sent without security instead.
    capture.send(write.clone()).expect("the interface is connected");
    poll_until(&mut capture, &notified, |capture| matches!(capture.sending(), Sending::Failed(_)));
    assert!(telegrams(&capture).is_empty());

    let next = || {
        let store = ProjectStore::open(editor.path()).expect("the project opens");
        store.state().expect("it has a counter").client_next
    };
    capture.set_project(Some(editor.path()));
    let mut before = next();
    for sent in 1..=2 {
        capture.send(write.clone()).expect("the interface is connected");
        poll_until(&mut capture, &notified, |capture| {
            telegrams(capture).len() == sent && matches!(capture.sending(), Sending::Done)
        });
        assert!(next() > before);
        before = next();
    }

    let mut openings = Openings::default();
    assert!(openings.follow(capture.recording(), &ring, PATIENCE));
    for entry in capture.recording().iter() {
        let Event::Frame(frame) = &entry.event else { continue };
        let plain = frame.dissect(Dissector::default());
        assert!(plain.summary.is_secured && plain.summary.value.is_none(), "{plain}");
    }
    let values: Vec<_> = capture
        .recording()
        .iter()
        // Nothing was dropped, so the first one has the number 0.
        .enumerate()
        .filter_map(|(number, entry)| match &entry.event {
            Event::Frame(frame) => {
                frame.dissect(Dissector::default().with_opening(openings.get(number as u64))).summary.value
            }
            _ => None,
        })
        .collect();
    assert_eq!(values, [Value::Short(1), Value::Short(1)]);

    drop(capture);
    serving.join().expect("the server ran");
}

#[test]
fn nothing_is_sent_without_a_connection_that_can() {
    let write = || request(GroupCommand::Write(Value::Short(1)));
    let (target, serving) = serve(vec![Answer::Stay(vec![ACKNOWLEDGE_AFTER_A_GAP.to_vec()])]);
    let mut capture = capture(10);
    assert_eq!(capture.send(write()), Err(SendRefusal::NotConnected));

    let notified = start(&mut capture, target, CaptureMode::BusMonitor);
    poll_until(&mut capture, &notified, |capture| capture.recording().len() == 3);
    assert_eq!(capture.send(write()), Err(SendRefusal::ListensOnly));

    capture.stop();
    assert_eq!(capture.send(write()), Err(SendRefusal::NotConnected));
    drop(capture);
    serving.join().expect("the server ran");
}

/// A telegram that the server never acknowledged is not sent again once the
/// connection is back: that may be hours later.
#[test]
fn a_telegram_does_not_outlive_its_connection() {
    let (target, serving) = serve(vec![Answer::Ignore, Answer::Confirm(vec![None])]);
    let mut capture = capture(20);
    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Receiving));

    // The second one waits behind it.
    capture.send(request(GroupCommand::Write(Value::Short(1)))).expect("the interface is connected");
    capture.send(request(GroupCommand::Write(Value::Short(0)))).expect("the interface is connected");
    poll_until(&mut capture, &notified, |capture| matches!(capture.sending(), Sending::Failed(_)));
    let connections = |capture: &Capture| {
        capture.recording().iter().filter(|entry| matches!(entry.event, Event::Connected(_))).count()
    };
    poll_until(&mut capture, &notified, |capture| {
        connections(capture) == 2 && matches!(capture.state(), CaptureState::Receiving)
    });
    assert!(telegrams(&capture).is_empty());

    capture.send(request(GroupCommand::Read)).expect("the interface is connected");
    poll_until(&mut capture, &notified, |capture| !telegrams(capture).is_empty());
    assert_eq!(telegrams(&capture)[0].1[8..], [0x01, 0x00, 0x00], "it is the read");
    drop(capture);
    serving.join().expect("the server ran");
}

// ================================================================================
// Looking into a device
// ================================================================================

fn inspected() -> InspectedDevice {
    InspectedDevice { address: IndividualAddress::new(1, 1, 5), credential: Credential::Plain, access_key: None }
}

#[test]
fn a_device_is_looked_into_over_the_connection_that_is_listened_to() {
    let (target, serving) = serve(vec![Answer::Converse(SmallDevice::default())]);
    let mut capture = capture(200);
    assert_eq!(capture.inspect(inspected(), InspectionRequest::Scan, None), Err(SendRefusal::NotConnected));

    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Receiving));
    capture.inspect(inspected(), InspectionRequest::Scan, None).expect("the interface is connected");
    assert_eq!(capture.inspect(inspected(), InspectionRequest::Scan, None), Err(SendRefusal::Busy));

    poll_until(&mut capture, &notified, |capture| capture.inspection().state != InspectionState::UnderWay);
    let inspection = capture.inspection();
    assert_eq!(inspection.state, InspectionState::Done);
    let snapshot = inspection.snapshot.expect("the device was there");
    assert!(snapshot.is_scanned());
    let read = InspectionRequest::ReadProperties(vec![(0, 1)]);
    capture.inspect(inspected(), read, Some(snapshot)).expect("the scan is through");
    poll_until(&mut capture, &notified, |capture| capture.inspection().state != InspectionState::UnderWay);
    let snapshot = capture.inspection().snapshot.expect("the device was there");
    assert_eq!(snapshot.mask_version, 0x07B0);
    assert_eq!(snapshot.objects.len(), 1);
    let property = snapshot.property(0, 1).expect("it was found");
    assert_eq!((property.description.read_level, property.description.write_level), (3, 0));
    assert_eq!(property.value.value().expect("it was read").octets, [0, 0]);

    // The questions are recorded like all other telegrams, and the answers.
    let recorded = telegrams(&capture);
    assert!(recorded.iter().any(|(is_own, octets)| *is_own && octets.ends_with(&[0xD8, 0, 0, 0])));
    assert!(recorded.iter().any(|(is_own, octets)| !is_own && octets.ends_with(&[0, 1, 0, 0x04, 0, 1, 0x30])));

    // What is known stays, also if the device does not know a service.
    let service = MemoryService::Memory;
    let request = InspectionRequest::ReadMemory { service, address: 0x4000, length: 1 };
    capture.inspect(inspected(), request, Some(snapshot.clone())).expect("the last one is through");
    poll_until(&mut capture, &notified, |capture| capture.inspection().state != InspectionState::UnderWay);
    let after = capture.inspection().snapshot.expect("the device was there");
    assert_eq!(after.objects, snapshot.objects);
    assert!(matches!(after.memory.octet(service, 0x4000), Reading::Failed(_)));

    drop(capture);
    assert_eq!(serving.join().expect("the server ran"), [TunnelingLayer::LinkLayer]);
}

#[test]
fn devices_are_searched_over_the_connection_that_is_listened_to() {
    let (target, serving) = serve(vec![Answer::Converse(SmallDevice::default())]);
    let mut capture = capture(200);
    let [device, ours] = [249, 250].map(|device| IndividualAddress::new(1, 1, device));
    let scan = SearchRequest::Addresses(device..=ours);
    assert_eq!(capture.search(scan.clone(), Findings::default()), Err(SendRefusal::NotConnected));

    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Receiving));
    capture.search(scan, Findings::default()).expect("the interface is connected");
    assert_eq!(capture.inspect(inspected(), InspectionRequest::Scan, None), Err(SendRefusal::Busy));

    poll_until(&mut capture, &notified, |capture| capture.inspection().state != InspectionState::UnderWay);
    let inspection = capture.inspection();
    assert_eq!(inspection.state, InspectionState::Done);
    let findings = inspection.findings.expect("something was searched");
    assert_eq!(findings.present.into_iter().collect::<Vec<_>>(), [
        (device, Presence::Device { mask_version: Some(0x07B0) }),
        (ours, Presence::Ours),
    ]);
    assert!(telegrams(&capture).iter().any(|(is_own, _)| !is_own), "it is recorded");

    drop(capture);
    serving.join().expect("the server ran");
}

/// The bus is to be left alone as far as possible: only a device that is new is
/// asked for more than its address.
#[test]
fn the_programming_mode_is_watched_with_one_telegram_for_each_round() {
    let (target, serving) = serve(vec![Answer::Converse(SmallDevice::default())]);
    let mut capture = capture(200);
    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Receiving));

    let sent = |capture: &Capture, tpdu: &[u8]| {
        telegrams(capture).iter().filter(|(is_own, octets)| *is_own && octets[9..].starts_with(tpdu)).count()
    };
    capture.search(SearchRequest::ProgrammingMode, Findings::default()).expect("the interface is connected");
    poll_until(&mut capture, &notified, |capture| {
        let findings = capture.inspection().findings.expect("something is searched");
        findings.in_programming_mode.is_some_and(|devices| !devices.is_empty())
    });
    // It is there while its round still goes on.
    let inspection = capture.inspection();
    assert_eq!(inspection.state, InspectionState::UnderWay);
    let findings = inspection.findings.expect("something is searched");
    let address = IndividualAddress::new(1, 1, 5);
    assert_eq!(findings.in_programming_mode, Some(vec![InProgrammingMode { address, serial: None, is_active: true }]));

    poll_until(&mut capture, &notified, |capture| sent(capture, &ADDRESS_READ) == 2);
    capture.stop_inspection();
    poll_until(&mut capture, &notified, |capture| capture.inspection().state != InspectionState::UnderWay);
    assert_eq!(capture.inspection().state, InspectionState::Stopped);
    const SYSTEM_PARAMETER_READ: [u8; 2] = [0x01, 0xC8];
    assert_eq!((sent(&capture, &ADDRESS_READ), sent(&capture, &SYSTEM_PARAMETER_READ)), (2, 1));

    drop(capture);
    serving.join().expect("the server ran");
}

/// Nobody is left who would end it otherwise, and the next one could never start.
#[test]
fn an_inspection_ends_with_its_connection() {
    let (target, serving) = serve(vec![Answer::Converse(SmallDevice { is_mute: true, ..SmallDevice::default() })]);
    let mut capture = capture(20);
    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    poll_until(&mut capture, &notified, |capture| matches!(capture.state(), CaptureState::Receiving));

    capture.inspect(inspected(), InspectionRequest::Scan, None).expect("the interface is connected");
    poll_until(&mut capture, &notified, |capture| telegrams(capture).len() == 2);
    assert_eq!(capture.inspection().state, InspectionState::UnderWay);

    capture.stop();
    poll_until(&mut capture, &notified, |capture| !capture.state().is_running());
    assert!(matches!(capture.inspection().state, InspectionState::Failed(_)));
    drop(capture);
    serving.join().expect("the server ran");
}

/// A backup of the project, or another program that talked to the device, leaves
/// the project with lower numbers than the device has.
#[test]
fn the_numbers_of_the_project_are_raised_to_those_of_a_device() {
    const KEY: [u8; 16] = [0x5A; 16];
    const SERIAL: [u8; 6] = [0x00, 0xFA, 1, 2, 3, 4];
    let device = |sends, takes| {
        let secured = Some(SecuredDevice { key: KEY, serial: SERIAL, sends, takes });

        Answer::Converse(SmallDevice { secured, ..SmallDevice::default() })
    };
    let ask = |capture: &mut Capture, notified: &Receiver<()>, credential: Credential, accepted| {
        poll_until(capture, notified, |capture| matches!(capture.state(), CaptureState::Receiving));
        let device = InspectedDevice { credential, ..inspected() };
        let request = InspectionRequest::Synchronize { accepted };
        capture.inspect(device, request, None).expect("the interface is connected");
        poll_until(capture, notified, |capture| capture.inspection().state != InspectionState::UnderWay);

        capture.inspection()
    };
    let secured = || Credential::secure(KEY, Some(SERIAL));

    let (_directory, editor) = bench();
    let (target, serving) = serve(vec![device(7_000_000, 9_000_000), device(500, 600)]);
    let mut capture = capture(200);
    capture.set_project(Some(editor.path()));
    let notified = start(&mut capture, target.clone(), CaptureMode::Telegrams);

    let inspection = ask(&mut capture, &notified, Credential::Plain, None);
    assert!(matches!(inspection.state, InspectionState::Failed(_)), "there is nothing to synchronise");

    let inspection = ask(&mut capture, &notified, secured(), None);
    assert_eq!(inspection.state, InspectionState::Done);
    let numbers = inspection.sequences.expect("they were compared");
    let theirs = numbers.device.expect("the serial number is known");
    assert!(numbers.ours.0 < 9_000_000 && numbers.ours.1 >= 9_000_000, "{numbers:?}");
    assert!(theirs.0 < 7_000_000 && theirs.1 >= 7_000_000, "{numbers:?}");

    // The project has them, and not only the connection.
    let stored = ProjectSequences::default();
    stored.set_project(Some(editor.path()));
    assert_eq!((stored.load_client_seq(), stored.load_device_seq(&SERIAL)), (numbers.ours.1, theirs.1));

    // The next connection has a device that begins anew, as after a repair.
    // That may as well be a replay, so it takes the word of the user.
    let notified = start(&mut capture, target, CaptureMode::Telegrams);
    let inspection = ask(&mut capture, &notified, secured(), None);
    assert!(matches!(inspection.state, InspectionState::Failed(_)));
    let behind = inspection.behind.expect("this is why");
    assert_eq!(behind, SequenceBehind { serial: SERIAL, reported: 500 });

    let inspection = ask(&mut capture, &notified, secured(), Some(behind));
    assert_eq!(inspection.state, InspectionState::Done);
    let after = inspection.sequences.expect("they were compared");
    assert!(after.ours.1 >= numbers.ours.1 && after.device.is_some_and(|(_, after)| after >= theirs.1), "{after:?}");

    drop(capture);
    serving.join().expect("the server ran");
}
