//! The capture against a tunnelling server on the loopback interface.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Instant;

use zweidraehte_client::{BusMedium, Direction, IndividualAddress, KnxBus, SecuredServices};
use zweidraehte_proto::messages::knxip::substructs::{CRD, CRI, HPAI, TunnelingCRD, TunnelingLayer};
use zweidraehte_proto::messages::knxip::{
    ConnectRequest, ConnectResponseBuilder, ConnectionStatus, DisconnectRequestBuilder, DisconnectResponseBuilder,
    KNXnetIPServiceType, TunnelingFeatureResponseBuilder, TunnelingRequestBuilder, peek_service_type,
    tunneling_feature_id,
};
use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};

use super::*;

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
            let (frames, stays) = match answer {
                Answer::Refuse(status) => {
                    send(octets(&ConnectResponseBuilder::new(0, status, here, None)));
                    continue;
                }
                Answer::Vanish(frames) => (frames, false),
                Answer::Stay(frames) => (frames, true),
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

            for (sequence, frame) in (answered..).zip(&frames) {
                send(octets(&TunnelingRequestBuilder::with_payload(CHANNEL, sequence, frame)));
                wait_for(&socket, KNXnetIPServiceType::TunnelingAck);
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
        "disconnected: tunnel disconnected by server",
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
