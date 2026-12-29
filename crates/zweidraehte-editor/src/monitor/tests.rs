//! The capture against a tunnelling server on the loopback interface.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Instant;

use zweidraehte_client::{BusMedium, Direction, GroupAddress, IndividualAddress, KnxBus, SecuredServices};
use zweidraehte_dissect::{Dissector, Keys, Value};
use zweidraehte_project::ProjectStore;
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
            let (frames, confirmed, stays) = match answer {
                Answer::Refuse(status) => {
                    send(octets(&ConnectResponseBuilder::new(0, status, here, None)));
                    continue;
                }
                Answer::Ignore => (Vec::new(), Vec::new(), true),
                Answer::Vanish(frames) => (frames, Vec::new(), false),
                Answer::Stay(frames) => (frames, Vec::new(), true),
                Answer::Confirm(answers) => (Vec::new(), answers, true),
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
