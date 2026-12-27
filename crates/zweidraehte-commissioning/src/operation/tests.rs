//! One queue over several connections.
//!
//! The devices of these queues are current, so nothing is sent to them: what
//! counts is which connections are opened, in which order, and what stops them.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use zweidraehte_client::connector::KnxConnector;
use zweidraehte_client::{BusError, ConnectorInfo};
use zweidraehte_project::{ProjectEvent, ProjectStore};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::encoding::cemi::{CemiMessageCode, cemi_to_knx_message};
use zweidraehte_proto::messages::apdu::restart::RestartResponse;
use zweidraehte_proto::messages::knx::{ApciCode, DestinationAddress, KnxMessageBuffer, Tpci, offsets};

use super::*;
use crate::secure_peer::{PeerBus, PeerDevice, PeerFaults, application_frame, indication, transport_frame};
use crate::tests::{SecureFixture, secure_fixture};
use crate::{BatchSelection, ProjectPlanner};

const CLIENT: IndividualAddress = IndividualAddress::new(1, 1, 250);

fn id(name: &str) -> ProjectDeviceId {
    ProjectDeviceId::new(name).expect("literal is an identifier")
}

/// Asks for the batch to stop once `opened` connections were made.
struct CancelAfter<'a> {
    opened: &'a Cell<usize>,
    limit: usize,
}

impl ProgrammingObserver for CancelAfter<'_> {
    fn cancelled(&self) -> bool {
        self.opened.get() >= self.limit
    }
}

/// Run a queue of both devices of the fixture over `legs`. Connecting to the
/// leg `broken` fails. Returns the legs that were connected to.
async fn run(
    legs: Vec<(&'static str, Vec<ProjectDeviceId>)>,
    broken: &str,
    limit: usize,
) -> (Result<ProjectBatchReport>, Vec<&'static str>) {
    let SecureFixture { project, products, catalogs, keyring, state, .. } = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, project.source()).expect("source");
    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let plan = ProjectPlanner::new(&project, &products)
        .with_state(&state)
        .with_keyring(&keyring)
        .with_master_data(&catalogs)
        .plan(
            &[id("receiver"), id("sender")],
            BatchSelection::Selected,
            // No part is named, so there is nothing to load.
            ProjectTask::Load(DownloadOptions::default()),
        )
        .expect("plan");
    let inputs = ProjectProgrammingInputs { products: &products, master_data: &catalogs, keyring: Some(&keyring) };

    let opened = Cell::new(0);
    let tried = RefCell::new(Vec::new());
    let connect = |way: &'static str, security| {
        tried.borrow_mut().push(way);
        let is_broken = way == broken;
        if !is_broken {
            opened.set(opened.get() + 1);
        }

        async move {
            if is_broken {
                return Err(BusError::Usb("unplugged".into()));
            }

            let (peer, _log) = PeerBus::new(CLIENT, Vec::new(), PeerFaults::default());
            Ok(KnxBus::builder().with_security(security).attach(peer, ConnectorInfo::new(CLIENT, 64)))
        }
    };
    let result = execute_batch(session, plan, legs, connect, inputs, &mut CancelAfter { opened: &opened, limit }).await;

    // Whatever happened, the project is free again.
    assert!(ProjectStore::open(&path).expect("reader").into_writer().is_ok());

    (result, tried.into_inner())
}

#[tokio::test(start_paused = true)]
async fn the_legs_of_a_queue_follow_each_other() {
    let (result, tried) = run(vec![("near", vec![id("sender")]), ("far", vec![id("receiver")])], "", 9).await;

    result.expect("there is nothing to load");
    assert_eq!(tried, ["near", "far"]);
}

#[tokio::test(start_paused = true)]
async fn a_leg_that_fails_ends_the_queue() {
    let legs = || vec![("near", vec![id("sender")]), ("far", vec![id("receiver")])];

    let (result, tried) = run(legs(), "near", 9).await;
    let error = result.expect_err("nothing can be connected to").to_string();
    assert!(error.contains("unplugged"), "{error}");
    assert_eq!(tried, ["near"]);

    // Cancelled during the first leg, the second one is not opened.
    let (result, tried) = run(legs(), "", 1).await;
    result.expect_err("it was cancelled");
    assert_eq!(tried, ["near"]);
}

/// A device that is left out would look as if it had been programmed.
#[tokio::test(start_paused = true)]
async fn legs_have_to_reach_every_device_of_the_plan() {
    let (result, tried) = run(vec![("near", vec![id("sender")])], "", 9).await;
    let error = result.expect_err("a device is left out").to_string();
    assert!(error.contains("`receiver`"), "{error}");
    assert!(tried.is_empty());

    let twice = vec![("near", vec![id("sender"), id("receiver")]), ("far", vec![id("sender")])];
    let (result, tried) = run(twice, "", 9).await;
    result.expect_err("a device is reached twice");
    assert!(tried.is_empty());
}

// ================================================================================
// Restarts at the end of a task
// ================================================================================

/// The device that the interface of these tests is a part of, or the coupler in
/// front of the other one.
const RESTARTING: IndividualAddress = IndividualAddress::new(1, 1, 10);

/// How long the device needs for a restart, and whether the interface goes down
/// with it.
#[derive(Clone, Copy)]
struct Outage {
    lasts: Duration,
    takes_the_interface: bool,
}

/// What the connections of one queue share: the line outlives each of them.
struct Line {
    outage: Outage,
    /// The device has answered to a restart, and goes down once the tool has
    /// acknowledged that.
    is_about_to_restart: bool,
    down_until: Option<Instant>,
    restarted: Vec<IndividualAddress>,
}

impl Line {
    fn is_down(&self) -> bool {
        self.down_until.is_some_and(|until| Instant::now() < until)
    }
}

/// An interface with plain devices behind it that can be asked for their mask
/// and restarted. While [`RESTARTING`] is down, none of them answers.
struct PlainLine {
    line: Arc<Mutex<Line>>,
    /// A connection that broke stays broken.
    is_broken: bool,
    waiting: VecDeque<Vec<u8>>,
}

impl KnxConnector for PlainLine {
    async fn send_cemi(&mut self, cemi: &[u8]) -> BusResult<()> {
        let mut line = self.line.lock().expect("no test panics while it holds the line");
        self.is_broken |= line.is_down() && line.outage.takes_the_interface;
        if self.is_broken {
            return Err(BusError::AckTimeout);
        }

        let frame = cemi_to_knx_message(cemi.to_vec()).expect("the bus task sends complete frames");
        let message = KnxMessageBuffer::from_buffer(frame.as_slice());
        self.waiting.push_back(indication(&frame, CemiMessageCode::LDataCon));

        let DestinationAddress::Individual(device) = message.get_dest_addr() else { return Ok(()) };
        if line.is_about_to_restart && matches!(message.get_tpci(), Some(Tpci::Ack(_))) {
            line.is_about_to_restart = false;
            line.down_until = Some(Instant::now() + line.outage.lasts);
        }

        let Some(Tpci::DataConnected(sequence)) = message.get_tpci() else { return Ok(()) };
        if line.is_down() {
            return Ok(());
        }

        self.waiting
            .push_back(indication(&transport_frame(device, CLIENT, Tpci::Ack(sequence)), CemiMessageCode::LDataInd));

        let answer = |code, length, write: &dyn Fn(&mut [u8])| {
            application_frame(device, CLIENT, Tpci::DataConnected(sequence), code, length, write)
        };
        let answer = match message.get_apci_code() {
            ApciCode::DeviceDescriptorRead => {
                let mask = offsets::MSG_APCI + 2;
                answer(ApciCode::DeviceDescriptorResponse, mask + 2, &|buffer| buffer[mask..].copy_from_slice(&[7, 5]))
            }
            // It has none of the properties: the answer has no elements.
            ApciCode::PropertyValueRead => {
                let property = offsets::MSG_APCI + 2;
                let asked: [u8; 4] = frame[property..property + 4].try_into().expect("four octets");

                answer(ApciCode::PropertyValueResponse, property + 4, &|buffer| {
                    buffer[property..].copy_from_slice(&[asked[0], asked[1], asked[2] & 0x0F, asked[3]]);
                })
            }
            ApciCode::Restart => {
                line.restarted.push(device);
                line.is_about_to_restart = device == RESTARTING;

                // No error, and no time that the restart takes.
                answer(ApciCode::Restart, RestartResponse::MSG_LEN, &|buffer| RestartResponse::write(buffer, 0, 0))
            }
            other => panic!("the device was not expecting {other:?}"),
        };
        self.waiting.push_back(indication(&answer, CemiMessageCode::LDataInd));

        Ok(())
    }

    async fn recv_cemi(&mut self) -> BusResult<Vec<u8>> {
        match self.waiting.pop_front() {
            Some(frame) => Ok(frame),
            None => std::future::pending().await,
        }
    }

    async fn close(&mut self) -> BusResult<()> {
        if self.is_broken { Err(BusError::Disconnected) } else { Ok(()) }
    }
}

/// Restart both devices of the fixture, [`RESTARTING`] first, over connections
/// to the same line. Returns the devices that were restarted and how many
/// connections it took.
async fn restart_both(outage: Outage) -> (Result<ProjectBatchReport>, Vec<IndividualAddress>, usize) {
    restart_both_for(outage, &mut ()).await
}

async fn restart_both_for(
    outage: Outage,
    observer: &mut impl ProgrammingObserver,
) -> (Result<ProjectBatchReport>, Vec<IndividualAddress>, usize) {
    let SecureFixture { project, products, catalogs, state, .. } = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, project.source()).expect("source");
    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let devices = vec![id("receiver"), id("sender")];
    let plan = ProjectPlanner::new(&project, &products)
        .with_state(&state)
        .with_master_data(&catalogs)
        .plan(&devices, BatchSelection::Selected, ProjectTask::Reset)
        .expect("plan");
    let inputs = ProjectProgrammingInputs { products: &products, master_data: &catalogs, keyring: None };

    let line =
        Arc::new(Mutex::new(Line { outage, is_about_to_restart: false, down_until: None, restarted: Vec::new() }));
    let opened = Cell::new(0);
    let connect = |(), security| {
        let line = line.clone();
        let is_refused = {
            let line = line.lock().expect("the line is free");
            line.is_down() && line.outage.takes_the_interface
        };
        if !is_refused {
            opened.set(opened.get() + 1);
        }

        async move {
            if is_refused {
                return Err(BusError::Timeout);
            }

            let connector = PlainLine { line, is_broken: false, waiting: VecDeque::new() };
            Ok(KnxBus::builder().with_security(security).attach(connector, ConnectorInfo::new(CLIENT, 64)))
        }
    };
    let result = execute_batch(session, plan, vec![((), devices)], connect, inputs, observer).await;
    let restarted = std::mem::take(&mut line.lock().expect("the line is free").restarted);

    (result, restarted, opened.get())
}

/// The connection ends when the interface restarts. The queue goes on over
/// another one as soon as the interface takes it.
#[tokio::test(start_paused = true)]
async fn a_queue_goes_on_after_the_restart_of_its_own_interface() {
    let outage = Outage { lasts: Duration::from_secs(25), takes_the_interface: true };
    let (result, restarted, connections) = restart_both(outage).await;

    let report = result.expect("the queue goes on");
    let devices: Vec<_> = report.devices.iter().map(|device| device.id.to_string()).collect();
    assert_eq!(devices, ["receiver", "sender"]);
    assert_eq!(restarted, [RESTARTING, IndividualAddress::new(1, 1, 11)]);
    assert_eq!(connections, 2);
}

/// A coupler in front of the next device takes no connection with it. The queue
/// just waits for it.
#[tokio::test(start_paused = true)]
async fn a_queue_waits_for_a_coupler_that_restarts() {
    let outage = Outage { lasts: Duration::from_secs(8), takes_the_interface: false };
    let (result, restarted, connections) = restart_both(outage).await;

    assert_eq!(result.expect("the queue goes on").devices.len(), 2);
    assert_eq!(restarted.len(), 2);
    assert_eq!(connections, 1);
}

/// Asks for the batch to stop at a point in time.
struct CancelAt(Instant);

impl ProgrammingObserver for CancelAt {
    fn cancelled(&self) -> bool {
        Instant::now() >= self.0
    }
}

/// Whoever stops the queue does not have to wait for the device to come back,
/// whether or not the connection is gone as well.
#[tokio::test(start_paused = true)]
async fn a_queue_is_stopped_during_a_restart() {
    for takes_the_interface in [true, false] {
        let started = Instant::now();
        let outage = Outage { lasts: Duration::from_secs(3600), takes_the_interface };
        let mut observer = CancelAt(started + Duration::from_secs(10));
        let (result, restarted, _) = restart_both_for(outage, &mut observer).await;

        let Error::ProjectBatch(failure) = result.expect_err("the second device is left out") else {
            panic!("the batch has a report")
        };
        assert!(matches!(failure.source.as_deref(), Some(Error::Cancelled)), "{failure:?}");
        assert_eq!(failure.report.devices.len(), 1, "the first device is done");
        assert_eq!(restarted, [RESTARTING]);
        assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
    }
}

/// An interface that stays away ends the queue with the reason, and with the
/// report of what was done.
#[tokio::test(start_paused = true)]
async fn a_queue_ends_without_its_interface() {
    let outage = Outage { lasts: Duration::from_secs(3600), takes_the_interface: true };
    let started = Instant::now();
    let (result, restarted, connections) = restart_both(outage).await;

    let Error::ProjectBatch(failure) = result.expect_err("the second device is out of reach") else {
        panic!("the batch has a report")
    };
    assert_eq!(failure.stage, ProjectBatchFailureStage::Preparation, "the first device was restarted: {failure:?}");
    assert!(
        matches!(failure.source.as_deref(), Some(Error::InterfaceGone { device, .. }) if *device == id("receiver"))
    );
    assert_eq!(failure.report.devices.len(), 1);
    assert_eq!(restarted, [RESTARTING]);
    assert_eq!(connections, 1);
    assert!(started.elapsed() < Duration::from_secs(90));
}

// ================================================================================
// A device that is behind its sequence number
// ================================================================================

const RECEIVER_SERIAL: [u8; 6] = [0, 0xFA, 0, 0, 0, 1];
const RECEIVER_KEY: [u8; 16] = [0x22; 16];

/// Answers the question about a lower sequence number, and counts it.
struct LowerNumber {
    accept: bool,
    asked: Vec<[u8; 6]>,
}

impl ProgrammingObserver for LowerNumber {
    async fn confirm_lower_sequence_number(&mut self, device: &ProjectDeviceId, serial: [u8; 6]) -> bool {
        assert_eq!(*device, id("receiver"));
        self.asked.push(serial);

        self.accept
    }
}

/// Restart the secured receiver, which goes on at the sequence number 400 where
/// the project has seen all below `seen`. Returns the result, how often it was
/// restarted, and the number the project expects afterwards.
async fn restart_receiver(seen: u64, observer: &mut LowerNumber) -> (Result<ProjectBatchReport>, usize, u64) {
    let SecureFixture { project, products, catalogs, keyring, state, .. } = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, project.source()).expect("source");
    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let serial = zweidraehte_project::format_serial(&RECEIVER_SERIAL);
    session.observe_device_outgoing(serial.clone(), seen).expect("the observation is stored");

    // The last load left the receiver with its tool key.
    let loaded = zweidraehte_download::state::DeviceProgrammingState {
        serial_number: Some(RECEIVER_SERIAL),
        loaded_key: zweidraehte_download::state::LoadedKey::Key(RECEIVER_KEY.into()),
        ..Default::default()
    };
    let record = ProjectEvent::RecordProgrammingState { device: "receiver".into(), record: loaded.to_record() };
    session.store.lock().expect("the store is free").record(record).expect("the record is stored");

    let devices = vec![id("receiver")];
    let plan = ProjectPlanner::new(&project, &products)
        .with_state(&state)
        .with_keyring(&keyring)
        .with_master_data(&catalogs)
        .plan(&devices, BatchSelection::Selected, ProjectTask::Reset)
        .expect("plan");
    let inputs = ProjectProgrammingInputs { products: &products, master_data: &catalogs, keyring: Some(&keyring) };

    let receiver = PeerDevice {
        address: IndividualAddress::new(1, 1, 10),
        serial: RECEIVER_SERIAL,
        key: RECEIVER_KEY,
        outgoing_next: 400,
        properties: Default::default(),
        answers: true,
    };
    let (peer, log) = PeerBus::new(CLIENT, vec![receiver], PeerFaults::default());
    let mut peer = Some(peer);
    let connect = |(), security| {
        let peer = peer.take().expect("one connection is enough");

        async move { Ok(KnxBus::builder().with_security(security).attach(peer, ConnectorInfo::new(CLIENT, 64))) }
    };
    let result = execute_batch(session, plan, vec![((), devices)], connect, inputs, observer).await;

    let store = ProjectStore::open(&path).expect("reader");
    let expected = store.state().expect("project state").devices[&serial].outgoing_next;

    (result, log.restarts(), expected)
}

#[tokio::test(start_paused = true)]
async fn a_device_behind_its_sequence_number_is_left_alone_unless_the_user_accepts_it() {
    let mut observer = LowerNumber { accept: false, asked: Vec::new() };
    let (result, restarts, expected) = restart_receiver(500, &mut observer).await;

    let Error::ProjectBatch(failure) = result.expect_err("the number is not accepted") else {
        panic!("the batch has a report")
    };
    let reason = failure.source.expect("the failure has a cause").to_string();
    assert!(reason.contains("continues at sequence number 400, but has already sent up to 499"), "{reason}");
    assert_eq!((restarts, expected), (0, 500));
    assert_eq!(observer.asked, [RECEIVER_SERIAL]);
}

#[tokio::test(start_paused = true)]
async fn an_accepted_lower_sequence_number_lets_the_task_go_on_and_is_not_stored() {
    let mut observer = LowerNumber { accept: true, asked: Vec::new() };
    let (result, restarts, expected) = restart_receiver(500, &mut observer).await;

    assert_eq!(result.expect("the device is restarted").devices.len(), 1);
    assert_eq!((restarts, expected), (1, 500));
    assert_eq!(observer.asked, [RECEIVER_SERIAL], "the question comes once");

    // A device that is not behind raises no question.
    let mut observer = LowerNumber { accept: false, asked: Vec::new() };
    let (result, restarts, _) = restart_receiver(400, &mut observer).await;

    result.expect("the device is restarted");
    assert_eq!(restarts, 1);
    assert!(observer.asked.is_empty());
}
