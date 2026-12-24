//! One queue over several connections.
//!
//! The devices of these queues are current, so nothing is sent to them: what
//! counts is which connections are opened, in which order, and what stops them.

use std::cell::{Cell, RefCell};

use zweidraehte_client::{BusError, ConnectorInfo};
use zweidraehte_project::ProjectStore;
use zweidraehte_proto::address::IndividualAddress;

use super::*;
use crate::secure_peer::{PeerBus, PeerFaults};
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
