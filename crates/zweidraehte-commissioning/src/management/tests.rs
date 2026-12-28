use super::*;
use crate::secure_peer::{PeerBus, PeerDevice, PeerFaults, PeerLog};
use crate::tests::secure_fixture;
use std::collections::BTreeMap;
use zweidraehte_client::ConnectorInfo;
use zweidraehte_client::GroupAddress;
use zweidraehte_client::security::{SecurityStore, SeqNumberStore};
use zweidraehte_dissect::{Decrypter, Dissector, KeyKind, KeyName, KeyOwner, Keys, KnownKey, Medium};
use zweidraehte_project::{ParamValue, ParameterAssignment, ProjectStoreError};

fn recovery_fixture() -> (tempfile::TempDir, ProjectCommissioningSession, AuthoredProject, Vec<ProjectManagementTarget>)
{
    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("project source");

    let store = ProjectStore::open(&path).expect("project").initialize().expect("initialized");
    let project = store.authored().clone();
    let targets = project
        .devices
        .values()
        .map(|device| {
            ProjectManagementTarget::resolve(
                device,
                store.keys().expect("keys"),
                Some(&fixture.keyring),
                SerialAddressingSupport::Unknown,
            )
            .expect("management target")
        })
        .collect();
    let session = ProjectCommissioningSession::begin_recovery(store).expect("recovery writer");
    (directory, session, project, targets)
}

#[test]
fn management_resolution_ignores_invalid_application_edits_and_missing_group_keys() {
    let fixture = secure_fixture();
    let (directory, session, _, _) = recovery_fixture();
    let mut project = fixture.project.clone();

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let device = project.devices.get_mut(&id).expect("receiver");
    device.parameters.push(ParameterAssignment {
        id: "not-a-product-parameter".into(),
        value: ParamValue::Text("invalid".into()),
        span: device.span,
    });

    let keyring = fixture.keyring.with_group_keys(BTreeMap::new());

    assert!(
        fixture.products[&id].evaluate(&project, &project.devices[&id], false, &Default::default()).is_err(),
        "desired application is invalid"
    );

    let target = session
        .inspect(|store| {
            ProjectManagementTarget::resolve(
                &project.devices[&id],
                store.keys().expect("keys"),
                Some(&keyring),
                SerialAddressingSupport::Supported,
            )
        })
        .expect("inspect")
        .expect("independent management credentials");

    assert_eq!(target.serial_number(), Some([0, 0xfa, 0, 0, 0, 1]));
    assert!(target.has_credentials());
    assert!(!format!("{target:?}").contains(&"22".repeat(16)), "debug must redact credentials");

    drop(session);

    assert!(ProjectStore::open(directory.path().join("project.knx")).expect("reader").into_writer().is_ok());
}

// ============================================================================
// Recovery over the real bus task
// ============================================================================

// The recovery tests below run the project's management through a `KnxBus`
// attached to a fake interface with the fixture's two secure devices behind
// it. The bus task synchronises, encrypts and keeps sequence numbers in the
// project's own store, exactly as against real devices.

fn client() -> IndividualAddress {
    IndividualAddress::new(1, 1, 250)
}

/// The device's sending counter when the test starts.
const OUTGOING_NEXT: u64 = 400;

/// A fixture device as the fake bus plays it: its sending counter at
/// [`OUTGOING_NEXT`], and a SIAT that holds the tool (last valid 749) and
/// the sender 1.1.11 (last valid 120).
fn peer(address: IndividualAddress, serial: [u8; 6], tool_key: [u8; 16]) -> PeerDevice {
    let mut properties = BTreeMap::new();
    properties.insert((pid::security::SECURITY_INDIVIDUAL_ADDRESS_TABLE, 0), vec![0, 2]);
    properties.insert(
        (pid::security::SECURITY_INDIVIDUAL_ADDRESS_TABLE, 1),
        [client().as_bytes(), &[0, 0, 0, 0, 2, 0xed]].concat(),
    );
    properties.insert((pid::security::SECURITY_INDIVIDUAL_ADDRESS_TABLE, 2), vec![0x11, 11, 0, 0, 0, 0, 0, 120]);

    PeerDevice { address, serial, key: tool_key, outgoing_next: OUTGOING_NEXT, properties, answers: true }
}

/// The receiver 1.1.10 and the sender 1.1.11 under their tool keys.
fn peers() -> [PeerDevice; 2] {
    [
        peer(IndividualAddress::new(1, 1, 10), [0, 0xfa, 0, 0, 0, 1], [0x22; 16]),
        peer(IndividualAddress::new(1, 1, 11), [0, 0xfa, 0, 0, 0, 2], [0x44; 16]),
    ]
}

/// The four reads of a recovery each take one of the device's sending
/// sequence numbers: PID 59 and SIAT rows 0 to 2.
const OUTGOING_AFTER_RECOVERY: u64 = OUTGOING_NEXT + 4;

async fn operation(
    session: ProjectCommissioningSession,
    devices: impl IntoIterator<Item = PeerDevice>,
    faults: PeerFaults,
) -> (ProjectOperation, PeerLog) {
    let (peer, log) = PeerBus::new(client(), devices.into_iter().collect(), faults);

    let operation = ProjectOperation::connect(session, None, |security| async move {
        Ok(KnxBus::builder().with_security(security).attach(peer, ConnectorInfo::new(client(), 64)))
    })
    .await
    .expect("operation");
    (operation, log)
}

/// Recover the fixture's devices with `floor` and finish the operation.
async fn recover(
    operation: ProjectOperation,
    project: &AuthoredProject,
    targets: &[ProjectManagementTarget],
    floor: Option<u64>,
) -> ProjectManagementResult<ProjectSynchronizationReport> {
    let mut report = ProjectSynchronizationReport::default();
    let result = operation
        .synchronize_targets(project, targets, ProjectSynchronization::Recover { client_floor: floor }, &mut report)
        .await;

    operation.finish_management(report, result, true).await
}

#[tokio::test(start_paused = true)]
async fn unavailable_receivers_require_an_explicit_floor_and_keep_observed_state() {
    for floor in [None, Some(900)] {
        let (directory, session, project, targets) = recovery_fixture();
        let [receiver, mut sender] = peers();

        sender.answers = false;

        let (operation, _) = operation(session, [receiver, sender], PeerFaults::default()).await;
        let result = recover(operation, &project, &targets, floor).await;

        let report = match &result {
            Ok(report) => report,
            Err(failure) => &failure.report,
        };

        assert_eq!(report.devices.len(), 2);
        assert!(report.devices[0].complete);
        assert_eq!(report.devices[0].outgoing_next, Some(OUTGOING_NEXT + 1));
        assert_eq!(report.devices[0].siat_rows, 2);
        assert!(report.devices[1].unavailable.is_some());
        assert_eq!(result.is_ok(), floor.is_some());

        if let Err(failure) = result {
            assert!(matches!(failure.source, Some(Error::RecoveryIncomplete { .. })));
        }

        let store = ProjectStore::open(directory.path().join("project.knx")).expect("persisted project");
        let state = store.state().expect("state");

        // The SIAT row of the tool (last valid 749) or the explicit floor
        // bounds the client's counter from below; the bus task's own
        // time-based floor may have taken it further.
        assert!(state.client_next >= floor.unwrap_or(750), "{}", state.client_next);
        assert_eq!(state.recovery_required, floor.is_none());

        let receiver = &state.devices[&format_serial(&[0, 0xfa, 0, 0, 0, 1])];
        assert_eq!(receiver.outgoing_next, OUTGOING_AFTER_RECOVERY);
        assert!(store.into_writer().is_ok(), "finalization releases exclusion");
    }
}

#[tokio::test(start_paused = true)]
async fn malformed_recovery_properties_keep_partial_observations_and_remain_blocked() {
    for bad_property in [
        (pid::security::SEQUENCE_NUMBER_SENDING, 1),
        (pid::security::SECURITY_INDIVIDUAL_ADDRESS_TABLE, 0),
        (pid::security::SECURITY_INDIVIDUAL_ADDRESS_TABLE, 2),
    ] {
        let (directory, session, project, targets) = recovery_fixture();
        let devices = peers().map(|mut device| {
            device.properties.insert(bad_property, vec![0]);
            device
        });

        let faults = PeerFaults { refuse_disconnect: true, ..Default::default() };
        let (operation, _) = operation(session, devices, faults).await;

        let failure = recover(operation, &project, &targets, Some(900))
            .await
            .expect_err("a malformed observation blocks recovery");

        assert!(
            matches!(failure.source, Some(Error::ManagementCleanup { .. })),
            "primary and close errors survive: {:?}",
            failure.source
        );
        assert!(!failure.report.devices[0].complete);

        if bad_property.0 != pid::security::SEQUENCE_NUMBER_SENDING {
            assert_eq!(failure.report.devices[0].outgoing_next, Some(OUTGOING_NEXT + 1));
        }

        let store = ProjectStore::open(directory.path().join("project.knx")).expect("project");
        assert!(!store.secure_state_ready());
        assert!(store.state().expect("state").client_next >= 900);
    }
}

#[tokio::test(start_paused = true)]
async fn complete_observations_survive_disconnect_and_compaction_failures() {
    let (directory, session, project, targets) = recovery_fixture();
    let faults = PeerFaults { fail_close: true, ..Default::default() };
    let (operation, _) = operation(session, peers(), faults).await;

    let mut report = ProjectSynchronizationReport::default();
    let result = operation
        .synchronize_targets(&project, &targets, ProjectSynchronization::Recover { client_floor: None }, &mut report)
        .await;

    assert!(result.is_ok());

    let path = directory.path().join(".zweidraehte/snapshot.json");
    std::fs::remove_file(&path).expect("remove snapshot");
    std::fs::create_dir(&path).expect("block snapshot publication");

    let failure = operation.finish_management(report, result, true).await.expect_err("cleanup errors");
    assert!(failure.source.is_none());
    assert!(
        failure.report.devices.iter().all(|device| device.complete && device.outgoing_next == Some(OUTGOING_NEXT + 1))
    );
    assert!(matches!(&failure.finalization[..], [
        ProjectFinalizationFailure::Disconnect(_),
        ProjectFinalizationFailure::Compact(_)
    ]));
}

#[tokio::test(start_paused = true)]
async fn invalid_explicit_floor_fails_before_sending_and_keeps_recovery_blocked() {
    let (directory, session, project, targets) = recovery_fixture();
    let (operation, log) = operation(session, peers(), PeerFaults::default()).await;

    let result = recover(operation, &project, &targets, Some(u64::MAX)).await;

    assert_eq!(log.sent(), 0, "an invalid floor sends no requests");
    assert!(matches!(
        result.expect_err("invalid floor").source,
        Some(Error::ProjectStore(ProjectStoreError::SequenceExhausted))
    ));

    let store = ProjectStore::open(directory.path().join("project.knx")).expect("project");
    assert!(!store.secure_state_ready());
}

/// Sequence numbers that cannot be made durable: every reservation and
/// save fails, as when the project's journal can no longer be written.
struct UnwritableSequences;

impl SeqNumberStore for UnwritableSequences {
    fn load_client_seq(&self) -> u64 {
        1
    }

    fn save_client_seq(&mut self, _: u64) -> std::io::Result<()> {
        Err(std::io::Error::other("sequence journal unavailable"))
    }

    fn reserve_client_seq(&mut self, _: u64) -> std::io::Result<u64> {
        Err(std::io::Error::other("sequence journal unavailable"))
    }

    fn reserve_management_client_seq(&mut self, _: u64) -> std::io::Result<u64> {
        Err(std::io::Error::other("sequence journal unavailable"))
    }

    fn load_device_seq(&self, _: &[u8; 6]) -> u64 {
        1
    }

    fn save_device_seq(&mut self, _: &[u8; 6], _: u64) -> std::io::Result<()> {
        Err(std::io::Error::other("sequence journal unavailable"))
    }

    fn load_sender_seq(&self, _: IndividualAddress) -> u64 {
        1
    }

    fn save_sender_seq(&mut self, _: IndividualAddress, _: u64) -> std::io::Result<()> {
        Err(std::io::Error::other("sequence journal unavailable"))
    }
}

#[tokio::test(start_paused = true)]
async fn a_recovery_floor_cannot_bypass_sequence_persistence_failure() {
    let (directory, session, project, targets) = recovery_fixture();

    // The bus task keeps its sequence numbers in a store that cannot
    // persist them instead of the project's.
    let (peer, _) = PeerBus::new(client(), peers().into(), PeerFaults::default());

    let operation = ProjectOperation::connect(session, None, |_| async move {
        let security = SecurityStore::with_store(Box::new(UnwritableSequences));
        Ok(KnxBus::builder().with_security(security).attach(peer, ConnectorInfo::new(client(), 64)))
    })
    .await
    .expect("operation");
    let failure = recover(operation, &project, &targets, Some(900))
        .await
        .expect_err("persistence failure is not an unavailable receiver");

    assert!(matches!(failure.source, Some(Error::Bus(BusError::Io(_)))), "{:?}", failure.source);
    assert!(!failure.report.devices[0].complete);

    let store = ProjectStore::open(directory.path().join("project.knx")).expect("project");
    assert!(!store.secure_state_ready());
}

#[tokio::test(start_paused = true)]
async fn synchronization_does_not_load_unrelated_plain_products() {
    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source().replace("data_secure enabled", "data_secure disabled"))
        .expect("project refers to products which are intentionally absent");

    let store = ProjectStore::open(&path).expect("project").initialize().expect("initialized");
    let session = ProjectCommissioningSession::begin(store).expect("writer");
    let (operation, log) = operation(session, peers(), PeerFaults::default()).await;

    let unused_catalog = directory.path().join("missing-master.xml");
    let result = operation
        .synchronize(ProjectSynchronization::Synchronize, ManagementSources {
            keyring: None,
            master_data: Some(&unused_catalog),
        })
        .await;

    assert!(result.expect("plain products do not gate secure synchronization").devices.is_empty());
    assert_eq!(log.sent(), 0, "no secure receivers, no requests");
    assert!(ProjectStore::open(&path).expect("reader").into_writer().is_ok());
}

#[test]
fn memory_reads_locate_relative_segments_through_their_load_machine() {
    use zweidraehte_ets_files::product::Segment;

    let segment = |address: Option<u32>, size, load_state_machine| Segment {
        id: "M-0083_A-018C-23-81D7_RS-04-00000".into(),
        address,
        size,
        memory_type: None,
        user_memory: None,
        load_state_machine,
        data: Vec::new(),
        mask: None,
    };

    // The GTS allocates its parameter segment (LSM 4) at 3484h.
    let segments = [segment(Some(0x4000), 16, None), segment(None, 39828, Some(4)), segment(None, 8, None)];

    assert_eq!(relative_segments(&segments), [(4, 39828)], "absolute and machine-less segments are read elsewhere");
    assert_eq!(relative_segment_start(&[0, 0, 0x34, 0x84], 39828).expect("reported base"), 0x3484);
    assert_eq!(relative_segment_start(&[0, 0, 0xff, 0xf8], 8).expect("segment ends at the last byte"), 0xfff8);

    for (pointer, length) in [(&[0x34, 0x84][..], 1), (&[0, 1, 0, 0][..], 1), (&[0, 0, 0xff, 0xf8][..], 9)] {
        assert!(relative_segment_start(pointer, length).is_err(), "{pointer:02x?} with {length} bytes");
    }
}

// ============================================================================
// The same traffic, seen by somebody else
// ============================================================================

/// The tool keys of the fixture's devices, for a bus monitor.
struct ToolKeys([(IndividualAddress, [u8; 16]); 2]);

impl Keys for ToolKeys {
    fn of_group(&self, _group: GroupAddress) -> Vec<KnownKey<'_>> {
        Vec::new()
    }

    fn is_secured(&self, _group: GroupAddress) -> bool {
        false
    }

    fn of_device(&self, address: IndividualAddress) -> Vec<KnownKey<'_>> {
        self.of_all_devices().into_iter().filter(|key| key.name.owner == KeyOwner::Device(address)).collect()
    }

    fn of_serial_number(&self, _serial: [u8; 6]) -> Vec<KnownKey<'_>> {
        Vec::new()
    }

    fn of_all_devices(&self) -> Vec<KnownKey<'_>> {
        let name = |address| KeyName { kind: KeyKind::ToolKey, owner: KeyOwner::Device(address), is_replaced: false };

        self.0.iter().map(|(address, key)| KnownKey { key, name: name(*address) }).collect()
    }
}

/// What the bus task secures is readable to a monitor with the keys, up to the
/// property that is read.
#[tokio::test(start_paused = true)]
async fn a_monitor_with_the_tool_keys_can_read_a_recovery() {
    let (_directory, session, project, targets) = recovery_fixture();
    let keys = ToolKeys(peers().map(|device| (device.address, device.key)));
    let (operation, log) = operation(session, peers(), PeerFaults::default()).await;
    recover(operation, &project, &targets, None).await.expect("both devices answer");

    let mut decrypter = Decrypter::new();
    let mut services = BTreeMap::new();
    for message in log.heard() {
        let opening = decrypter.open_cemi(&message, Medium::Tp1, &keys);
        let dissection = Dissector::default().with_opening(opening.as_ref()).dissect_cemi(&message, Medium::Tp1);

        assert!(dissection.findings.is_empty(), "{dissection}");
        if dissection.summary.is_secured {
            assert_eq!(dissection.sources.len(), 2, "{dissection}");
            *services.entry(dissection.summary.service.into_owned()).or_insert(0) += 1;
        }
    }

    // Four reads of each of the two devices, after one synchronisation.
    let expected =
        [("A_PropertyExtValue_Read", 8), ("A_PropertyExtValue_Response", 8), ("S-A_Sync_Req", 2), ("S-A_Sync_Res", 2)];
    assert_eq!(services, BTreeMap::from(expected.map(|(name, count)| (name.to_owned(), count))));
}
