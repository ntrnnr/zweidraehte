//! Project planning tests.
use std::collections::{BTreeMap, BTreeSet};
use zweidraehte_client::security::KeyringDevice;
use zweidraehte_download::provider::{ProcedureParameter, ProcedureParameterValue};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::product::SelectedProduct;
use zweidraehte_project::{
    DeviceProgrammingRecord, KeyId, KeyKind, KeyOrigin as AccessKeyOrigin, KeyScope, MutableProjectState,
    ProjectDeviceId,
};
use zweidraehte_proto::address::IndividualAddress;

use super::application_may_send;
use super::session::ProjectCommissioningSession;
use super::*;
use zweidraehte_project::{DeviceProgrammingStatus, ProjectStore};

#[test]
fn an_unloaded_application_removes_a_sender_from_regenerated_siat() {
    let sender = ProjectDeviceId::new("sender").expect("literal is an identifier");
    let mut state = MutableProjectState::new("state".into());

    assert!(application_may_send(&sender, Some(&state)), "a fresh device is a sender");

    let loaded = DeviceProgrammingRecord { application_program_loaded: true, ..Default::default() };
    state.programming.insert(sender.to_string(), loaded);

    assert!(application_may_send(&sender, Some(&state)));

    state.programming.insert(sender.to_string(), DeviceProgrammingRecord::default());

    assert!(!application_may_send(&sender, Some(&state)));

    let imported = DeviceProgrammingRecord { is_imported: true, ..Default::default() };
    state.programming.insert(sender.to_string(), imported);

    assert!(application_may_send(&sender, Some(&state)), "it was never loaded, and not unloaded");
}

pub(crate) struct SecureFixture {
    pub project: AuthoredProject,
    pub products: BTreeMap<ProjectDeviceId, ProjectProduct>,
    pub catalog: std::sync::Arc<MasterData>,
    pub catalogs: ProjectMasterData,
    pub keyring: Keyring,
    pub state: MutableProjectState,
    pub sender: IndividualAddress,
}

pub(crate) fn secure_fixture() -> SecureFixture {
    let project = AuthoredProject::parse(
        r#"
ga lighting = 1/0/1
net lighting : 1.001 { security authentication_confidentiality }
area 1 bench {
    line 1 main {
        medium tp1
        device receiver {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "switch"
            address 1.1.10
            serial "00FA:00000001"
            data_secure enabled
            object 1 { on lighting }
        }
        device sender {
            product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000"
            catalog_item "switch"
            address 1.1.11
            serial "00FA:00000002"
            data_secure enabled
            object 1 { on lighting }
        }
    }
}
"#,
    )
    .expect("authored project parses");
    let xml = zweidraehte_ets_files::product::fixtures::SYSTEM7_MTXML
        .replace("http://knx.org/xml/project/20", "http://knx.org/xml/project/23")
        .replace(r#"Address="16896" Size="31" MemoryType="EEPROM" />"#, r#"Address="16896" Size="31" MemoryType="EEPROM"><Data>AgAAAAAAAAAAAAA=</Data></AbsoluteSegment>"#)
        .replace("<Parameters>", r#"<ParameterTypes>
          <ParameterType Id="M-00FA_A-0306-02-0000_PT-1" Name="Mode"><TypeNumber SizeInBit="8" Type="unsignedInt" minInclusive="0" maxInclusive="255" /></ParameterType>
        </ParameterTypes><Parameters>"#)
        .replace(r#"Text="Mode" Value="0""#, r#"Text="Mode" Value="7""#)
        .replace("</Parameters>", r#"</Parameters><ParameterRefs>
          <ParameterRef Id="mode-choice" RefId="M-00FA_A-0306-02-0000_P-1" Value="3" />
        </ParameterRefs>"#)
        .replace("<LdCtrlConnect />", r#"<LdCtrlConnect /><choose ParamRefId="mode-choice"><when test="3" /></choose>"#)
        .replace(r#"TransmitFlag="Disabled""#, r#"TransmitFlag="Enabled""#)
        .replace("<ApplicationProgram ", r#"<ApplicationProgram IsSecureEnabled="true" MaxSecurityIndividualAddressEntries="4" MaxSecurityGroupKeyTableEntries="4" MaxSecurityP2PKeyTableEntries="0" "#);
    let document = zweidraehte_ets_files::runtime::parser::parse_application_program(&xml).expect("product parses");
    let product = ProjectProduct::new(SelectedProduct::from_document(document, None, None).expect("product selection"));
    let products = project.devices.keys().map(|id| (id.clone(), product.clone())).collect();

    let catalog = std::sync::Arc::new(r#"<KNX xmlns="http://knx.org/xml/project/23"><MasterData Id="planning" Version="1"><MaskVersions>
      <MaskVersion Id="MV-0705" MaskVersion="1797" Name="System 7" ManagementModel="BimM112" MediumTypeRefId="MT-0"><HawkConfigurationData>
        <Features><Feature Name="FirstAppObjectIdx" Value="3"/></Features>
        <Resources><Resource Name="ManagementStyle"><Location AddressSpace="Constant" StartAddress="2"/><ResourceType Length="1"/></Resource><Resource Name="GroupAssociationTable" Access="remote"><Location AddressSpace="StandardMemory" StartAddress="17152"/><ResourceType Length="31" Flavour="AssociationTable_M112"/><AccessRights Read="Configuration" Write="Configuration"/></Resource><Resource Name="GroupObjectTable"><Location AddressSpace="StandardMemory" StartAddress="16896"/><ResourceType Length="31" Flavour="GroupObjectTable_M112"/><AccessRights Read="Configuration" Write="Configuration"/></Resource></Resources>
      </HawkConfigurationData></MaskVersion></MaskVersions></MasterData></KNX>"#.parse::<MasterData>().expect("catalog parses"));
    let catalogs = ProjectMasterData::with_installation(catalog.clone());

    let sender = IndividualAddress::new(1, 1, 11);
    let keyring = Keyring::new("bench".into(), "test".into(), "test".into())
        .with_group_keys(BTreeMap::from([(0x0801, [0x33; 16])]))
        .with_devices(vec![
            KeyringDevice::new(IndividualAddress::new(1, 1, 10))
                .with_serial([0, 0xFA, 0, 0, 0, 1])
                .with_tool_key([0x22; 16])
                .with_fdsk([0x11; 16]),
            KeyringDevice::new(sender)
                .with_serial([0, 0xFA, 0, 0, 0, 2])
                .with_tool_key([0x44; 16])
                .with_sequence_number(123),
        ]);

    let mut state = MutableProjectState::new("bench".into());
    state.devices.entry(format_serial(&[0, 0xFA, 0, 0, 0, 2])).or_default().outgoing_next = 124;

    SecureFixture { project, products, catalog, catalogs, keyring, state, sender }
}

#[test]
fn shared_product_definitions_keep_device_edits_independent() {
    use zweidraehte_ets_files::runtime::Device;
    use zweidraehte_ets_files::runtime::model::ParameterValue;

    let fixture = secure_fixture();
    let receiver = &fixture.products["receiver"];
    let sender = &fixture.products["sender"];
    assert!(std::ptr::eq(receiver.document(), sender.document()));
    assert!(std::ptr::eq(receiver.product(), sender.product()));

    let mut receiver_device = Device::new(receiver.program().clone(), None);
    let sender_device = Device::new(sender.program().clone(), None);
    receiver_device.set_parameter_value("mode-choice", ParameterValue::Integer(42));
    assert_eq!(receiver_device.get_parameter_value("mode-choice"), Some(&ParameterValue::Integer(42)));
    assert_eq!(sender_device.get_parameter_value("mode-choice"), Some(&ParameterValue::Integer(3)));
}

/// A project's names and its building are for the reader. What a device is
/// loaded with, and so whether it counts as programmed, is the same with
/// and without them.
#[test]
fn labels_and_locations_leave_the_loaded_parts_as_they_are() {
    let SecureFixture { project, products, catalogs, keyring, state, .. } = secure_fixture();
    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");

    let labelled = project
        .source()
        .replace(
            "area 1 bench {",
            "group_range 1 \"Licht\"\nspace room kitchen { name \"Küche\" }\narea 1 \"Haus Süd\" {",
        )
        .replace(
            "device receiver {",
            "device receiver { name \"Leuchte\" description \"Decke\" comment \"neu\" location kitchen",
        )
        .replace("net lighting : 1.001 {", "net lighting : 1.001 { name \"Licht\"");
    let labelled = AuthoredProject::parse(labelled).expect("labelled project parses");
    assert!(labelled.devices[&id].location.is_some());

    let digests = |project: &AuthoredProject| {
        let batch = ProjectPlanner::new(project, &products)
            .with_state(&state)
            .with_keyring(&keyring)
            .with_master_data(&catalogs)
            .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Update)
            .expect("batch evaluates");
        batch.devices[0].digests().clone()
    };

    let plain = digests(&project);
    assert!(plain.contains_key(&zweidraehte_project::LoadedPart::Application));
    assert_eq!(digests(&labelled), plain);
}

/// A net need not say its DPT. One that does is checked against the object
/// on it.
#[test]
fn a_net_without_a_dpt_is_not_checked_against_its_objects() {
    let SecureFixture { project, products, catalogs, keyring, state, .. } = secure_fixture();
    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");

    let plans = |dpt: &str| {
        let source = project.source().replace("net lighting : 1.001", &format!("net lighting{dpt}"));
        let project = AuthoredProject::parse(source).expect("project parses");

        ProjectPlanner::new(&project, &products)
            .with_state(&state)
            .with_keyring(&keyring)
            .with_master_data(&catalogs)
            .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Update)
            .is_ok_and(|batch| batch.devices[0].unbuildable().is_none())
    };

    assert!(plans(" : 1.001"));
    assert!(plans(""));
    assert!(!plans(" : 16.001"), "a one-bit object is on a text net");
}

#[test]
fn status_and_batch_share_evaluation_and_secure_peer_scope() {
    let SecureFixture { project, products, catalog: _, catalogs, keyring, state, sender } = secure_fixture();
    let planner =
        ProjectPlanner::new(&project, &products).with_state(&state).with_keyring(&keyring).with_master_data(&catalogs);

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let selection = BTreeSet::from([id.clone()]);
    let view = planner.programming_view_for(&selection).expect("status evaluates secure peers");

    let batch = planner
        .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Update)
        .expect("batch evaluates");
    let planned = &batch.devices[0];

    assert_eq!(batch.devices.len(), 1, "peers are evaluated without becoming physical targets");
    assert_eq!(view.statuses[&id], planned.status);
    assert_eq!(view.unbuildable.get(&id).map(String::as_str), planned.unbuildable());

    // A device without a record loads its address and its whole application.
    assert!(planned.options().contains(DownloadOptions::INDIVIDUAL_ADDRESS | DownloadOptions::APPLICATION));
    assert!(planned.digests().contains_key(&zweidraehte_project::LoadedPart::Application));

    let device = &planned.device;
    assert_eq!(device.parameters()[0].value, [7]);
    assert_eq!(device.procedure_parameters()["mode-choice"], ProcedureParameter {
        active: true,
        value: ProcedureParameterValue::Signed(3)
    });
    assert_eq!(device.max_apdu(), None);

    let keys = planned.device.key_material();
    assert_eq!(keys.tool_key(), Some(&[0x22; 16]));
    assert_eq!(keys.fdsk(), Some(&[0x11; 16]));
    assert_eq!(keys.application_security().expect("security configured").siat(), &[(sender, 123)]);

    // The sender's sequence number is known, so the load reads no peer.
    assert!(keys.secure_peers().is_empty());

    // The builder's full download of the same device builds offline, with the
    // key of its group address in the table for it.
    let built = planned.device.download_build(&id, None).expect("the download builds offline");
    assert_eq!(built.mask_id, "MV-0705");

    let elements: Vec<_> = built
        .build
        .procedure
        .iter()
        .flat_map(|procedure| procedure.controls())
        .filter_map(|control| control.as_record().map(|record| record.element_name()))
        .collect();

    assert_eq!(elements.first(), Some(&"LdCtrlConnect"));
    assert_eq!(elements.last(), Some(&"LdCtrlDisconnect"));
    assert!(
        built
            .build
            .image
            .iter()
            .flat_map(|image| image.segments())
            .any(|segment| segment.data().windows(16).any(|bytes| bytes == [0x33; 16]))
    );

    // Its load is rehearsed as the secured one it is, every control of it.
    let builds = build::device_builds(planned, None).expect("the parts build offline");
    let (part, application) = &builds.parts[0];
    let application = application.as_ref().expect("the application builds");
    assert_eq!(*part, LoadedPart::Application);
    assert_eq!(application.rehearsal.stopped, None);
    assert_eq!(application.rehearsal.steps.len(), elements.len());
    assert!(application.rehearsal.steps.iter().all(|step| !step.is_skipped));

    // A parameter load previews a build of its own options. This product
    // has one segment, so its partial download equals the full one.
    let parameters = planner
        .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Load(DownloadOptions::PARAMETERS))
        .expect("parameter plan evaluates");
    parameters.devices()[0]
        .download_build()
        .expect("a parameter load downloads part of the application")
        .expect("the parameters build offline");

    // Another task is evaluated anew: address assignment does not retain the
    // download's group keys or SIAT.
    let mut address = planner
        .plan(
            std::slice::from_ref(&id),
            BatchSelection::Selected,
            ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS),
        )
        .expect("address-only plan evaluates");
    let device = address.device(&id).expect("selected receiver");
    assert!(device.device().key_material().secured_groups().is_empty());
    assert!(device.device().key_material().application_security().is_none_or(|security| security.siat().is_empty()));
    assert_eq!(device.options(), DownloadOptions::INDIVIDUAL_ADDRESS);
    assert!(device.download_build().is_none(), "an address alone downloads no application");
    assert_eq!(device.serial_target(), Some([0, 0xFA, 0, 0, 0, 1]));

    address.use_programming_button(&id, true).expect("the button may be chosen");
    let device = address.device(&id).expect("same receiver");
    assert_eq!(device.task(), ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS));
    assert_eq!(device.serial_target(), None, "the button replaces the serial number");
    assert!(address.use_programming_button(&ProjectDeviceId::new("missing").expect("literal"), true).is_err());

    // An unknown sequence number of a managed sender makes it a secure peer,
    // with the tool key that synchronises it; its product is not needed.
    let mut imported = keyring;
    imported.devices[1].sequence_number = 0;

    let unknown = MutableProjectState::new("unknown".into());
    let receiver_only = BTreeMap::from([(id.clone(), products[&id].clone())]);
    let batch = ProjectPlanner::new(&project, &receiver_only)
        .with_state(&unknown)
        .with_keyring(&imported)
        .with_master_data(&catalogs)
        .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Load(DownloadOptions::APPLICATION));

    // The sender's product is needed for its object flags in the SIAT.
    assert!(batch.is_err());

    let batch = ProjectPlanner::new(&project, &products)
        .with_state(&unknown)
        .with_keyring(&imported)
        .with_master_data(&catalogs)
        .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Load(DownloadOptions::APPLICATION))
        .expect("the unknown sender evaluates");
    let peers = batch.devices()[0].device().key_material().secure_peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address, sender);
    assert_eq!(peers[0].serial_number, Some([0, 0xFA, 0, 0, 0, 2]));
}

/// A device that nobody has given an address yet is no obstacle for the others.
#[test]
fn a_device_without_an_address_is_left_out_and_named_where_it_is_asked_for() {
    let SecureFixture { project, products, catalogs, keyring, state, sender, .. } = secure_fixture();
    let source = project.source().replace(&format!("address {sender}"), "");
    let project = AuthoredProject::parse(source).expect("a device needs no address");
    let [receiver, sender] = ["receiver", "sender"].map(|id| ProjectDeviceId::new(id).expect("literals"));
    assert_eq!(project.devices[&sender].address, None);

    let planner =
        ProjectPlanner::new(&project, &products).with_state(&state).with_keyring(&keyring).with_master_data(&catalogs);

    let view = planner.programming_view().expect("the status is there for all");
    assert_eq!(view.statuses[&sender], DeviceProgrammingStatus::default());
    assert!(view.statuses.contains_key(&receiver));
    assert!(!view.impact.affected.contains_key(&sender), "no load could bring it up to date");

    let update = ProjectTask::Load(DownloadOptions::APPLICATION);
    let all = planner.plan(&[], BatchSelection::All, update).expect("the others can be loaded");
    let planned: Vec<_> = all.devices().iter().map(|device| device.id().clone()).collect();
    assert_eq!(planned, [receiver]);
    assert!(
        all.devices[0].device.key_material().application_security().is_none_or(|security| security.siat().is_empty()),
        "a sender without an address sends nothing"
    );

    let refused = planner.plan(std::slice::from_ref(&sender), BatchSelection::Selected, update);
    assert!(matches!(refused, Err(Error::NoAddress(id)) if id == sender));
}

#[test]
fn an_empty_operation_needs_no_product_catalog() {
    let project = AuthoredProject::parse("").expect("empty authored project");
    let products = BTreeMap::new();
    let planner = ProjectPlanner::new(&project, &products);
    assert_eq!(planner.programming_view().expect("empty view"), ProgrammingView::default());
}

#[test]
fn a_journaled_load_makes_the_device_current_and_an_unload_makes_it_stale_again() {
    use zweidraehte_download::state::DeviceProgrammingState;
    use zweidraehte_download::{LoadError, LoadOutcome};

    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");

    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let address = fixture.project.devices[&id].address.expect("the fixture has one");

    let state = |session: &ProjectCommissioningSession| {
        session.inspect(|store| store.state().cloned()).expect("store").expect("initialized state")
    };

    // Each device is planned from the journal as it stands, as a batch does.
    let plan = |task| {
        let journal = state(&session);
        ProjectPlanner::new(&fixture.project, &fixture.products)
            .with_state(&journal)
            .with_keyring(&fixture.keyring)
            .with_master_data(&fixture.catalogs)
            .plan(std::slice::from_ref(&id), BatchSelection::Selected, task)
            .expect("plan")
    };

    let loaded = DeviceProgrammingState {
        individual_address_loaded: true,
        medium_config_loaded: true,
        application_program_loaded: true,
        parameters_loaded: true,
        communication_part_loaded: true,
        ..Default::default()
    };
    let update = plan(ProjectTask::Update);
    let planned = &update.devices()[0];

    let outcome = LoadOutcome {
        state: loaded.clone(),
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: None,
        coupler_lengths: Vec::new(),
        result: Ok(()),
    };
    persistence::record_outcome(&session.store, planned, &outcome).expect("journaled");

    let current = state(&session);
    assert_eq!(build::status(id.as_str(), Some(&current), address, planned.digests()), DeviceProgrammingStatus::ALL);
    assert_eq!(current.programming(id.as_str()).expect("record").individual_address, Some(address.0));
    assert!(!current.programming(id.as_str()).expect("record").is_imported, "the project loaded it itself");
    let loaded_at = current.programming(id.as_str()).expect("record").loaded_at;
    assert!(loaded_at.is_some());

    // A failed partial load forgets the part it touched.
    let parameters = plan(ProjectTask::Load(DownloadOptions::PARAMETERS));

    let failed = LoadOutcome {
        state: loaded,
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: None,
        coupler_lengths: Vec::new(),
        result: Err(LoadError::Unsupported("fixture failure".into())),
    };
    persistence::record_outcome(&session.store, &parameters.devices()[0], &failed).expect("journaled");

    let status = build::status(id.as_str(), Some(&state(&session)), address, planned.digests());
    assert!(!status.parameters && status.group_communication && status.individual_address);
    assert_eq!(state(&session).programming(id.as_str()).expect("record").loaded_at, loaded_at);

    // An unload of everything leaves nothing current.
    let unload = plan(ProjectTask::Unload(DownloadOptions::APPLICATION | DownloadOptions::NETWORK_CONFIGURATION));

    let unloaded = LoadOutcome {
        state: DeviceProgrammingState::default(),
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: None,
        coupler_lengths: Vec::new(),
        result: Ok(()),
    };
    persistence::record_outcome(&session.store, &unload.devices()[0], &unloaded).expect("journaled");

    let status = build::status(id.as_str(), Some(&state(&session)), address, planned.digests());
    assert_eq!(status, DeviceProgrammingStatus {
        medium_configuration: status.medium_configuration,
        ..DeviceProgrammingStatus::NONE
    });

    session.finish().expect("compact");
}

/// Verify that a restart can be planned without selecting anything to load and
/// preserves the programming record.
#[test]
fn a_restart_names_no_part_and_leaves_the_record_as_it_was() {
    use zweidraehte_download::state::DeviceProgrammingState;
    use zweidraehte_download::{LoadError, LoadOutcome};

    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");

    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let state = |session: &ProjectCommissioningSession| {
        session.inspect(|store| store.state().cloned()).expect("store").expect("initialized state")
    };
    let plan = |task| {
        let journal = state(&session);
        ProjectPlanner::new(&fixture.project, &fixture.products)
            .with_state(&journal)
            .with_keyring(&fixture.keyring)
            .with_master_data(&fixture.catalogs)
            .plan(std::slice::from_ref(&id), BatchSelection::Selected, task)
            .expect("plan")
    };

    let restart = plan(ProjectTask::Reset);
    let planned = &restart.devices()[0];

    assert_eq!(planned.task(), ProjectTask::Reset);
    assert!(planned.options().is_empty());
    assert!(planned.download_build().is_none());

    // A device never loaded gets no record from being restarted, whether
    // the restart went through or not.
    for result in [Ok(()), Err(LoadError::Unsupported("fixture failure".into()))] {
        let outcome = LoadOutcome {
            state: DeviceProgrammingState::default(),
            warnings: Vec::new(),
            supplied_access_key: None,
            supplied_fdsk: None,
            coupler_lengths: Vec::new(),
            result,
        };
        persistence::record_outcome(&session.store, planned, &outcome).expect("nothing to journal");

        assert!(state(&session).programming(id.as_str()).is_none());
    }

    // A loaded device stays current.
    let loaded = DeviceProgrammingState {
        individual_address_loaded: true,
        medium_config_loaded: true,
        application_program_loaded: true,
        parameters_loaded: true,
        communication_part_loaded: true,
        ..Default::default()
    };
    let update = plan(ProjectTask::Update);

    let outcome = LoadOutcome {
        state: loaded,
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: None,
        coupler_lengths: Vec::new(),
        result: Ok(()),
    };
    persistence::record_outcome(&session.store, &update.devices()[0], &outcome).expect("journaled");

    let before = state(&session).programming(id.as_str()).cloned().expect("record");
    let restart = plan(ProjectTask::Reset);

    let failed = LoadOutcome {
        state: DeviceProgrammingState::default(),
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: None,
        coupler_lengths: Vec::new(),
        result: Err(LoadError::Unsupported("fixture failure".into())),
    };
    persistence::record_outcome(&session.store, &restart.devices()[0], &failed).expect("nothing to journal");

    assert_eq!(state(&session).programming(id.as_str()), Some(&before));

    session.finish().expect("compact");
}

/// A comparison needs what a load of the application needs, the device's
/// links and peers, and writes nothing: neither to the device nor into
/// the project's record of it.
#[test]
fn a_comparison_is_planned_like_an_application_load_and_records_nothing() {
    use zweidraehte_download::state::DeviceProgrammingState;
    use zweidraehte_download::{LoadError, LoadOutcome};

    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");

    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let state = |session: &ProjectCommissioningSession| {
        session.inspect(|store| store.state().cloned()).expect("store").expect("initialized state")
    };
    let plan = |task| {
        let journal = state(&session);
        ProjectPlanner::new(&fixture.project, &fixture.products)
            .with_state(&journal)
            .with_keyring(&fixture.keyring)
            .with_master_data(&fixture.catalogs)
            .plan(std::slice::from_ref(&id), BatchSelection::Selected, task)
            .expect("plan")
    };

    assert!(ProjectTask::Compare.needs_application());
    assert!(!ProjectTask::Compare.loads_application());

    // The whole application is compared, and nothing is built to download.
    let comparison = plan(ProjectTask::Compare);
    let planned = &comparison.devices()[0];
    assert_eq!(planned.task(), ProjectTask::Compare);
    assert_eq!(planned.options(), DownloadOptions::APPLICATION);
    assert!(planned.download_build().is_none());

    // The device is configured with its links, as for a load: without
    // them the comparison would find every link of the device surplus.
    let configured = planned.device().provider_device().expect("the device is configured");
    let loaded = plan(ProjectTask::Load(DownloadOptions::APPLICATION));
    let for_load = loaded.devices()[0].device().provider_device().expect("the device is configured");
    assert_eq!(configured.objects, for_load.objects);
    assert!(configured.objects.iter().any(|object| !object.links.is_empty()));

    // Whatever the comparison found or failed with, a device never loaded
    // gets no record from it.
    for result in [Ok(()), Err(LoadError::Unsupported("fixture failure".into()))] {
        let outcome = LoadOutcome {
            state: DeviceProgrammingState::default(),
            warnings: Vec::new(),
            supplied_access_key: None,
            supplied_fdsk: None,
            coupler_lengths: Vec::new(),
            result,
        };
        persistence::record_outcome(&session.store, planned, &outcome).expect("nothing to journal");

        assert!(state(&session).programming(id.as_str()).is_none());
    }

    // Asking a device what it holds needs nothing of the application,
    // names no part, and records as little.
    assert!(!ProjectTask::Info.needs_application());

    let info = plan(ProjectTask::Info);
    let planned = &info.devices()[0];
    assert_eq!(planned.task(), ProjectTask::Info);
    assert!(planned.options().is_empty());
    assert!(planned.download_build().is_none());

    let outcome = LoadOutcome {
        state: DeviceProgrammingState::default(),
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: None,
        coupler_lengths: Vec::new(),
        result: Ok(()),
    };
    persistence::record_outcome(&session.store, planned, &outcome).expect("nothing to journal");

    assert!(state(&session).programming(id.as_str()).is_none());

    // Reading what a device's user set on it is the same again: it runs
    // without naming a part, and what it read is no record of a load.
    assert!(!ProjectTask::Read.needs_application());

    let read = plan(ProjectTask::Read);
    let planned = &read.devices()[0];
    assert_eq!(planned.task(), ProjectTask::Read);
    assert!(planned.options().is_empty());
    assert!(planned.download_build().is_none());

    persistence::record_outcome(&session.store, planned, &outcome).expect("nothing to journal");

    assert!(state(&session).programming(id.as_str()).is_none());

    session.finish().expect("compact");
}

/// Verify that the next task restores the differential baseline from the journaled
/// stamp and saved image. Missing or mismatched image files invalidate only that
/// baseline.
#[test]
fn a_recorded_differential_image_is_what_the_next_task_starts_from() {
    use zweidraehte_download::load::{DifferentialRecord, DownloadStamp, ObjectStamp, SegmentStamp};
    use zweidraehte_download::state::DeviceProgrammingState;
    use zweidraehte_download::{Image, LoadOutcome, ResourceLocation, Segment};

    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");

    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let plan = || {
        let journal = session.inspect(|store| store.state().cloned()).expect("store").expect("initialized state");
        ProjectPlanner::new(&fixture.project, &fixture.products)
            .with_state(&journal)
            .with_keyring(&fixture.keyring)
            .with_master_data(&fixture.catalogs)
            .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Update)
            .expect("plan")
    };
    let starting = || {
        let plan = plan();
        let planned = &plan.devices()[0];
        let images = session.recorded_images(planned).expect("the image files are read");
        planned.starting_state(&images)
    };

    // A table the device protects in object 3, with a byte the download
    // owns only in part, and one in object 4 beyond 64 KiB.
    let mut image = Image::new();
    let mut mask = vec![0xFF; 24];
    mask[5] = 0x0F;
    image.merge(Segment::new(ResourceLocation::relative_memory(3, 0), (0..24).collect(), Some(mask)).expect("fixture"));
    image.merge(Segment::unmasked(ResourceLocation::relative_memory(4, 0x1_FFFE), vec![0xA1, 0xA2, 0xA3, 0xA4]));

    let differential = DifferentialRecord {
        stamp: DownloadStamp {
            objects: vec![ObjectStamp {
                object_index: 3,
                segments: vec![SegmentStamp { protected: true, checksum: 0x0173 }],
            }],
        },
        image,
    };
    let loaded = DeviceProgrammingState {
        individual_address_loaded: true,
        medium_config_loaded: true,
        application_program_loaded: true,
        parameters_loaded: true,
        communication_part_loaded: true,
        differential: Some(differential.clone()),
        ..Default::default()
    };

    assert_eq!(starting().differential, None, "nothing is on record before the first load");

    let first = plan();

    let outcome = LoadOutcome {
        state: loaded,
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: None,
        coupler_lengths: Vec::new(),
        result: Ok(()),
    };
    persistence::record_outcome(&session.store, &first.devices()[0], &outcome).expect("journaled");

    let restored = starting();
    assert_eq!(restored.differential, Some(differential));
    assert!(restored.application_program_loaded);

    // The image is kept as one file per interface object.
    let images = directory.path().join(".zweidraehte/images/receiver");
    let mut files: Vec<_> =
        std::fs::read_dir(&images).expect("image directory").map(|entry| entry.expect("entry").path()).collect();
    files.sort();

    assert_eq!(files.len(), 2);

    // A file that is not the one the record names voids the shortcut and
    // nothing else.
    let text = std::fs::read_to_string(&files[0]).expect("image file");
    std::fs::write(&files[0], text + "\n").expect("changed");

    let restored = starting();
    assert_eq!(restored.differential, None);
    assert!(restored.application_program_loaded);

    // A load that records no image removes the files.
    let again = plan();

    let outcome = LoadOutcome {
        state: DeviceProgrammingState { individual_address_loaded: true, ..Default::default() },
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: None,
        coupler_lengths: Vec::new(),
        result: Ok(()),
    };
    persistence::record_outcome(&session.store, &again.devices()[0], &outcome).expect("journaled");

    assert!(!images.exists());

    session.finish().expect("compact");
}

#[test]
fn a_device_access_key_wins_over_the_projects_and_a_granted_key_is_kept() {
    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");

    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let put = |device: Option<&str>, key: &str| {
        let mut store = session.store.lock().expect("store lock");
        store.keys_mut().expect("initialized keys").put_access_key(device, key, AccessKeyOrigin::Manual)
    };
    let planned_key = || {
        session
            .inspect(|store| {
                let keys = store.keys().expect("initialized keys");
                ProjectPlanner::new(&fixture.project, &fixture.products)
                    .with_keys(keys)
                    .with_keyring(&fixture.keyring)
                    .with_master_data(&fixture.catalogs)
                    .plan(
                        std::slice::from_ref(&id),
                        BatchSelection::Selected,
                        ProjectTask::Load(DownloadOptions::INDIVIDUAL_ADDRESS),
                    )
                    .expect("plan")
                    .devices()[0]
                    .access_key()
            })
            .expect("store")
    };

    assert_eq!(planned_key(), None);

    put(None, "12345678").expect("project key persists");

    assert_eq!(planned_key(), Some(0x1234_5678));

    put(Some("receiver"), "0000BEEF").expect("device key persists");

    assert_eq!(planned_key(), Some(0x0000_BEEF));

    // A key the operator supplied is kept as the device's own, replacing a
    // stored key the device refused.
    session.persist_supplied_access_key(&ProjectDeviceId::new("sender").expect("literal"), 0x0BAD_F00D).expect("kept");
    session.persist_supplied_access_key(&id, 0x0BAD_F00D).expect("replaced");
    session
        .inspect(|store| {
            let keys = store.keys().expect("initialized keys");
            let read = |device: &str| {
                let id = KeyId { scope: KeyScope::Device(device.into()), kind: KeyKind::AccessKey };
                keys.read(&id, None).expect("key reads").expect("key exists").value.as_slice().to_vec()
            };

            assert_eq!(read("sender"), [0x0B, 0xAD, 0xF0, 0x0D]);
            assert_eq!(read("receiver"), [0x0B, 0xAD, 0xF0, 0x0D]);
        })
        .expect("store");

    // So is a certificate the operator supplied: the device answered
    // under its FDSK, which the project then holds for it.
    let fdsk = [0xF0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0x0F];
    let own_serial = [0, 0xFA, 0, 0, 0, 1];
    session.persist_supplied_fdsk(&id, Some(own_serial), &fdsk).expect("kept");
    session
        .inspect(|store| {
            let keys = store.keys().expect("initialized keys");
            let id = KeyId { scope: KeyScope::Device("receiver".into()), kind: KeyKind::Fdsk };

            let kept = keys.read(&id, None).expect("key reads").expect("key exists");
            assert_eq!(kept.value.as_slice(), fdsk);
            assert_eq!(kept.embedded_serial, Some(own_serial), "it is kept as the label spells it");
        })
        .expect("store");

    // One that the project has by its serial number needs no operator.
    let serial = [0x00, 0xFA, 0x12, 0x34, 0x56, 0x78];
    let label = fdsk_label::label(&serial, &[0x55; 16]);
    {
        let mut store = session.store.lock().expect("no other thread");
        store
            .keys_mut()
            .expect("initialized keys")
            .put_certificates([label.as_str()], zweidraehte_project::KeyOrigin::DeviceLabel)
            .expect("the label is valid");
    }
    assert_eq!(session.certificate(serial).expect("the store is valid"), Some([0x55; 16]));
    assert_eq!(session.certificate([0; 6]).expect("the store is valid"), None);

    // What a coupler reported it passes on is kept with the project device
    // at its address, without a programming record of its own, and its
    // last report stands. A report from an address the project places no
    // device at has nowhere to go.
    let address = fixture.project.devices[&id].address.expect("the fixture has one");
    let lengths = || {
        session
            .inspect(|store| store.state().map(|state| state.routing_apdu_lengths.clone()).unwrap_or_default())
            .expect("store")
    };
    let record = || {
        session.inspect(|store| store.state().and_then(|state| state.programming("receiver").cloned())).expect("store")
    };
    let recorded = record();

    session.persist_coupler_lengths(&[(address, 100), (IndividualAddress::new(9, 9, 9), 60)]).expect("kept");

    assert_eq!(lengths(), BTreeMap::from([("receiver".to_owned(), 100)]));

    session.persist_coupler_lengths(&[(address, 55)]).expect("kept");

    assert_eq!(lengths(), BTreeMap::from([("receiver".to_owned(), 55)]));
    assert_eq!(record(), recorded);
}

#[test]
fn a_replacement_is_recorded_with_its_new_tool_key_and_its_own_certificate() {
    use zweidraehte_download::LoadOutcome;
    use zweidraehte_download::state::{DeviceProgrammingState, LoadedKey};
    use zweidraehte_project::{CredentialCommitment, KeyId, KeyKind, KeyMaterialSource, KeyScope};

    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");

    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");

    // The project holds the predecessor's certificate.
    session.persist_supplied_fdsk(&id, None, &[0x11; 16]).expect("the old certificate is kept");

    let journal = session.inspect(|store| store.state().cloned()).expect("store").expect("initialized state");
    let plan = ProjectPlanner::new(&fixture.project, &fixture.products)
        .with_state(&journal)
        .with_keyring(&fixture.keyring)
        .with_master_data(&fixture.catalogs)
        .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Update)
        .expect("plan");

    // The load meets a replacement: the project gives it a key of its own.
    let key = session.replace_device_keys(&id).expect("the replacement is given a key");
    let outcome = LoadOutcome {
        state: DeviceProgrammingState { loaded_key: LoadedKey::Key(key.into()), ..Default::default() },
        warnings: Vec::new(),
        supplied_access_key: None,
        supplied_fdsk: Some([0x66; 16].into()),
        coupler_lengths: Vec::new(),
        result: Ok(()),
    };
    persistence::record_outcome(&session.store, &plan.devices()[0], &outcome).expect("journaled");

    // Its certificate replaces the predecessor's.
    session.persist_supplied_fdsk(&id, None, &[0x66; 16]).expect("the new certificate is kept");

    let tool_key = KeyId { scope: KeyScope::Device(id.to_string()), kind: KeyKind::ToolKey };
    let fdsk = KeyId { scope: KeyScope::Device(id.to_string()), kind: KeyKind::Fdsk };
    let (current, certificate, record) = session
        .inspect(|store| {
            let keys = store.keys().expect("initialized keys");
            (
                keys.read(&tool_key, None).expect("key reads").expect("a tool key"),
                keys.read(&fdsk, None).expect("key reads").expect("an FDSK"),
                store.state().and_then(|state| state.programming(id.as_str()).cloned()),
            )
        })
        .expect("store");

    assert_eq!(current.value.key16_ref().ok(), Some(&key));
    assert_eq!(certificate.value.key16_ref().ok(), Some(&[0x66; 16]));

    let committed = CredentialCommitment::from_metadata(&current.metadata).expect("a tool key commits");
    assert!(record.expect("a record").loaded_credentials.contains(&committed));
}

/// A device that is loaded under one tool key while the project gets another.
#[test]
fn a_changed_tool_key_is_loaded_through_the_old_one_which_is_then_forgotten() {
    use zweidraehte_download::state::{DeviceProgrammingState, LoadedKey};
    use zweidraehte_download::{LoadError, LoadOutcome};
    use zweidraehte_project::KeyMaterialSource;

    const OLD: [u8; 16] = [0x22; 16];
    const NEW: [u8; 16] = [0x77; 16];

    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");
    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let id = ProjectDeviceId::new("receiver").expect("literal is an identifier");
    let tool_key = KeyId { scope: KeyScope::Device(id.to_string()), kind: KeyKind::ToolKey };

    let enter = |key: [u8; 16]| {
        let digits: String = key.iter().map(|octet| format!("{octet:02X}")).collect();
        let mut store = session.store.lock().expect("nothing panicked");
        let mut keys = store.keys_mut().expect("initialized keys");
        keys.enter(tool_key.clone(), None, &digits, AccessKeyOrigin::Manual, true).expect("a tool key can be changed");
    };
    // The keyring of the fixture has the old key, which is no conflict for as
    // long as the project knows that one.
    let without_tool_key = Keyring::new("bench".into(), "test".into(), "test".into())
        .with_group_keys(BTreeMap::from([(0x0801, [0x33; 16])]));
    let plan_with = |keyring: &Keyring| {
        session
            .inspect(|store| {
                ProjectPlanner::for_store(&fixture.project, store, &fixture.products, Some(keyring))
                    .with_master_data(&fixture.catalogs)
                    .plan(std::slice::from_ref(&id), BatchSelection::Selected, ProjectTask::Update)
                    .expect("plan")
            })
            .expect("store")
    };
    let plan = || plan_with(&fixture.keyring);
    let load = |key: [u8; 16], result| {
        let outcome = LoadOutcome {
            state: DeviceProgrammingState {
                individual_address_loaded: true,
                medium_config_loaded: true,
                application_program_loaded: true,
                parameters_loaded: true,
                communication_part_loaded: true,
                loaded_key: LoadedKey::Key(key.into()),
                ..Default::default()
            },
            warnings: Vec::new(),
            supplied_access_key: None,
            supplied_fdsk: None,
            coupler_lengths: Vec::new(),
            result,
        };
        persistence::record_outcome(&session.store, &plan().devices()[0], &outcome).expect("journaled");
    };
    let held =
        |keyring: &Keyring| plan_with(keyring).devices()[0].starting_state(&BTreeMap::new()).loaded_key.key().copied();
    let retired = || {
        let count = |store: &ProjectStore| store.keys().expect("keys").retired(&tool_key).map(|it| it.len());
        session.inspect(count).expect("store").expect("they read")
    };

    enter(OLD);
    load(OLD, Ok(()));
    assert_eq!(plan().devices()[0].status(), DeviceProgrammingStatus::ALL);

    // The device does not know of the change yet.
    enter(NEW);
    let changed = plan();
    assert_eq!(changed.devices()[0].device().key_material().tool_key(), Some(&NEW));
    assert_eq!(held(&fixture.keyring), Some(OLD));
    assert_eq!(changed.devices()[0].status(), DeviceProgrammingStatus {
        group_communication: false,
        ..DeviceProgrammingStatus::ALL
    });
    assert_eq!(changed.devices()[0].options(), DownloadOptions::GROUP_COMMUNICATION);

    // A load that ends before it wrote the new key leaves everything open.
    load(OLD, Err(LoadError::Unsupported("the fixture was unplugged".into())));
    assert_eq!((held(&fixture.keyring), retired()), (Some(OLD), 1));

    // One that ends after that has done what matters here.
    load(NEW, Err(LoadError::Unsupported("the fixture was unplugged".into())));
    assert_eq!((held(&without_tool_key), retired()), (Some(NEW), 0));

    // Until then, others secure what they ask it with the key it holds.
    let material = changed.devices()[0].device().key_material();
    let old = zweidraehte_project::LoadedKeyRecord::Key { fingerprint: SecretBytes::from(OLD).fingerprint() };
    assert_eq!(material.held_tool_key(old), Some(&OLD));
    assert_eq!(material.held_tool_key(zweidraehte_project::LoadedKeyRecord::Unknown), Some(&NEW));
}

/// The key of a group address is changed while two devices have it. Each gets
/// the new one with its own load, and it stays open until both have.
#[test]
fn a_changed_group_key_stays_open_until_every_device_is_loaded_with_it() {
    use zweidraehte_download::state::DeviceProgrammingState;
    use zweidraehte_download::{LoadError, LoadOutcome};
    use zweidraehte_project::KeyMaterialSource;

    let fixture = secure_fixture();
    let directory = tempfile::tempdir().expect("project directory");
    let path = directory.path().join("project.knx");
    std::fs::write(&path, fixture.project.source()).expect("source");
    let store = ProjectStore::open(&path).expect("reader").initialize().expect("initialize");
    let session = ProjectCommissioningSession::begin(store).expect("writer");

    let [receiver, sender] = ["receiver", "sender"].map(|id| ProjectDeviceId::new(id).expect("literals"));
    let key = KeyId { scope: KeyScope::Group("lighting".into()), kind: KeyKind::GroupKey };
    let enter = |digits: &str| {
        let mut store = session.store.lock().expect("nothing panicked");
        let mut keys = store.keys_mut().expect("initialized keys");
        let origin = AccessKeyOrigin::Manual;
        keys.enter(key.clone(), None, &digits.repeat(16), origin, true).expect("a group key can be changed");
    };
    // The keyring has the first key throughout.
    let plan = |id: &ProjectDeviceId| {
        let keyring = Keyring::new("bench".into(), "test".into(), "test".into())
            .with_group_keys(BTreeMap::from([(0x0801, [0x33; 16])]));
        let batch = session.inspect(|store| {
            ProjectPlanner::for_store(&fixture.project, store, &fixture.products, Some(&keyring))
                .with_master_data(&fixture.catalogs)
                .plan(std::slice::from_ref(id), BatchSelection::Selected, ProjectTask::Update)
                .expect("plan")
        });

        batch.expect("store").devices.remove(0)
    };
    let load = |id: &ProjectDeviceId, result| {
        let outcome = LoadOutcome {
            state: DeviceProgrammingState {
                individual_address_loaded: true,
                medium_config_loaded: true,
                application_program_loaded: true,
                parameters_loaded: true,
                communication_part_loaded: true,
                ..Default::default()
            },
            warnings: Vec::new(),
            supplied_access_key: None,
            supplied_fdsk: None,
            coupler_lengths: Vec::new(),
            result,
        };
        persistence::record_outcome(&session.store, &plan(id), &outcome).expect("journaled");
    };
    // The devices with the old key, and how many old keys there are.
    let open = || {
        let open = session.inspect(|store| {
            let devices = store.devices_with_other_group_key("lighting").expect("the keys read");
            (devices, store.keys().expect("keys").retired(&key).expect("they read").len())
        });
        open.expect("store")
    };

    enter("33");
    // The first load is of the whole application, whatever is out of date.
    load(&receiver, Ok(()));
    load(&sender, Ok(()));
    for id in [&receiver, &sender] {
        assert_eq!(plan(id).status(), DeviceProgrammingStatus::ALL);
    }
    assert_eq!(open(), (vec![], 0));

    enter("44");
    for id in [&receiver, &sender] {
        assert_eq!(plan(id).options(), DownloadOptions::GROUP_COMMUNICATION, "{id} gets it with the least there is");
    }
    assert_eq!(open(), (vec![receiver.clone(), sender.clone()], 1));

    load(&receiver, Ok(()));
    assert_eq!(plan(&receiver).status(), DeviceProgrammingStatus::ALL);
    assert_eq!(open(), (vec![sender.clone()], 1));

    // Nobody can tell which one it has now.
    load(&sender, Err(LoadError::Unsupported("the fixture was unplugged".into())));
    assert_eq!(open(), (vec![sender.clone()], 1));

    load(&sender, Ok(()));
    assert_eq!(open(), (vec![], 0));
}
