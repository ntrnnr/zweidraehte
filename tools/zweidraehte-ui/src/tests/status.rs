//! The programming status in the table of devices, the search folder and the
//! properties.

use std::sync::mpsc::Sender;

use zweidraehte_commissioning::{ProgrammingSnapshot, ProjectPlanner, ProjectProduct};
use zweidraehte_editor::status::StatusOutcome;
use zweidraehte_project::{AuthoredProject, DeviceProgrammingRecord, MutableProjectState};

use super::*;
use crate::contents::tree;
use crate::navigation::{Item, View};
use crate::tree::path_to;

const BUTTON: &str = r#"<KNX xmlns="http://knx.org/xml/project/20"><ManufacturerData><Manufacturer RefId="M-00FA">
    <ApplicationPrograms><ApplicationProgram Id="M-00FA_A-1" ApplicationNumber="1" ApplicationVersion="1"
    ProgramType="ApplicationProgram" MaskVersion="MV-0012" Name="Button" LoadProcedureStyle="DefaultProcedure"
    PeiType="0" DefaultLanguage="en-US" DynamicTableManagement="false" Linkable="false"><Static/>
    </ApplicationProgram></ApplicationPrograms></Manufacturer></ManufacturerData></KNX>"#;

const MASTER_DATA: &str = r#"<KNX xmlns="http://knx.org/xml/project/20"><MasterData Version="1"><MaskVersions>
    <MaskVersion Id="MV-0012" MaskVersion="18" Name="BCU1" ManagementModel="Bcu1" MediumTypeRefId="MT-0">
    <HawkConfigurationData><Procedures><Procedure ProcedureType="Load" ProcedureSubType="all">
    <LdCtrlConnect/><LdCtrlDisconnect/></Procedure></Procedures></HawkConfigurationData></MaskVersion>
    </MaskVersions></MasterData></KNX>"#;

fn device(name: &str) -> ProjectDeviceId {
    ProjectDeviceId::new(name).expect("literal is an identifier")
}

/// What the planner says of `project` where only the hall button was ever
/// programmed, and no more than its address.
fn snapshot(project: &AuthoredProject) -> ProgrammingSnapshot {
    let mut project = project.clone();
    // The program above has no objects.
    for device in project.devices.values_mut() {
        device.objects.clear();
    }

    let selected = SelectedProduct::from_document(parse_application_program(BUTTON).expect("product"), None, None)
        .expect("fixture selection")
        .bind_master_data(Arc::new(MASTER_DATA.parse().expect("fixture Master Data")))
        .expect("fixture Master Data binds");
    let product = ProjectProduct::new(selected);
    let products = project.devices.keys().map(|id| (id.clone(), product.clone())).collect();

    let mut state = MutableProjectState::new("house".into());
    let record = DeviceProgrammingRecord {
        individual_address_loaded: true,
        individual_address: project.devices["hall_button"].address.map(|address| address.0),
        ..DeviceProgrammingRecord::default()
    };
    state.programming.insert("hall_button".into(), record);

    let all = project.devices.keys().cloned().collect();
    ProjectPlanner::new(&project, &products).with_state(&state).programming_snapshot_for(&all).expect("a status")
}

/// Stand in for the thread of the next calculation.
fn calculation(app: &mut App) -> Sender<StatusMessage> {
    let (worker, messages) = channel();
    app.editor_mut().await_fixture_status(messages, 1);

    worker
}

/// Noon, so that it is the same day nearly everywhere.
const LOADED_AT: i64 = 1_781_524_800;

fn calculate(harness: &mut Harness<'_, App>) {
    let snapshot = snapshot(harness.state_mut().editor_mut().project());
    let worker = calculation(harness.state_mut());

    let planned = StatusMessage::Planned {
        plans: BTreeMap::new(),
        cache: ProjectStatusCache::default(),
        loaded_at: BTreeMap::from([(device("hall_button"), LOADED_AT)]),
        imported: BTreeSet::from([device("hall_button")]),
    };
    let outcome = StatusOutcome { snapshot, cache: ProjectStatusCache::default(), secured: BTreeSet::new() };
    worker.send(planned).expect("the editor listens");
    worker.send(StatusMessage::Done(Ok(Box::new(outcome)))).expect("the editor listens");
    harness.run();
}

fn show_information_of(harness: &mut Harness<'_, App>, row: &str) {
    click_row(harness, row, Modifiers::NONE);
    show_section(harness, "Info");
}

/// How many devices the search folder says there are.
fn outdated(harness: &mut Harness<'_, App>) -> Option<usize> {
    let session = harness.state_mut().session_mut();
    let nodes = tree(session, View::Topology);

    path_to(&nodes, &Item::Outdated).and_then(|path| path.last().and_then(|node| node.count))
}

#[test]
fn a_device_says_what_is_to_be_programmed_and_when_it_was_last() {
    let mut harness = window(Theme::Light, Some(&plain_house()));
    show_information_of(&mut harness, "1.1.9 Hall button Hall");
    assert!(!has_text(&harness, "To be programmed"));

    calculate(&mut harness);

    assert!(has_text(
        &harness,
        "To be programmed: application, parameters, group communication (according to the imported ETS project)"
    ));
    assert!(harness.query_all_by_label_contains("2026-06-15 ").next().is_some());
}

#[test]
fn the_search_folder_has_the_devices_to_be_programmed() {
    let project = plain_house();
    let source = fs::read_to_string(&project.path).expect("the project is there");
    let source = source.replace("name \"Actuator\"", "name \"Actuator\" active false");
    fs::write(&project.path, source).expect("the project can be written");

    let mut harness = window(Theme::Light, Some(&project));
    assert_eq!(outdated(&mut harness), None);

    calculate(&mut harness);
    // The one that is left out is never programmed.
    assert_eq!(outdated(&mut harness), Some(2));

    show_topology(&mut harness);
    select(&mut harness, "Needs programming");
    let is_there = |start: &str| {
        harness
            .query_all_by_role(Role::Row)
            .any(|row| row.accesskit_node().label().is_some_and(|label| label.starts_with(start)))
    };
    assert!(is_there("1.1.9 Hall button") && is_there("1.1.10 Kitchen button"));
    assert!(!is_there("1.1.100 Actuator"));
}

#[test]
fn an_edit_leaves_the_last_status_in_sight_until_there_is_another() {
    let mut harness = window(Theme::Light, Some(&plain_house()));
    calculate(&mut harness);
    show_information_of(&mut harness, "1.1.10 Kitchen button Kitchen");

    let id = device("kitchen_button");
    harness.state_mut().editor_mut().set_language(Some("de-DE")).expect("the language can be set");
    harness.step();

    let editor = harness.state_mut().editor_mut();
    assert_eq!(editor.programming_status(&id), None);
    assert!(editor.last_programming_status(&id).is_some());
    assert_eq!(outdated(&mut harness), Some(3));

    // A failure takes it away, and says why.
    let worker = calculation(harness.state_mut());
    worker.send(StatusMessage::Done(Err("a key is missing".into()))).expect("the editor listens");
    harness.run();
    assert_eq!(outdated(&mut harness), None);
    assert!(has_text(&harness, "Could not be determined: a key is missing"));
}

#[test]
fn the_status_is_calculated_once_the_edits_are_over() {
    let mut harness = window(Theme::Light, Some(&plain_house()));
    calculate(&mut harness);

    for language in ["de-DE", "fr-FR"] {
        harness.state_mut().editor_mut().set_language(Some(language)).expect("the language can be set");
        harness.run_steps(20);
        assert!(harness.state_mut().editor_mut().status().is_none(), "too early");
    }

    harness.run_steps(20);
    assert!(harness.state_mut().editor_mut().status().is_some());
}
