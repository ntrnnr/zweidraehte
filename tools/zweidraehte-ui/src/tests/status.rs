//! The programming status in the table of devices, the search folder and the
//! properties.

use std::sync::mpsc::Sender;

use zweidraehte_commissioning::{ProgrammingSnapshot, ProjectPlanner, ProjectProduct};
use zweidraehte_editor::status::StatusOutcome;
use zweidraehte_editor::worker::ProgrammingOperation;
use zweidraehte_project::{AuthoredProject, DeviceProgrammingRecord, MutableProjectState};

use super::operations::{Bus, program, window_on_bus};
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
/// programmed, and no more than its address. Nothing is said of the devices in
/// `unknown`.
fn snapshot(project: &AuthoredProject, unknown: &[ProjectDeviceId]) -> ProgrammingSnapshot {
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

    let asked = project.devices.keys().filter(|id| !unknown.contains(id)).cloned().collect();
    ProjectPlanner::new(&project, &products).with_state(&state).programming_snapshot_for(&asked).expect("a status")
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
    calculate_without(harness, &[]);
}

fn calculate_without(harness: &mut Harness<'_, App>, unknown: &[ProjectDeviceId]) {
    let snapshot = snapshot(harness.state_mut().editor_mut().project(), unknown);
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

/// How many devices the search folder says there are, in both of the views
/// that have it.
fn outdated(harness: &mut Harness<'_, App>) -> Option<usize> {
    let session = harness.state_mut().session_mut();
    let [in_buildings, in_topology] = [View::Buildings, View::Topology].map(|view| {
        let nodes = tree(session, view);
        let folder = *path_to(&nodes, &Item::Outdated).expect("the view has the folder").last().expect("it ends there");
        assert_eq!(folder.children.len(), folder.count.unwrap_or_default());

        folder.count
    });
    assert_eq!(in_buildings, in_topology);

    in_topology
}

const FOLDER: &str = "Needs programming";
const HALL_BUTTON: &str = "1.1.9 Hall button";

fn open_folder(harness: &mut Harness<'_, App>) {
    select(harness, FOLDER);
    harness.key_press(Key::ArrowRight);
    harness.run();
}

/// Whether each node of the hall button is selected, from the top down. The
/// search folders come first.
fn selected_nodes(harness: &Harness<'_, App>) -> Vec<bool> {
    let nodes = harness.query_all_by_role_and_label(Role::TreeItem, HALL_BUTTON);

    nodes.map(|node| node.accesskit_node().toggled() == Some(Toggled::True)).collect()
}

/// A window with the hall button selected in the search folder, and its room
/// open as well.
fn hall_button_in_folder<'a>(project: &Project, bus: &Bus) -> Harness<'a, App> {
    let mut harness = window_on_bus(project, bus);
    double_click_row(&mut harness, "1.1.9 Hall button Hall");
    harness.run();
    calculate(&mut harness);
    assert_eq!(selected_nodes(&harness), [true], "only its room is open");

    open_folder(&mut harness);
    harness.get_all_by_role_and_label(Role::TreeItem, HALL_BUTTON).next().expect("the folder has it").click();
    harness.run_steps(40);

    harness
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

#[test]
fn a_device_in_the_search_folder_is_the_same_as_in_its_room() {
    let project = plain_house();
    let mut harness = hall_button_in_folder(&project, &Bus::default());
    assert_eq!(selected_nodes(&harness), [true, false], "only what was clicked is selected");
    harness.get_by_role_and_label(Role::Tab, "Parameters");

    enter_property(&mut harness, "Name", "Front door");
    assert!(source_of(&mut harness).contains("Front door"));
    let is_selected = |node: egui_kittest::Node<'_>| node.accesskit_node().toggled() == Some(Toggled::True);
    let nodes = harness.query_all_by_role_and_label(Role::TreeItem, "1.1.9 Front door").map(is_selected);
    assert_eq!(nodes.collect::<Vec<_>>(), [true, false]);
}

#[test]
fn a_device_is_programmed_from_the_search_folder() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = hall_button_in_folder(&project, &bus);

    harness.get_all_by_role_and_label(Role::TreeItem, HALL_BUTTON).next().expect("it is there").click_secondary();
    harness.run();
    harness.get_by_label(&format!("{}  Program", icons::PROGRAM_DEVICE)).click();
    harness.run();
    harness.get_all_by_label_contains("Program changes").last().expect("the menu is open").click();
    harness.run();

    assert_eq!(bus.requests(), [program("hall_button", ProgrammingOperation::Partial)]);
}

#[test]
fn a_device_that_leaves_the_search_folder_stays_in_sight() {
    let project = plain_house();
    let mut harness = hall_button_in_folder(&project, &Bus::default());

    // Any status takes it out that does not say it is to be programmed.
    let editor = harness.state_mut().editor_mut();
    editor.set_language(Some("de-DE")).expect("the language can be set");
    calculate_without(&mut harness, &[device("hall_button")]);
    assert_eq!(outdated(&mut harness), Some(2));
    assert_eq!(selected_nodes(&harness), [true], "it is selected in its room");

    // The way back leads to where it is now, and not past it.
    select(&mut harness, FOLDER);
    harness.key_press_modifiers(Modifiers::ALT, Key::ArrowLeft);
    harness.run();
    assert_eq!(selected_nodes(&harness), [true]);
}

#[test]
fn a_device_opened_from_the_table_of_the_search_folder_stays_in_it() {
    let mut harness = window(Theme::Light, Some(&plain_house()));
    calculate(&mut harness);
    select(&mut harness, FOLDER);

    // The row ends with a time of day, which depends on where this runs.
    let row = harness
        .query_all_by_role(Role::Row)
        .filter_map(|row| row.accesskit_node().label())
        .find(|label| label.starts_with(HALL_BUTTON))
        .expect("the folder lists it");
    double_click_row(&mut harness, &row);
    harness.run();
    assert_eq!(selected_nodes(&harness), [true]);
    assert!(has_tree_item(&harness, "1.1.10 Kitchen button"), "its folder is open");
}

#[test]
fn a_coupler_is_in_the_search_folder_as_well() {
    let mut harness = window(Theme::Light, Some(&networked_house()));
    calculate(&mut harness);

    open_folder(&mut harness);
    assert!(has_tree_item(&harness, "1.3.0 Coupler"));
}
