//! The operations on the bus, with the test in place of the bus.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::mpsc::{Sender, channel};

use eframe::egui::accesskit::Role;
use egui_kittest::kittest::Queryable;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use zweidraehte_commissioning::{ProjectBatchReport, ProjectDeviceReport, ProjectTask, ReadParameter};
use zweidraehte_editor::worker::{
    Answer, DeviceTask, LoadQuestion, OperationRequest, ProgrammingOperation, ProgrammingScope, UnloadScope, Worker,
    WorkerMessage, WorkerOutcome,
};

use super::*;

/// The bus side of an operation that was started.
struct Started {
    request: OperationRequest,
    messages: Sender<WorkerMessage>,
    answers: UnboundedReceiver<Answer>,
}

/// Every operation that was started, in order. Nothing reaches a real bus.
#[derive(Clone, Default)]
struct Bus(Rc<RefCell<Vec<Started>>>);

impl Bus {
    fn listen_to(&self, app: &mut App) {
        let started = Rc::clone(&self.0);

        app.session_mut().set_fixture_workers(move |job| {
            let (messages, received) = channel();
            let (sent, answers) = unbounded_channel();
            started.borrow_mut().push(Started { request: job.request, messages, answers });

            Worker { messages: received, answers: sent }
        });
    }

    fn requests(&self) -> Vec<OperationRequest> {
        self.0.borrow().iter().map(|started| started.request.clone()).collect()
    }

    /// Say something from the operation that was started last.
    fn say(&self, message: WorkerMessage) {
        let started = self.0.borrow();
        started.last().expect("an operation was started").messages.send(message).expect("the session listens");
    }

    fn finish(&self, summary: &str, report: ProjectBatchReport) {
        self.say(WorkerMessage::Done(Ok(WorkerOutcome {
            summary: summary.into(),
            execution: Ok(report),
            status_scope: BTreeSet::new(),
        })));
    }

    fn answer(&self) -> Option<Answer> {
        self.0.borrow_mut().last_mut().expect("an operation was started").answers.try_recv().ok()
    }
}

fn id(name: &str) -> ProjectDeviceId {
    ProjectDeviceId::new(name).expect("literal is an identifier")
}

fn program(device: &str, operation: ProgrammingOperation) -> OperationRequest {
    OperationRequest::Program { operation, scope: ProgrammingScope::Device(id(device)), current_address: None }
}

/// What a load says of `device` that has succeeded.
fn report_of(device: &str, task: ProjectTask) -> ProjectBatchReport {
    let mut report = ProjectBatchReport::default();
    report.devices.push(ProjectDeviceReport::new(id(device), task));
    report
}

fn window_on_bus<'a>(project: &Project, bus: &Bus) -> Harness<'a, App> {
    window_after(Theme::Light, Some(project), |app| {
        open_dimmer(app);
        bus.listen_to(app);
    })
}

/// Choose `entry` from the menu in the toolbar.
fn choose(harness: &mut Harness<'_, App>, entry: &str) {
    harness
        .get_by_role_and_label(Role::Button, &format!("{}  Program  {}", icons::PROGRAM_DEVICE, icons::COLLAPSE))
        .click();
    harness.run();
    harness.get_all_by_label_contains(entry).last().expect("the menu has it").click();
    harness.run();
}

#[test]
fn a_device_is_programmed_and_the_list_says_how_far_it_is() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);

    choose(&mut harness, "Program address and application");
    assert_eq!(bus.requests(), [program("actuator", ProgrammingOperation::All)]);
    harness.get_by_label("1.1.100 Actuator: Program address and application");

    bus.say(WorkerMessage::Task("actuator: writing the parameters".into(), 3, 12));
    bus.say(WorkerMessage::Data(20, 80));
    harness.run_steps(20);
    assert!(has_text(&harness, "Step 4 of 12: actuator: writing the parameters"));
    assert!(has_text(&harness, "20 of 80 octets"));

    bus.finish("Programmed actuator", report_of("actuator", ProjectTask::Update));
    harness.run_steps(20);
    assert!(has_text(&harness, "Done"));

    harness.get_by_role_and_label(Role::Button, "Clear the finished ones").click();
    harness.run_steps(20);
    assert!(has_text(&harness, "Nothing has been sent to a device yet."));
}

#[test]
fn an_operation_that_found_nothing_to_do_says_so() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);

    choose(&mut harness, "Program the changes");
    bus.finish("Selected device has no stale project data", ProjectBatchReport::default());
    harness.run_steps(20);

    assert!(has_text(&harness, "There is nothing to program: everything is as the project says."));
}

#[test]
fn a_device_is_unloaded_only_after_a_question() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);

    choose(&mut harness, "Unload address and application");
    harness.get_by_role_and_label(Role::Button, "Cancel").click();
    harness.run();
    assert!(bus.requests().is_empty());

    choose(&mut harness, "Unload address and application");
    harness.get_by_role_and_label(Role::Button, "Unload").click();
    harness.run();
    assert_eq!(bus.requests(), [OperationRequest::Unload { device: id("actuator"), scope: UnloadScope::All }]);
}

#[test]
fn keys_that_are_lost_are_replaced_only_after_a_question() {
    let (project, bus) = (secured_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);

    choose(&mut harness, "Program the application");
    press(&mut harness, "Cancel");
    assert!(bus.requests().is_empty());

    choose(&mut harness, "Program the application");
    press(&mut harness, "Create new keys");
    assert_eq!(bus.requests(), [program("actuator", ProgrammingOperation::Application)]);
}

#[test]
fn an_address_is_overwritten_once_the_present_one_is_known() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);

    choose(&mut harness, "Overwrite the individual address");
    let field = |harness: &mut Harness<'_, App>, text: &str| {
        harness.get_by_role_and_label(Role::TextInput, "Current individual address").type_text(text);
        harness.run();
    };

    field(&mut harness, "15.15");
    assert!(has_text(&harness, "“15.15” is no individual address, such as 1.1.10"));

    field(&mut harness, ".255");
    harness.key_press(Key::Enter);
    harness.run();
    // Enter may leave the field first, and then the dialog.
    if bus.requests().is_empty() {
        harness.get_by_role_and_label(Role::Button, "Program").click();
        harness.run();
    }

    let OperationRequest::Program { operation, current_address, .. } = &bus.requests()[0] else {
        panic!("an address is programmed");
    };
    assert_eq!(*operation, ProgrammingOperation::OverwriteIndividualAddress);
    assert_eq!(*current_address, Some(IndividualAddress::new(15, 15, 255)));
}

#[test]
fn devices_are_programmed_in_the_order_of_their_addresses() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.run();

    choose(&mut harness, "Program the application");
    harness.get_by_role_and_label(Role::Button, "Program").click();
    harness.run();

    // The second one waits until the first one is through.
    assert_eq!(bus.requests(), [program("hall_button", ProgrammingOperation::Application)]);
    harness.get_by_role_and_label(Role::Group, "1.1.10 Kitchen button: Program the application");

    bus.finish("Loaded hall_button", report_of("hall_button", ProjectTask::Update));
    harness.run_steps(20);
    assert_eq!(bus.requests().len(), 2);
    assert_eq!(bus.requests()[1], program("kitchen_button", ProgrammingOperation::Application));

    // The third one is taken out before its turn.
    harness.get_by_role_and_label(Role::Button, "Take out of the queue").click();
    harness.run_steps(20);
    bus.finish("Loaded kitchen_button", report_of("kitchen_button", ProjectTask::Update));
    harness.run_steps(20);
    assert_eq!(bus.requests().len(), 2);
}

/// Whoever hides the panel has to see that the load waits for them.
#[test]
fn a_question_brings_the_list_back_and_is_answered_there() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Program address and application");

    harness.get_by_role_and_label(Role::Button, texts().collapse_properties).click();
    harness.run_steps(20);
    assert!(
        harness.query_by_role_and_label(Role::Group, "1.1.100 Actuator: Program address and application").is_none()
    );

    let serial_number = Some([0, 0xFA, 0, 0, 0, 1]);
    bus.say(WorkerMessage::AwaitingProgrammingMode { serial_number, interface: false });
    harness.run_steps(20);
    assert!(has_text(&harness, "Press the programming button on the device"));
    assert!(harness.query_by_label("Use the USB interface itself").is_none());

    harness.get_by_role_and_label(Role::Button, "Use the serial number").click();
    harness.run_steps(20);
    assert_eq!(bus.answer(), Some(Answer::UseSerialNumber));

    bus.say(WorkerMessage::Question { device: id("actuator"), question: LoadQuestion::FullDownload });
    harness.run_steps(20);
    assert!(has_text(&harness, "Program all of it?"));
    harness.get_by_role_and_label(Role::Button, "No").click();
    harness.run_steps(20);
    assert_eq!(bus.answer(), Some(Answer::Answer(false)));
}

#[test]
fn a_key_that_is_none_is_refused_before_the_device_sees_it() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Program the application");
    bus.say(WorkerMessage::AccessKeyRequest { device: id("actuator"), level: 3 });
    harness.run_steps(20);

    let enter = |harness: &mut Harness<'_, App>, text: &str| {
        harness.get_by_role_and_label(Role::TextInput, texts().access_key).focus();
        harness.run_steps(20);
        harness.event(egui::Event::Text(text.into()));
        harness.run_steps(20);
        harness.get_by_role_and_label(Role::Button, "Apply").click();
        harness.run_steps(20);
    };

    enter(&mut harness, "1234");
    assert!(has_text(&harness, "An access key has 8 hexadecimal digits."));
    assert_eq!(bus.answer(), None);

    enter(&mut harness, "5678");
    assert_eq!(bus.answer(), Some(Answer::AccessKey(Some(0x1234_5678))));
}

#[test]
fn a_failure_shows_until_the_list_is_seen() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Restart");
    assert_eq!(bus.requests(), [OperationRequest::Task { device: id("actuator"), task: DeviceTask::Restart }]);

    harness.get_by_role_and_label(Role::Button, "Properties").click();
    harness.run_steps(20);
    bus.say(WorkerMessage::Done(Err("nothing answers".into())));
    harness.run_steps(20);
    assert!(has_text(&harness, icons::PROBLEM));

    harness.get_by_role_and_label(Role::Button, "Operations").click();
    harness.run_steps(20);
    assert!(has_text(&harness, "nothing answers"));

    harness.get_by_role_and_label(Role::Button, "Properties").click();
    harness.run_steps(20);
    assert!(!has_text(&harness, icons::PROBLEM), "it was seen");
}

#[test]
fn values_read_from_a_device_go_into_the_project() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Read parameters set on the device");

    let mut report = report_of("actuator", ProjectTask::Read);
    report.devices[0].adjusted =
        Some(vec![ReadParameter::new("M-00FA_A-1_P-1", Ok(ParameterValue::Integer(42)), true)]);
    bus.finish("actuator holds:\n\nLevel = 42", report);
    harness.run_steps(20);
    assert!(has_text(&harness, "Level = 42"));

    harness.get_by_role_and_label(Role::Button, "Take these values over into the project").click();
    harness.run_steps(20);
    assert!(has_text(&harness, "Values taken over: 1."));
    assert!(harness.state_mut().editor_mut().has_unsaved_edits());
}

/// The queue belongs to the project and not to what is in front.
#[test]
fn the_queue_goes_on_behind_another_page_and_is_not_closed_unasked() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Device information");
    choose(&mut harness, "Compare with the project");

    harness.get_by_role_and_label(Role::Tab, "Projects").click();
    harness.run_steps(20);
    bus.finish("actuator says:", report_of("actuator", ProjectTask::Info));
    harness.run_steps(20);
    assert_eq!(bus.requests().len(), 2);

    harness.get_by_role_and_label(Role::Button, "Close house").click();
    harness.run_steps(20);
    assert!(has_text(&harness, "An operation is still running"));
    harness.get_by_role_and_label(Role::Button, "Cancel").click();
    harness.run_steps(20);
    harness.get_by_role_and_label(Role::Tab, "house");

    harness.get_by_role_and_label(Role::Button, "Close house").click();
    harness.run_steps(20);
    harness.get_by_role_and_label(Role::Button, "Close anyway").click();
    harness.run_steps(20);
    assert!(harness.query_by_role_and_label(Role::Tab, "house").is_none());
}

/// What was found is in the menu that the search was started from.
#[test]
fn the_menu_of_the_interfaces_stays_open_for_what_a_search_finds() {
    let project = plain_house();
    let mut harness = window_after(Theme::Light, Some(&project), |app| {
        // A network that no computer has, so that a test asks nobody.
        app.session_mut().settings_mut().networks = Some(vec!["no such network".into()]);
    });

    harness.get_by_label_contains(icons::CONNECTION).click();
    harness.run();
    harness.get_by_label_contains(texts().search_interfaces).click();
    harness.run_steps(30);

    assert!(has_text(&harness, "No chosen network is there to search"));
}
