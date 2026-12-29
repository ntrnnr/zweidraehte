//! The operations on the bus, with the test in place of the bus.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};

use eframe::egui::accesskit::Role;
use egui_kittest::kittest::Queryable;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use zweidraehte_commissioning::{
    Error as ProjectError, ProjectBatchFailure, ProjectBatchFailureStage, ProjectBatchReport, ProjectDeviceReport,
    ProjectTask, ReadParameter,
};
use zweidraehte_download::interp::OctetDifference;
use zweidraehte_download::{Comparison, DeviceContents, Difference, IpSetting, Segment};
use zweidraehte_editor::worker::{
    Answer, DeviceTask, LoadQuestion, OperationRequest, Phase, ProgrammingOperation, ProgrammingScope, UnloadScope,
    Worker, WorkerMessage, WorkerOutcome,
};

use super::*;

/// The bus side of an operation that was started.
struct Started {
    request: OperationRequest,
    messages: Sender<WorkerMessage>,
    stop: Arc<AtomicBool>,
    answers: UnboundedReceiver<Answer>,
}

/// Every operation that was started, in order. Nothing reaches a real bus.
#[derive(Clone, Default)]
pub(super) struct Bus(Rc<RefCell<Vec<Started>>>);

impl Bus {
    fn listen_to(&self, app: &mut App) {
        let started = Rc::clone(&self.0);

        app.session_mut().set_fixture_workers(move |job| {
            let (messages, received) = channel();
            let (sent, answers) = unbounded_channel();
            let stop = Arc::new(AtomicBool::new(false));
            started.borrow_mut().push(Started { request: job.request, messages, answers, stop: Arc::clone(&stop) });

            Worker { messages: received, answers: sent, stop }
        });
    }

    pub(super) fn requests(&self) -> Vec<OperationRequest> {
        self.0.borrow().iter().map(|started| started.request.clone()).collect()
    }

    /// Say something from the operation that was started last.
    pub(super) fn say(&self, message: WorkerMessage) {
        let started = self.0.borrow();
        started.last().expect("an operation was started").messages.send(message).expect("the session listens");
    }

    pub(super) fn finish(&self, summary: &str, report: ProjectBatchReport) {
        self.say(WorkerMessage::Done(Ok(WorkerOutcome {
            summary: summary.into(),
            execution: Ok(report),
            status_scope: BTreeSet::new(),
        })));
    }

    fn is_stopped(&self) -> bool {
        self.0.borrow().last().expect("an operation was started").stop.load(Ordering::Relaxed)
    }

    pub(super) fn answer(&self) -> Option<Answer> {
        self.0.borrow_mut().last_mut().expect("an operation was started").answers.try_recv().ok()
    }
}

fn id(name: &str) -> ProjectDeviceId {
    ProjectDeviceId::new(name).expect("literal is an identifier")
}

pub(super) fn program(device: &str, operation: ProgrammingOperation) -> OperationRequest {
    OperationRequest::Program { operation, scope: ProgrammingScope::Device(id(device)), current_address: None }
}

/// What a load says of `device` that has succeeded.
fn report_of(device: &str, task: ProjectTask) -> ProjectBatchReport {
    let mut report = ProjectBatchReport::default();
    report.devices.push(ProjectDeviceReport::new(id(device), task));
    report
}

pub(super) fn window_on_bus<'a>(project: &Project, bus: &Bus) -> Harness<'a, App> {
    window_after(Theme::Light, Some(project), |app| {
        open_dimmer(app);
        bus.listen_to(app);
    })
}

/// Choose `entry` from the menu in the toolbar.
pub(super) fn choose(harness: &mut Harness<'_, App>, entry: &str) {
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

    bus.say(WorkerMessage::Phase(Phase::Connecting));
    bus.say(WorkerMessage::Phase(Phase::Executing));
    bus.say(WorkerMessage::Task("actuator: writing the parameters".into(), 3, 12));
    bus.say(WorkerMessage::Data(20, 80));
    harness.run_steps(20);
    harness.get_by_label("Connecting to the device");
    harness.get_by_label("Transferring data");
    assert!(has_text(&harness, "27 %"));
    assert!(!has_text(&harness, "writing the parameters"), "only the details have that");

    bus.finish("Programmed actuator", report_of("actuator", ProjectTask::Update));
    harness.run_steps(20);
    assert!(has_text(&harness, "Done"));

    harness.get_by_role_and_label(Role::Button, "Clear finished operations").click();
    harness.run_steps(20);
    assert!(has_text(&harness, "No operations yet."));
}

#[test]
fn an_operation_that_found_nothing_to_do_says_so() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);

    choose(&mut harness, "Program changes");
    bus.finish("Selected device has no stale project data", ProjectBatchReport::default());
    harness.run_steps(20);

    assert!(has_text(&harness, "All devices are up to date."));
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

    choose(&mut harness, "Program application");
    press(&mut harness, "Cancel");
    assert!(bus.requests().is_empty());

    choose(&mut harness, "Program application");
    press(&mut harness, "Create new keys");
    assert_eq!(bus.requests(), [program("actuator", ProgrammingOperation::Application)]);
}

#[test]
fn an_address_is_overwritten_once_the_present_one_is_known() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);

    choose(&mut harness, "Overwrite individual address");
    let field = |harness: &mut Harness<'_, App>, text: &str| {
        harness.get_by_role_and_label(Role::TextInput, "Current individual address").type_text(text);
        harness.run();
    };

    field(&mut harness, "15.15");
    assert!(has_text(&harness, "“15.15” is not a valid individual address, such as 1.1.10"));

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

    choose(&mut harness, "Program application");
    harness.get_by_role_and_label(Role::Button, "Program").click();
    harness.run();

    // The second one waits until the first one is through.
    assert_eq!(bus.requests(), [program("hall_button", ProgrammingOperation::Application)]);
    harness.get_by_role_and_label(Role::Group, "1.1.10 Kitchen button: Program application");

    bus.finish("Loaded hall_button", report_of("hall_button", ProjectTask::Update));
    harness.run_steps(20);
    assert_eq!(bus.requests().len(), 2);
    assert_eq!(bus.requests()[1], program("kitchen_button", ProgrammingOperation::Application));

    // The third one is taken out before its turn.
    harness.get_by_role_and_label(Role::Button, "Remove from queue").click();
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
    let address = IndividualAddress::new(1, 1, 100);
    bus.say(WorkerMessage::AwaitingProgrammingMode {
        device: id("actuator"),
        address,
        serial_number,
        interface: false,
    });
    harness.run_steps(20);
    assert!(has_text(&harness, "Press the programming button on this device to assign the address 1.1.100."));
    assert!(harness.query_by_label("Use the USB interface itself").is_none());

    harness.get_by_role_and_label(Role::Button, "Use the serial number").click();
    harness.run_steps(20);
    assert_eq!(bus.answer(), Some(Answer::UseSerialNumber));

    bus.say(WorkerMessage::Question { device: id("actuator"), question: LoadQuestion::FullDownload });
    harness.run_steps(20);
    assert!(has_text(&harness, "The device will be programmed completely"));
    press(&mut harness, "Cancel");
    assert_eq!(bus.answer(), Some(Answer::Answer(false)));
}

/// Accepting a lower sequence number gives up protection, so the question
/// names the device, the likely reason and what it costs.
#[test]
fn a_lower_sequence_number_is_accepted_only_by_its_own_button() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Program application");

    let question = LoadQuestion::LowerSequenceNumber { serial: [0, 0xFA, 0, 0, 0, 1] };

    for (button, accepted) in [("Accept lower number", true), ("Cancel", false)] {
        bus.say(WorkerMessage::Question { device: id("actuator"), question });
        harness.run_steps(20);
        assert!(has_text(&harness, "Lower sequence number"));
        assert!(has_text(&harness, "00FA:00000001"));
        assert!(has_text(&harness, "reset to its factory settings"));
        assert!(has_text(&harness, "old recorded telegrams"));

        press(&mut harness, button);
        assert_eq!(bus.answer(), Some(Answer::Answer(accepted)));
    }
}

/// A device that is merely off needs no new address, so that is not what is
/// offered first.
#[test]
fn a_device_that_does_not_answer_can_be_tried_again() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Program application");

    let absent = |answers_at| WorkerMessage::Question {
        device: id("actuator"),
        question: LoadQuestion::AbsentDevice { address: IndividualAddress::new(1, 1, 100), answers_at },
    };
    bus.say(absent(None));
    harness.run_steps(20);
    assert!(has_text(&harness, "Device not reachable"));
    assert!(has_text(&harness, "does not respond at the address 1.1.100."));
    press(&mut harness, "Try again");
    assert_eq!(bus.answer(), Some(Answer::Retry));

    bus.say(absent(None));
    harness.run_steps(20);
    press(&mut harness, "Assign by programming button");
    assert_eq!(bus.answer(), Some(Answer::Answer(true)));

    bus.say(absent(Some(IndividualAddress::new(15, 15, 255))));
    harness.run_steps(20);
    press(&mut harness, "Assign by serial number");
    assert_eq!(bus.answer(), Some(Answer::UseSerialNumber));
}

/// The pictures of the card and its questions, for a look at them.
#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn the_operations_draw_in_both_themes() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };
    let project = plain_house();

    for (theme, language, name) in [(Theme::Light, Language::English, "light"), (Theme::Dark, Language::German, "dark")]
    {
        let bus = Bus::default();
        let mut harness = window_after(theme, Some(&project), |app| {
            open_dimmer(app);
            bus.listen_to(app);
        });
        click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
        choose(&mut harness, "Program application");
        set_language(language);

        let save = |harness: &mut Harness<'_, App>, what: &str| {
            harness.run_steps(20);
            let picture = harness.render().expect("the adapter draws");
            picture.save(directory.join(format!("{what}-{name}.png"))).expect("the directory can be written to");
        };

        for phase in [Phase::Connecting, Phase::Checking, Phase::Executing] {
            bus.say(WorkerMessage::Phase(phase));
        }
        bus.say(WorkerMessage::Task("actuator: writing the parameters".into(), 7, 12));
        save(&mut harness, "progress");

        let address = IndividualAddress::new(1, 1, 100);
        let question = LoadQuestion::AbsentDevice { address, answers_at: None };
        bus.say(WorkerMessage::Question { device: id("actuator"), question });
        save(&mut harness, "unreachable");

        let serial_number = Some([0, 0xFA, 0, 0, 0, 1]);
        bus.say(WorkerMessage::AwaitingProgrammingMode {
            device: id("actuator"),
            address,
            serial_number,
            interface: true,
        });
        save(&mut harness, "button");

        bus.say(WorkerMessage::Done(Err("the connection was closed by the device".into())));
        save(&mut harness, "failed");
        set_language(Language::English);
    }
}

#[test]
fn a_key_that_is_none_is_refused_before_the_device_sees_it() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Program application");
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
    assert!(has_text(&harness, "The access key must have 8 hexadecimal digits."));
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

    harness.get_by_role_and_label(Role::Button, "Apply these values to the project").click();
    harness.run_steps(20);
    assert!(has_text(&harness, "Values applied: 1."));
    assert!(harness.state_mut().editor_mut().has_unsaved_edits());
}

/// A comparison of the dimmer, which holds 42 in place of the level 60 and is
/// linked with 1/0/9 in place of 1/0/1.
pub(super) fn differing_dimmer() -> ProjectBatchReport {
    let start = ResourceLocation::standard_memory(0x4000);
    let mut contents = DeviceContents::default();
    contents.image.merge(Segment::unmasked(start, vec![2, 0x11, 0x64, 0x08, 0x09]));
    contents.image.merge(Segment::unmasked(start.with_start(0x43F0), vec![42]));
    contents.tables = vec![PlacedTable {
        kind: TableKind::GroupAddresses,
        range: ImageRange::new(start, 5),
        pointers: Vec::new(),
        rows: vec![
            PlacedRow { offset: 1, length: 2, content: RowContent::OwnAddress(IndividualAddress::new(1, 1, 100)) },
            PlacedRow { offset: 3, length: 2, content: RowContent::GroupAddress(GroupAddress([0x08, 0x09])) },
        ],
    }];

    let mut comparison = Comparison::default();
    comparison.application_program_loaded = Some(true);
    comparison.parameters_loaded = Some(false);
    comparison.communication_part_loaded = Some(false);
    comparison.differences = vec![
        Difference::ObjectAddresses {
            object: 0,
            configured: vec![GroupAddress([0x08, 0x01])],
            device: vec![GroupAddress([0x08, 0x09])],
        },
        Difference::Contents(vec![OctetDifference { location: start.with_start(0x43F0), configured: 60, device: 42 }]),
    ];
    comparison.contents = Some(contents);

    let mut report = report_of("actuator", ProjectTask::Compare);
    report.devices[0].comparison = Some(comparison);
    report.devices[0].adjusted =
        Some(vec![ReadParameter::new("M-00FA_A-1_P-1", Ok(ParameterValue::Integer(42)), true)]);

    report
}

#[test]
fn a_comparison_names_what_differs_and_its_values_can_be_taken_over() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Compare with project");
    bus.finish("not shown", differing_dimmer());
    harness.run_steps(20);

    assert!(has_text(&harness, "The device differs from the project:"));
    assert!(has_text(&harness, "Project: 1/0/1\nDevice: 1/0/9"));
    harness.get_by_label("1 octet differs");
    assert!(has_text(&harness, "Project: 60\nDevice: 42"));
    assert!(harness.query_by_label("Show in memory").is_none(), "that is for the expert mode");

    harness.get_by_role_and_label(Role::Button, "Apply these values to the project").click();
    harness.run_steps(20);
    assert!(has_text(&harness, "Values applied: 1."));

    // One that has what it should has nothing more to say.
    let request = OperationRequest::Task { device: id("actuator"), task: DeviceTask::Compare };
    harness.state_mut().session_mut().enqueue(request).expect("the project is saved");
    let mut report = report_of("actuator", ProjectTask::Compare);
    let mut comparison = Comparison::default();
    comparison.application_program_loaded = Some(true);
    comparison.parameters_loaded = Some(true);
    report.devices[0].comparison = Some(comparison);
    bus.finish("not shown", report);
    harness.run_steps(20);
    assert!(has_text(&harness, "The device matches the project."));
    assert!(has_text(&harness, "Group communication could not be compared."));
}

#[test]
fn what_a_device_holds_is_shown_next_to_the_plan() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = planned_dimmer(&project, "Parameters", dimmer_plan());
    bus.listen_to(harness.state_mut());
    choose(&mut harness, "Compare with project");
    bus.finish("not shown", differing_dimmer());
    harness.run_steps(20);

    harness.get_by_role_and_label(Role::Button, "Show in memory").click();
    harness.run_steps(20);
    // The status is calculated anew after each operation.
    plan_dimmer(harness.state_mut(), dimmer_plan());
    harness.run_steps(20);
    assert!(is_in_front(&harness, "Memory"));
    assert!(has_text(&harness, "Device, read 20"));
    harness.get_by_role_and_label(Role::Row, "43F0h 1 octet Level 3Ch  60 2Ah  42");
    // Most of the segment was not read, which is no difference.
    assert!(has_text(&harness, "4000h · 2 octets differ"));

    harness.get_by_role_and_label(Role::Tab, "Tables").click();
    harness.run_steps(20);
    let own = "4001h 11 64 0 1.1.100 Own address";
    harness.get_by_role_and_label(Role::Row, own);
    harness.get_by_role_and_label(Role::Row, "4003h Not in the device 08 01 1 1/0/1 Kitchen light");
    harness.get_by_role_and_label(Role::Row, "4003h Only in the device 08 09 1/0/9");

    harness.get_by_role_and_label(Role::CheckBox, "Only differences").click();
    harness.run_steps(20);
    assert!(harness.query_by_role_and_label(Role::Row, own).is_none());
    harness.get_by_role_and_label(Role::Row, "4003h Only in the device 08 09 1/0/9");
}

#[test]
fn a_comparison_tells_how_the_security_and_the_ip_side_differ() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Compare with project, including program memory");

    let group = |line| GroupAddress([0x08, line]);
    let mut comparison = Comparison::default();
    comparison.application_program_loaded = Some(true);
    comparison.differences = vec![
        Difference::GroupKeys { missing: vec![group(1), group(2)], other: vec![group(3)], surplus: Vec::new() },
        Difference::SecurityPeers { missing: Vec::new(), surplus: vec![IndividualAddress::new(1, 1, 9)] },
        Difference::ObjectSecurity { object: 0, configured: 3, device: 0 },
        Difference::IpSetting { setting: IpSetting::AddressAssignment, configured: vec![4], device: vec![1] },
        Difference::IpSetting { setting: IpSetting::SecureRouting, configured: vec![1], device: vec![0] },
    ];
    let own = OctetDifference { location: ResourceLocation::standard_memory(0x4000), configured: 1, device: 2 };
    comparison.program_memory = Some(vec![own]);
    let mut report = report_of("actuator", ProjectTask::CompareAll);
    report.devices[0].comparison = Some(comparison);
    bus.finish("not shown", report);
    harness.run_steps(20);

    harness.get_by_label("Group keys missing in the device: 1/0/1, 1/0/2");
    harness.get_by_label("Group keys that are different in the device: 1/0/3");
    assert!(!has_text(&harness, "Group keys only in the device"));
    harness.get_by_label("Secured senders only in the device: 1.1.9");
    for sides in [
        "Project: Authentication and confidentiality\nDevice: Not secured",
        "Project: Automatic (DHCP)\nDevice: Fixed",
        "Project: On\nDevice: Off",
        "The program memory differs in 1 octet.",
    ] {
        assert!(has_text(&harness, sides), "{sides}");
    }
}

#[test]
fn the_security_tables_of_a_device_are_shown_next_to_the_plan() {
    let secured = |keys: &[u16], flags: u8, sequence| {
        let at = |property| ResourceLocation::property(17, 0, property, 0);
        let row = |index: usize, length: u32, content| PlacedRow { offset: index as u32 * length, length, content };
        let table = |kind, property, rows: Vec<PlacedRow>| PlacedTable {
            kind,
            range: ImageRange::new(at(property), rows.iter().map(|row| row.length).sum()),
            pointers: Vec::new(),
            rows,
        };
        let keys = keys.iter().enumerate();
        let sender = RowContent::Peer { address: IndividualAddress::new(1, 1, 9), sequence };

        [
            table(
                TableKind::GroupKeys,
                53,
                keys.map(|(index, connection)| row(index, 18, RowContent::GroupKey { connection: *connection }))
                    .collect(),
            ),
            table(TableKind::SecurityPeers, 54, vec![row(0, 8, sender)]),
            table(TableKind::ObjectSecurity, 61, vec![row(0, 1, RowContent::ObjectSecurity { number: 0, flags })]),
        ]
    };

    let (project, bus) = (plain_house(), Bus::default());
    let plan = || {
        let mut plan = dimmer_plan();
        plan.parts[0].tables.retain(|table| table.kind != TableKind::GroupKeys);
        plan.parts[0].tables.extend(secured(&[1], 3, 5));

        plan
    };
    let mut harness = planned_dimmer(&project, "Tables", plan());
    bus.listen_to(harness.state_mut());
    choose(&mut harness, "Compare with project");

    let mut report = differing_dimmer();
    let contents = report.devices[0].comparison.as_mut().and_then(|comparison| comparison.contents.as_mut());
    let contents = contents.expect("it was given some");
    contents.tables[0].rows[1].content = RowContent::GroupAddress(GroupAddress([0x08, 0x01]));
    contents.tables.extend(secured(&[1], 0, 70));
    contents.other_keys = vec![GroupAddress([0x08, 0x01])];
    bus.finish("not shown", report);
    harness.run_steps(20);
    plan_dimmer(harness.state_mut(), plan());
    harness.run_steps(20);

    let row_with = |harness: &Harness<'_, _>, text: &str| {
        harness
            .query_all_by_role(Role::Row)
            .any(|row| row.accesskit_node().label().is_some_and(|label| label.contains(text)))
    };
    for (table, different) in [("Group key table", "Different key"), ("Security of the objects", "Not secured")] {
        harness.get_by_label_contains(table).click();
        harness.run_steps(20);
        assert!(row_with(&harness, different), "{table}");
    }

    // The sequence number is another one with every telegram.
    harness.get_by_label_contains("Secured senders").click();
    harness.run_steps(20);
    assert!(row_with(&harness, "1.1.9"));
    harness.get_by_role_and_label(Role::CheckBox, "Only differences").click();
    harness.run_steps(20);
    assert!(!row_with(&harness, "1.1.9"));
}

#[test]
fn of_several_compared_devices_those_that_differ_are_listed() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    for device in ["actuator", "button"] {
        let request = OperationRequest::Task { device: id(device), task: DeviceTask::Compare };
        harness.state_mut().session_mut().enqueue(request).expect("the project is saved");
    }

    bus.finish("not shown", differing_dimmer());
    harness.run_steps(20);
    let mut report = report_of("button", ProjectTask::Compare);
    report.devices[0].comparison = Some(Comparison::default());
    bus.finish("not shown", report);
    harness.run_steps(20);

    harness.get_by_role_and_label(Role::Button, "Operations").click();
    harness.run_steps(20);
    harness.get_by_label("Compared devices: 2. Differing: 1.");
}

/// That it ended early was the user's wish, and no failure to look into.
#[test]
fn several_devices_can_be_stopped_after_the_present_one() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Program application");
    assert!(harness.query_by_label("Stop after this device").is_none(), "there is only one so far");

    bus.say(WorkerMessage::Devices(vec![id("actuator"), id("button"), id("relay")]));
    bus.say(WorkerMessage::Started(id("actuator")));
    harness.run_steps(20);
    harness.get_by_role_and_label(Role::Button, "Stop after this device").click();
    harness.run_steps(20);
    assert!(has_text(&harness, "Stops after this device."));
    assert!(harness.query_by_role_and_label(Role::Button, "Stop after this device").is_none());
    assert!(bus.is_stopped());

    let report = report_of("actuator", ProjectTask::Update);
    let mut failure = ProjectBatchFailure::new(ProjectBatchFailureStage::Preparation, report);
    failure.source = Some(Box::new(ProjectError::Cancelled));
    bus.say(WorkerMessage::Done(Ok(WorkerOutcome {
        summary: String::new(),
        execution: Err(ProjectError::ProjectBatch(Box::new(failure))),
        status_scope: BTreeSet::new(),
    })));
    harness.run_steps(20);
    assert!(has_text(&harness, "Stopped. 1 of 3 devices were programmed."));
    assert!(!has_text(&harness, icons::PROBLEM));
}

#[test]
fn everything_that_waits_is_taken_from_the_queue_at_once() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Device information");
    choose(&mut harness, "Compare with project");
    assert!(harness.query_by_label("Clear queue").is_none(), "one has a button of its own");
    choose(&mut harness, "Restart");

    harness.get_by_role_and_label(Role::Button, "Clear queue").click();
    harness.run_steps(20);
    bus.finish("actuator says:", report_of("actuator", ProjectTask::Info));
    harness.run_steps(20);
    assert_eq!(bus.requests().len(), 1);
}

/// The queue belongs to the project and not to what is in front.
#[test]
fn the_queue_goes_on_behind_another_page_and_is_not_closed_unasked() {
    let (project, bus) = (plain_house(), Bus::default());
    let mut harness = window_on_bus(&project, &bus);
    click_row(&mut harness, "1.1.100 Actuator", Modifiers::NONE);
    choose(&mut harness, "Device information");
    choose(&mut harness, "Compare with project");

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

#[test]
#[ignore = "needs a graphics adapter; run with --ignored"]
fn a_comparison_draws_in_both_themes() {
    let Some(directory) = std::env::var_os("ZWEIDRAEHTE_UI_PICTURES").map(PathBuf::from) else { return };
    let project = plain_house();

    for (theme, language, name) in [(Theme::Light, Language::English, "light"), (Theme::Dark, Language::German, "dark")]
    {
        let bus = Bus::default();
        let mut harness = planned_dimmer(&project, "Parameters", dimmer_plan());
        harness.ctx.set_theme(theme);
        bus.listen_to(harness.state_mut());
        choose(&mut harness, "Compare with project");
        bus.finish("not shown", differing_dimmer());
        harness.run_steps(20);

        harness.get_by_role_and_label(Role::Button, "Show in memory").click();
        harness.run_steps(20);
        plan_dimmer(harness.state_mut(), dimmer_plan());
        set_language(language);
        for (tab, what) in [(texts().memory, "memory"), (texts().tables, "tables")] {
            harness.run_steps(20);
            harness.get_by_role_and_label(Role::Tab, tab).click();
            harness.run_steps(20);
            let picture = harness.render().expect("the adapter draws");
            picture
                .save(directory.join(format!("compared-{what}-{name}.png")))
                .expect("the directory can be written to");
        }
        set_language(Language::English);
    }
}
