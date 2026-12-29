//! The queue of operations, with the test in place of the bus.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};

use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use zweidraehte_client::{BusTarget, FoundInterface, InterfaceAccess};
use zweidraehte_commissioning::interface::InterfaceKey;
use zweidraehte_commissioning::{
    Error as ProjectError, ProjectBatchFailure, ProjectBatchFailureStage, ProjectBatchReport, ProjectDeviceReport,
    ProjectTask, ReadParameter,
};
use zweidraehte_download::{Comparison, DeviceContents, ResourceLocation, Segment};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{KeyId, KeyKind, KeyMaterialSource, KeyScope, ProjectStore};
use zweidraehte_proto::address::IndividualAddress;

use super::{OperationPoll, Session, SessionSettings, TakenOver};
use crate::fixture::{bench, id, level, set_level};
use crate::interface::{CredentialProblem, EnteredCredentials, InterfaceError, InterfaceSelection, PinnedInterface};
use crate::project::SerialUpdates;
use crate::worker::{
    Answer, DeviceTask, InterfaceRequest, LoadQuestion, OperationRequest, Phase, ProgrammingOperation,
    ProgrammingScope, Worker, WorkerMessage, WorkerOutcome,
};
use crate::{DifferingParameter, Error, Operation, OperationState, ProjectEditor, Prompt, PromptError};

/// The bus side of an operation that was started.
struct Started {
    request: OperationRequest,
    upcoming: Vec<OperationRequest>,
    messages: Sender<WorkerMessage>,
    stop: Arc<AtomicBool>,
    answers: UnboundedReceiver<Answer>,
}

impl Started {
    fn done(&self, report: ProjectBatchReport) {
        self.messages
            .send(WorkerMessage::Done(Ok(WorkerOutcome {
                summary: "done".into(),
                execution: Ok(report),
                status_scope: BTreeSet::new(),
            })))
            .expect("the session listens");
    }
}

type Bus = Rc<RefCell<Vec<Started>>>;

fn session() -> (tempfile::TempDir, Session, Bus) {
    let (directory, editor) = bench();
    let mut session = Session::new(editor, SessionSettings::default());
    let bus = Bus::default();
    let started = Rc::clone(&bus);

    session.set_fixture_workers(move |job| {
        let (messages, received) = channel();
        let (sent, answers) = unbounded_channel();
        let stop = Arc::new(AtomicBool::new(false));
        started.borrow_mut().push(Started {
            request: job.request,
            upcoming: job.upcoming,
            messages,
            answers,
            stop: Arc::clone(&stop),
        });

        Worker { messages: received, answers: sent, stop }
    });

    (directory, session, bus)
}

fn ask(device: &str, task: DeviceTask) -> OperationRequest {
    OperationRequest::Task { device: id(device), task }
}

fn states(session: &Session) -> Vec<OperationState> {
    session.operations().iter().map(Operation::state).collect()
}

#[test]
fn each_operation_works_with_the_draft_of_the_moment_it_starts() {
    let (_directory, mut session, bus) = session();
    let on_disk = |session: &Session| fs::read_to_string(session.editor().path()).expect("project reads");

    set_level(session.editor_mut(), "button", 42).expect("level is in range");
    session.enqueue(ask("button", DeviceTask::Info)).expect("the first one starts");
    session.enqueue(ask("relay", DeviceTask::Compare)).expect("the second one waits");

    assert_eq!(states(&session), [OperationState::Running, OperationState::Queued]);
    assert_eq!(on_disk(&session), session.editor().project().source());

    // An edit made beside an operation is not for that one.
    set_level(session.editor_mut(), "relay", 17).expect("level is in range");
    session.refresh_status();
    assert!(session.editor().status().is_none(), "no status is calculated beside an operation");
    assert!(matches!(session.save(), Err(Error::OperationRunning)));
    assert_ne!(on_disk(&session), session.editor().project().source());

    bus.borrow()[0].done(ProjectBatchReport::default());
    assert_eq!(session.poll_operations(), OperationPoll::Finished);

    assert_eq!(states(&session), [OperationState::Finished, OperationState::Running]);
    assert_eq!(bus.borrow()[1].request, ask("relay", DeviceTask::Compare));
    assert_eq!(on_disk(&session), session.editor().project().source());
    assert!(session.editor().status().is_none(), "the next operation runs already");

    bus.borrow()[1].done(ProjectBatchReport::default());
    assert_eq!(session.poll_operations(), OperationPoll::Finished);
    assert!(session.editor().status().is_some(), "the last one is followed by a calculation");
}

#[test]
fn a_queue_the_project_cannot_be_saved_for_fails_and_does_not_wait() {
    let (_directory, mut session, bus) = session();
    for device in ["button", "relay", "button"] {
        session.enqueue(ask(device, DeviceTask::Info)).expect("project saves");
    }

    let outside = format!("{}# edited outside\n", session.editor().project().source());
    fs::write(session.editor().path(), outside).expect("project is written");
    bus.borrow()[0].done(ProjectBatchReport::default());
    session.poll_operations();

    assert_eq!(states(&session), [OperationState::Finished; 3]);
    assert_eq!(bus.borrow().len(), 1, "nothing reached the bus with another project");

    let results: Vec<_> = session.operations().iter().map(|operation| operation.result()).collect();
    assert_eq!(results[0], Some(Ok("done")));
    assert!(matches!(results[1], Some(Err(error)) if error.starts_with("saving the project: ")), "{results:?}");

    // With nothing in the way, whoever starts an operation hears of it.
    session.enqueue(ask("relay", DeviceTask::Info)).expect_err("the project is still another one");
    assert_eq!(session.operations().len(), 3);
}

#[test]
fn serials_an_operation_stored_do_not_keep_the_next_one_from_saving() {
    let (_directory, mut session, bus) = session();
    session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    session.enqueue(ask("relay", DeviceTask::Info)).expect("the second one waits");

    // The operation writes the serial number to the project it opened.
    let serial = Some([0, 0xFA, 0, 0, 0, 1]);
    let stored = session.editor().project().render_device_serial_update(&id("button"), serial).expect("serial renders");
    fs::write(session.editor().path(), stored).expect("project is written");

    let mut report = ProjectBatchReport::default();
    report.serial_updates = SerialUpdates::from([(id("button"), serial)]);
    bus.borrow()[0].done(report);
    session.poll_operations();

    assert_eq!(states(&session), [OperationState::Finished, OperationState::Running]);
    assert_eq!(session.editor().project().devices["button"].serial, serial);
}

#[test]
fn a_worker_that_dies_ends_its_operation() {
    let (_directory, mut session, bus) = session();
    let id = session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    bus.borrow_mut().clear();

    assert_eq!(session.poll_operations(), OperationPoll::Finished);
    let operation = session.operation(id).expect("it is kept with its result");
    assert_eq!(operation.result(), Some(Err("the operation stopped without a result")));
}

#[test]
fn a_running_operation_cannot_be_removed() {
    let (_directory, mut session, bus) = session();
    let running = session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    let queued = session.enqueue(ask("relay", DeviceTask::Restart)).expect("the second one waits");

    assert!(!session.remove_operation(running));
    assert!(session.remove_operation(queued));
    assert_eq!(states(&session), [OperationState::Running]);

    bus.borrow()[0].done(ProjectBatchReport::default());
    session.poll_operations();
    assert_eq!(bus.borrow().len(), 1, "a removed operation does not start");

    session.clear_finished_operations();
    assert!(session.operations().is_empty());
}

#[test]
fn a_wait_for_the_programming_button_takes_only_the_answers_it_offers() {
    let (_directory, mut session, bus) = session();
    session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    let say = |message| bus.borrow()[0].messages.send(message).expect("the session listens");

    let address = IndividualAddress::new(1, 1, 5);
    say(WorkerMessage::AwaitingProgrammingMode { device: id("button"), address, serial_number: None, interface: true });
    assert_eq!(session.poll_operations(), OperationPoll::Progress);

    let operation = session.running_mut().expect("an operation runs");
    assert_eq!(operation.use_serial_number(), Err(PromptError::NotAsked), "there is no known serial number");
    assert_eq!(operation.accept(), Err(PromptError::NotAsked));

    // The wait goes on after the interface was switched, but not twice.
    operation.switch_interface().expect("the interface can be switched");
    assert_eq!(
        operation.prompt(),
        Some(&Prompt::Assignment { device: id("button"), address, serial_number: None, interface: false })
    );
    assert_eq!(operation.switch_interface(), Err(PromptError::NotAsked));
    assert_eq!(bus.borrow_mut()[0].answers.try_recv(), Ok(Answer::SwitchInterface));

    say(WorkerMessage::Task("Found".into(), 0, 0));
    session.poll_operations();
    let operation = session.running_mut().expect("an operation runs");
    assert_eq!(operation.prompt(), None, "the device was found");
    assert_eq!(operation.decline(), Err(PromptError::NotAsked));
}

#[test]
fn the_phases_start_anew_with_each_device_and_only_an_absent_one_is_tried_again() {
    let (_directory, mut session, bus) = session();
    session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    let say = |message| bus.borrow()[0].messages.send(message).expect("the session listens");

    say(WorkerMessage::Devices(vec![id("button"), id("relay")]));
    say(WorkerMessage::Started(id("button")));
    say(WorkerMessage::Phase(Phase::Connecting));
    say(WorkerMessage::Phase(Phase::Executing));
    say(WorkerMessage::Phase(Phase::Connecting));
    session.poll_operations();
    let operation = session.running().expect("an operation runs");
    assert_eq!(operation.turn(), Some((&id("button"), 1, 2)));
    assert_eq!(operation.phases(), [Phase::Preparing, Phase::Connecting, Phase::Executing]);
    assert_eq!(operation.phase(), Phase::Connecting, "the load started over");

    say(WorkerMessage::Started(id("relay")));
    say(WorkerMessage::Question { device: id("relay"), question: LoadQuestion::FullDownload });
    session.poll_operations();
    let operation = session.running_mut().expect("an operation runs");
    assert_eq!(operation.turn(), Some((&id("relay"), 2, 2)));
    assert_eq!(operation.phases(), [Phase::Connecting]);
    assert_eq!(operation.retry(), Err(PromptError::NotAsked), "the device did answer");

    let question = LoadQuestion::AbsentDevice { address: IndividualAddress::new(1, 1, 6), answers_at: None };
    say(WorkerMessage::Question { device: id("relay"), question });
    session.poll_operations();
    session.running_mut().expect("an operation runs").retry().expect("it can be tried again");
    assert_eq!(bus.borrow_mut()[0].answers.try_recv(), Ok(Answer::Retry));
}

/// What was done stays done, and what is behind the operation in the queue still
/// has its turn.
#[test]
fn an_operation_on_several_devices_stops_before_the_next_one() {
    let (_directory, mut session, bus) = session();
    let first = session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    session.enqueue(ask("relay", DeviceTask::Info)).expect("project saves");
    let say = |message| bus.borrow()[0].messages.send(message).expect("the session listens");

    assert!(!session.running_mut().expect("an operation runs").stop(), "there is no other device yet");

    say(WorkerMessage::Devices(vec![id("button"), id("relay")]));
    say(WorkerMessage::Started(id("button")));
    session.poll_operations();
    let operation = session.running_mut().expect("an operation runs");
    assert!(operation.stop());
    assert!(operation.is_stopping());
    assert!(!operation.can_stop(), "it was asked to already");
    assert!(bus.borrow()[0].stop.load(Ordering::Relaxed));

    let mut report = ProjectBatchReport::default();
    report.devices.push(ProjectDeviceReport::new(id("button"), ProjectTask::Info));
    let mut failure = ProjectBatchFailure::new(ProjectBatchFailureStage::Preparation, report);
    failure.source = Some(Box::new(ProjectError::Cancelled));
    say(WorkerMessage::Done(Ok(WorkerOutcome {
        summary: String::new(),
        execution: Err(ProjectError::ProjectBatch(Box::new(failure))),
        status_scope: BTreeSet::new(),
    })));
    session.poll_operations();

    let operation = session.operation(first).expect("it is kept");
    assert_eq!(operation.stopped_after(), Some((1, 2)));
    assert!(!operation.is_stopping());
    assert_eq!(states(&session), [OperationState::Finished, OperationState::Running]);
}

#[test]
fn a_stop_before_the_last_device_changes_nothing() {
    let (_directory, mut session, bus) = session();
    session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    let say = |message| bus.borrow()[0].messages.send(message).expect("the session listens");

    say(WorkerMessage::Devices(vec![id("button"), id("relay")]));
    say(WorkerMessage::Started(id("button")));
    say(WorkerMessage::Started(id("relay")));
    session.poll_operations();

    assert!(!session.running_mut().expect("an operation runs").stop());
    assert!(!bus.borrow()[0].stop.load(Ordering::Relaxed));
}

#[test]
fn the_queue_is_cleared_without_the_running_operation() {
    let (_directory, mut session, _bus) = session();
    for device in ["button", "relay", "button"] {
        session.enqueue(ask(device, DeviceTask::Info)).expect("project saves");
    }

    session.clear_queued_operations();
    assert_eq!(states(&session), [OperationState::Running]);
}

#[test]
fn values_read_from_a_device_are_taken_over_as_one_edit() {
    let (_directory, mut session, bus) = session();
    let read = session.enqueue(ask("button", DeviceTask::Read)).expect("project saves");

    let mut found = ProjectDeviceReport::new(id("button"), ProjectTask::Read);
    found.adjusted = Some(vec![
        ReadParameter::new("M-00FA_A-1_P-1", Ok(ParameterValue::Integer(42)), true),
        ReadParameter::new("M-00FA_A-1_P-9", Ok(ParameterValue::Integer(3)), true),
        ReadParameter::new("M-00FA_A-1_P-8", Err("no value".to_owned()), false),
    ]);
    let mut report = ProjectBatchReport::default();
    report.devices.push(found);
    bus.borrow()[0].done(report);
    session.poll_operations();

    assert!(session.operation(read).expect("it is kept").read_differs());
    assert_eq!(
        session.take_over_read(read).expect("the device is open"),
        Some(TakenOver { taken: 1, unshown: 1, unread: 1 })
    );
    assert_eq!(level(session.editor(), "button"), Some(ParameterValue::Integer(42)));

    session.editor_mut().undo().expect("undo").expect("one edit");
    assert!(!session.editor().has_unsaved_edits());

    // Any other operation has nothing to take over.
    let info = session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    assert_eq!(session.take_over_read(info).expect("nothing fails"), None);
}

#[test]
fn what_a_comparison_read_is_kept_until_the_device_is_written_to() {
    let (_directory, mut session, bus) = session();
    let compare = |session: &mut Session| {
        let operation = session.enqueue(ask("button", DeviceTask::Compare)).expect("project saves");

        let mut contents = DeviceContents::default();
        contents.image.merge(Segment::unmasked(ResourceLocation::standard_memory(0x4000), vec![42]));
        let mut comparison = Comparison::default();
        comparison.contents = Some(contents);
        let mut found = ProjectDeviceReport::new(id("button"), ProjectTask::Compare);
        found.comparison = Some(comparison);
        found.adjusted = Some(vec![
            ReadParameter::new("M-00FA_A-1_P-1", Ok(ParameterValue::Integer(42)), true),
            ReadParameter::new("M-00FA_A-1_P-9", Ok(ParameterValue::Integer(3)), true),
        ]);
        let mut report = ProjectBatchReport::default();
        report.devices.push(found);
        bus.borrow().last().expect("it was started").done(report);
        session.poll_operations();

        operation
    };

    let operation = compare(&mut session);
    let reading = session.reading(&id("button")).expect("the device was read");
    assert_eq!(reading.contents.image.byte_at(ResourceLocation::standard_memory(0x4000)), 42);
    assert!(session.reading(&id("relay")).is_none());

    // The product shows the first parameter only.
    let differing = session.differing_parameters(operation).expect("the device is open");
    assert_eq!(differing.unshown, 1);
    assert_eq!(differing.shown, [DifferingParameter {
        reference: "M-00FA_A-1_P-1_R-1".into(),
        project: Some(ParameterValue::Integer(60)),
        device: Ok(ParameterValue::Integer(42)),
    }]);
    session.take_over_read(operation).expect("the device is open").expect("there is a value");
    assert_eq!(level(session.editor(), "button"), Some(ParameterValue::Integer(42)));

    // A restart changes nothing of it, a download does.
    for (task, is_kept) in [(ProjectTask::Reset, true), (ProjectTask::Update, false)] {
        session.enqueue(ask("button", DeviceTask::Restart)).expect("project saves");
        let mut report = ProjectBatchReport::default();
        report.devices.push(ProjectDeviceReport::new(id("button"), task));
        bus.borrow().last().expect("it was started").done(report);
        session.poll_operations();

        assert_eq!(session.reading(&id("button")).is_some(), is_kept, "{task:?}");
    }

    // Nor does it hold for a device that was written to by hand.
    compare(&mut session);
    let [button, other] = [10, 99].map(|device| IndividualAddress::new(1, 1, device));
    session.forget_readings(other);
    assert!(session.reading(&id("button")).is_some());
    session.forget_readings(button);
    assert!(session.reading(&id("button")).is_none());
}

/// The group address `blinds` is linked with both devices, which use Data
/// Secure, so it is secured without being told to.
fn link_blinds(session: &mut Session) {
    let linked = session.editor_mut().edit_project("Linked blinds", |project| {
        let source = project.source().replace("on lights }", "on lights also on blinds }");

        Ok(format!("ga blinds = 1/0/2\nnet blinds : 1.001 {{ security automatic }}\n{source}"))
    });

    linked.expect("the project can be edited");
}

fn group_key(session: &Session, net: &str) -> Option<Vec<u8>> {
    let keys = ProjectStore::open_keys(session.editor().path()).expect("the keys can be read")?;
    let id = KeyId { scope: KeyScope::Group(net.into()), kind: KeyKind::GroupKey };

    keys.read(&id, None).expect("the key can be read").map(|record| record.value.key16().expect("a group key").to_vec())
}

#[test]
fn devices_can_be_programmed_with_a_new_group_address_that_was_not_saved() {
    let (_directory, mut session, bus) = session();
    link_blinds(&mut session);
    assert!(session.editor().has_unsaved_edits());
    assert_eq!(group_key(&session, "blinds"), None);

    let program = |device: &str| OperationRequest::Program {
        operation: ProgrammingOperation::Partial,
        scope: ProgrammingScope::Device(id(device)),
        current_address: None,
    };
    session.enqueue(program("button")).expect("the first one starts");
    session.enqueue(program("relay")).expect("the second one waits");

    // Both the link and its key are on disk before the first load starts,
    // since that reads them there.
    let saved = fs::read_to_string(session.editor().path()).expect("project reads");
    assert!(saved.contains("on blinds"));
    let key = group_key(&session, "blinds");
    assert!(key.is_some());

    // The second device gets the same key.
    bus.borrow()[0].done(ProjectBatchReport::default());
    session.poll_operations();
    assert_eq!(states(&session), [OperationState::Finished, OperationState::Running]);
    assert_eq!(group_key(&session, "blinds"), key);
}

#[test]
fn keys_are_lost_where_the_saved_project_needs_some_and_there_is_no_store() {
    let (directory, session, _bus) = session();
    assert!(!session.has_lost_keys().expect("the keys can be read"));

    fs::remove_file(directory.path().join("keys.toml")).expect("the keys are there");
    assert!(session.has_lost_keys().expect("the project can be read"));

    // One that needs none on disk has lost none, whatever the draft needs.
    let plain = session.editor().project().source().replace("authentication_confidentiality", "plain");
    fs::write(session.editor().path(), plain).expect("project is written");
    let mut session =
        Session::new(ProjectEditor::open(session.editor().path()).expect("project opens"), SessionSettings::default());
    link_blinds(&mut session);
    assert!(!session.has_lost_keys().expect("the project can be read"));
}

// ================================================================================
// Choosing an interface
// ================================================================================

fn found_server(serial: Option<[u8; 6]>, is_secured: bool) -> FoundInterface {
    let mut access = InterfaceAccess::Ip {
        control: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 3671),
        tunnelling: true,
        routing: None,
        device_management: None,
        secured: Default::default(),
    };
    if let InterfaceAccess::Ip { secured, .. } = &mut access {
        secured.tunnelling = is_secured;
    }

    let mut found = FoundInterface::new("Hall", access);
    found.serial_number = serial;

    found
}

/// Let the operation that was started last ask for an interface.
fn ask_for_interface(session: &mut Session, bus: &Bus) {
    let request = WorkerMessage::InterfaceRequest(InterfaceRequest::default());
    bus.borrow().last().expect("an operation runs").messages.send(request).expect("the session listens");
    session.poll_operations();
    assert!(matches!(session.running().and_then(Operation::prompt), Some(Prompt::Interface(_))));
}

#[test]
fn a_chosen_interface_is_confirmed_for_the_queue_or_from_then_on() {
    let (_directory, mut session, bus) = session();
    let hall = found_server(Some([0x00, 0xC5, 0, 0, 0, 9]), false);
    let key = InterfaceKey::of(&hall).expect("it has a serial number");

    session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    session.enqueue(ask("relay", DeviceTask::Info)).expect("the second one waits");
    ask_for_interface(&mut session, &bus);
    session.choose_interface(&hall, false).expect("it can be used");

    let answer = bus.borrow_mut()[0].answers.try_recv();
    assert!(matches!(answer, Ok(Answer::Interface(chosen)) if chosen.found == hall));

    for index in 0..2 {
        assert!(session.interface_knowledge().is_confirmed(&key), "operation {index} does not ask again");
        bus.borrow()[index].done(ProjectBatchReport::default());
        session.poll_operations();
    }
    assert!(!session.interface_knowledge().is_confirmed(&key), "the queue is through");

    session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    ask_for_interface(&mut session, &bus);
    session.choose_interface(&hall, true).expect("it can be used");
    bus.borrow()[2].done(ProjectBatchReport::default());
    session.poll_operations();
    assert!(session.interface_knowledge().is_confirmed(&key));

    // The project says so to whoever opens it next.
    let editor = ProjectEditor::open(session.editor().path()).expect("project opens");
    assert!(Session::new(editor, SessionSettings::default()).interface_knowledge().is_confirmed(&key));
}

/// The interface chosen by hand is the one of the project the next time, too,
/// unless the program is told another one when it starts.
#[test]
fn a_choice_by_hand_is_kept_with_the_project() {
    let (_directory, mut session, _bus) = session();
    let hall = PinnedInterface::of(&found_server(Some([0x00, 0xC5, 0, 0, 0, 9]), false)).expect("a server");
    session.use_interface(InterfaceSelection::Pinned(hall.clone())).expect("it can be kept");

    let open_again = |settings| Session::new(ProjectEditor::open(session.editor().path()).expect("it opens"), settings);
    let again = open_again(SessionSettings::default());
    assert!(matches!(&again.settings().interface, InterfaceSelection::Pinned(kept) if *kept == hall));

    let started_with = InterfaceSelection::Fixed(BusTarget::Ip(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 30), 3671)));
    let mut again = open_again(SessionSettings { interface: started_with.clone(), ..SessionSettings::default() });
    assert!(matches!(again.settings().interface, InterfaceSelection::Fixed(_)));
    again.use_interface(started_with).expect("there is nothing to keep");
    let again = open_again(SessionSettings::default());
    assert!(matches!(again.settings().interface, InterfaceSelection::Pinned(_)), "it was for that time only");
}

/// The first operation can ask for an interface that only a later one needs, and
/// giving up counts for all of them.
#[test]
fn a_queue_is_asked_for_its_interface_once() {
    let (_directory, mut session, bus) = session();
    let requests = [ask("button", DeviceTask::Info), ask("relay", DeviceTask::Info), ask("relay", DeviceTask::Compare)];
    let ids = session.enqueue_all(requests.clone()).expect("project saves");
    assert_eq!(ids.len(), 3);
    assert_eq!(bus.borrow()[0].upcoming, requests[1..]);

    ask_for_interface(&mut session, &bus);
    session.running_mut().expect("it asks").decline().expect("it can be declined");
    let refused = WorkerMessage::Done(Err("no interface was chosen".into()));
    bus.borrow()[0].messages.send(refused).expect("the session listens");
    session.poll_operations();

    assert_eq!(bus.borrow().len(), 1, "no other operation starts");
    for operation in session.operations() {
        assert_eq!(operation.result(), Some(Err("no interface was chosen")));
    }
}

#[test]
fn a_secured_interface_is_chosen_once_its_credentials_were_entered() {
    let (_directory, mut session, bus) = session();
    let hall = found_server(None, true);
    session.enqueue(ask("button", DeviceTask::Info)).expect("project saves");
    ask_for_interface(&mut session, &bus);

    let refused = session.choose_interface(&hall, false);
    assert!(matches!(refused, Err(InterfaceError::SecureTunnel(_))), "{refused:?}");
    assert!(session.running().and_then(Operation::prompt).is_some(), "it goes on waiting");

    let mut entered = EnteredCredentials { user: "2".into(), ..EnteredCredentials::default() };
    assert_eq!(session.enter_credentials(&hall, &entered), Err(CredentialProblem::Password));
    entered.password = "secret".into();
    session.enter_credentials(&hall, &entered).expect("they are complete");
    session.choose_interface(&hall, false).expect("its credentials are known");

    let Ok(Answer::Interface(chosen)) = bus.borrow_mut()[0].answers.try_recv() else { panic!("an interface") };
    let key = InterfaceKey::of(&hall).expect("it has an endpoint");
    assert_eq!(chosen.knowledge.credentials_of(&key).map(|credentials| credentials.user_id), Some(2));
}

/// Each operation gets the recorder, the queued ones as well.
#[test]
fn operations_record_what_they_send_where_the_session_says() {
    let (_directory, mut session, _bus) = session();
    let recorded = Rc::new(std::cell::Cell::new(0));
    let count = Rc::clone(&recorded);
    session.set_fixture_workers(move |job| {
        count.set(count.get() + usize::from(job.traffic.is_some()));
        let (messages, received) = channel();
        let (answers, _) = unbounded_channel();
        messages.send(WorkerMessage::Done(Err("there is no bus".into()))).expect("the worker is held");

        Worker { messages: received, answers, stop: Arc::new(AtomicBool::new(false)) }
    });

    session.enqueue(ask("button", DeviceTask::Info)).expect("the project can be saved");
    while session.poll_operations() != OperationPoll::Finished {}
    assert_eq!(recorded.get(), 0, "nobody wants it yet");

    session.record_traffic(crate::monitor::Capture::default().own_traffic());
    session.enqueue(ask("button", DeviceTask::Info)).expect("the project can be saved");
    session.enqueue(ask("relay", DeviceTask::Info)).expect("the project can be saved");
    while session.running().is_some() {
        session.poll_operations();
    }
    assert_eq!(recorded.get(), 2);
}
