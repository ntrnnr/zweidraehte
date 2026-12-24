//! The queue of operations, with the test in place of the bus.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::rc::Rc;
use std::sync::mpsc::{Sender, channel};

use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use zweidraehte_commissioning::{ProjectBatchReport, ProjectDeviceReport, ProjectTask, ReadParameter};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{KeyId, KeyKind, KeyMaterialSource, KeyScope, ProjectStore};

use super::{OperationPoll, Session, SessionSettings, TakenOver};
use crate::fixture::{bench, id, level, set_level};
use crate::project::SerialUpdates;
use crate::worker::{
    Answer, DeviceTask, OperationRequest, ProgrammingOperation, ProgrammingScope, Worker, WorkerMessage, WorkerOutcome,
};
use crate::{Error, Operation, OperationState, ProjectEditor, Prompt, PromptError};

/// The bus side of an operation that was started.
struct Started {
    request: OperationRequest,
    messages: Sender<WorkerMessage>,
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
        started.borrow_mut().push(Started { request: job.request, messages, answers });

        Worker { messages: received, answers: sent }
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

    say(WorkerMessage::AwaitingProgrammingMode { serial_number: None, interface: true });
    assert_eq!(session.poll_operations(), OperationPoll::Progress);

    let operation = session.running_mut().expect("an operation runs");
    assert_eq!(operation.use_serial_number(), Err(PromptError::NotAsked), "there is no known serial number");
    assert_eq!(operation.accept(), Err(PromptError::NotAsked));

    // The wait goes on after the interface was switched, but not twice.
    operation.switch_interface().expect("the interface can be switched");
    assert_eq!(operation.prompt(), Some(&Prompt::Assignment { serial_number: None, interface: false }));
    assert_eq!(operation.switch_interface(), Err(PromptError::NotAsked));
    assert_eq!(bus.borrow_mut()[0].answers.try_recv(), Ok(Answer::SwitchInterface));

    say(WorkerMessage::Task("Found".into(), 0, 0));
    session.poll_operations();
    let operation = session.running_mut().expect("an operation runs");
    assert_eq!(operation.prompt(), None, "the device was found");
    assert_eq!(operation.decline(), Err(PromptError::NotAsked));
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
