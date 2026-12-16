//! The conformance application's shadow objects.
//!
//! The group-object templates (08/03/07 §1.4.1) test a BCU1-style sample
//! application. Next to the object under test, GO0, it has three shadow
//! objects through which the tester reaches GO0's insides over the bus:
//!
//! - GO1 holds GO0's communication flags (03/05/01 §4.8.1 Table 33). A
//!   write sets them, which is how the tester asks GO0 to send a read or
//!   a write; a read reports them.
//! - GO2 holds GO0's configuration flags in the CO table. A write changes
//!   them; a read reports them.
//! - GO3 holds GO0's value. A write sets it without touching the flags; a
//!   read reports it.
//!
//! This is application code, so it runs as one: a task that reacts to the
//! stack's object events and asks for sends through the [`Stack`]. After
//! every event it writes GO0's current state into the shadows, so a read
//! of a shadow, which the stack answers from the stored value, reports
//! what GO0 holds now. The events cover every change of GO0's state: a
//! value from the bus (`Updated`, `ReadResponse`), a value the
//! application set (`LocallyUpdated`) and the end of a send
//! (`Transmitted`, `TransmitFailed`). A shadow write handled here changes
//! GO0 in the same pass.
//!
//! The event channel keeps only a few messages per subscriber. A burst
//! this task did not keep up with shows up as `Lagged`; the mirror then
//! simply runs again, because it copies state rather than replaying
//! changes. A lost shadow write cannot be recovered that way, but the
//! templates leave time between their writes.

use embassy_sync::pubsub::WaitResult;
use zweidraehte_device::{
    Stack, StackDefinition,
    objects::{
        comm::{ComObjectEvent, ComObjectIndex, ComObjectStatus, ComObjects},
        tables::{CommunicationObjectTable, HasCommunicationObjectTable},
    },
    prelude::ComObjectFlags,
};

/// One object under test and its three shadows, by logical (DSL) index.
#[derive(Debug, Clone, Copy)]
pub struct ShadowSet {
    /// GO0: the object under test.
    pub main: u16,
    /// GO1: GO0's communication flags, one octet.
    pub comm_flags: u16,
    /// GO2: GO0's configuration flags, one octet.
    pub config_flags: u16,
    /// GO3: GO0's value, the same size as GO0.
    pub value: u16,
}

/// Run the shadow objects of `sets` for as long as the DUT runs.
///
/// Spawn the task that calls this before the stack runner: it subscribes
/// first, so that no event of the first case is published before it
/// listens.
pub async fn run_shadow_objects<S>(stack: Stack<'static, S>, sets: &[ShadowSet]) -> !
where
    S: StackDefinition,
    S::State: HasCommunicationObjectTable,
{
    let mut events = stack.events();
    mirror(stack, sets);

    loop {
        match events.next_message().await {
            WaitResult::Lagged(missed) => {
                log::warn!("shadow objects missed {missed} object events; mirroring again");
            }
            WaitResult::Message((index, ComObjectEvent::Updated | ComObjectEvent::ReadResponse)) => {
                let written = index.index();
                for set in sets {
                    apply_shadow_write(stack, set, written);
                }
            }
            WaitResult::Message(_) => {}
        }
        mirror(stack, sets);
    }
}

/// Carry a value written to one of `set`'s shadows over to GO0.
fn apply_shadow_write<S>(stack: Stack<'static, S>, set: &ShadowSet, written: u16)
where
    S: StackDefinition,
    S::State: HasCommunicationObjectTable,
{
    let main_asap = set.main + S::FIRST_ASAP;

    if written == set.comm_flags {
        let flags = first_octet(stack, set.comm_flags);
        let status = ComObjectStatus::from_flags_byte(flags);

        // While GO0 is sending, its next confirmation owns the status; the
        // write is dropped, as the stack would refuse a request then too.
        if stack.objects().borrow().status(set.main) == Some(ComObjectStatus::Busy) {
            log::warn!("shadow write of flags {flags:#04x} to GO {} dropped: the object is sending", set.main);
            return;
        }

        // A transmit request is a request to the stack, which sends it as
        // it sends any other; every other status is just stored.
        let requested = match status {
            ComObjectStatus::WriteRequest => stack.write_object_by_asap(main_asap).is_ok(),
            ComObjectStatus::ReadQueued => stack.read_object_by_asap(main_asap).is_ok(),
            _ => {
                stack.objects().borrow_mut().set_status(set.main, status);
                true
            }
        };
        debug_assert!(requested, "an object that is not sending accepts a request");
    } else if written == set.config_flags {
        let flags = ComObjectFlags::from_byte(first_octet(stack, set.config_flags));
        stack.communication_object_table().borrow_mut().set_object_flags(main_asap, flags);
    } else if written == set.value {
        copy_value(&mut *stack.objects().borrow_mut(), set.value, set.main);
    }
}

/// Write GO0's current state into every shadow of `sets`.
///
/// The shadows are written in storage, not through the stack: a shadow is
/// a view of GO0, and sending or flagging it would change what it shows.
fn mirror<S>(stack: Stack<'static, S>, sets: &[ShadowSet])
where
    S: StackDefinition,
    S::State: HasCommunicationObjectTable,
{
    for set in sets {
        let config = stack.communication_object_table().borrow().object_flags(set.main + S::FIRST_ASAP);

        let mut objects = stack.objects().borrow_mut();
        let Some(status) = objects.status(set.main) else {
            continue;
        };
        if let Some(shadow) = objects.value_mut(set.comm_flags) {
            shadow[0] = status.to_flags_byte();
        }
        if let (Some(config), Some(shadow)) = (config, objects.value_mut(set.config_flags)) {
            shadow[0] = config.to_byte();
        }
        copy_value(&mut *objects, set.main, set.value);
    }
}

/// Copy the value of object `from` into object `to` if both have the same
/// size. The shadows are small (GO0 is one or three octets here), so the
/// copy goes through a buffer on the stack rather than borrowing both
/// objects at once.
fn copy_value<C: ComObjects>(objects: &mut C, from: u16, to: u16) {
    let mut buffer = [0u8; 14];
    let Some(len) = objects.value(from).filter(|value| value.len() <= buffer.len()).map(|value| {
        buffer[..value.len()].copy_from_slice(value);
        value.len()
    }) else {
        return;
    };
    if let Some(target) = objects.value_mut(to)
        && target.len() == len
    {
        target.copy_from_slice(&buffer[..len]);
    }
}

/// The first octet of the object at `logical`, or 0 if it has none.
fn first_octet<S: StackDefinition>(stack: Stack<'static, S>, logical: u16) -> u8 {
    stack.objects().borrow().value(logical).and_then(|value| value.first().copied()).unwrap_or(0)
}
