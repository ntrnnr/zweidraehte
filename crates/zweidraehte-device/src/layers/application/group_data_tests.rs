//! Exercise the real group-data handlers against retained, invalid tables.

use crate::buffers::BufferManager;
use core::cell::RefCell;

use crate::{
    DeviceDefinition, NoParams, Stack, StackResources,
    bcus::system_b::{SystemBStateInit, Tp1},
    layers::linklayers::mock::{InjectedFrame, MockLinkLayerBuilder},
    objects::{
        comm::ComObjectStatus,
        tables::{
            HasAddressTable, HasApplication, HasAssociationTable, HasCommunicationObjectTable, HasLoadStateMachine,
            HasRunStateMachine, LoadEvent, RunConditions, RunEvent,
        },
    },
    storage::StaticIdentity,
};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, channel::Channel};
use zweidraehte_ets_model::ets_com_objects;
use zweidraehte_proto::{
    device::{DeviceDescriptor, MaskVersion},
    dpt::{DPT_Scaling, DPT_Switch, DPT_Value_4_Ucount},
};

#[ets_com_objects]
pub struct AmbientObjects {
    #[ets(index = 0, flags = C | W | R | LOW)]
    pub white: DPT_Scaling,

    #[ets(index = 1, flags = C | W | R | LOW)]
    pub enabled: DPT_Switch,

    #[ets(index = 2, flags = C | W | R | T | LOW)]
    pub counter: DPT_Value_4_Ucount,
}

const DEVICE: DeviceDescriptor = DeviceDescriptor::new(MaskVersion::SystemBTp1, 0x00FA, [0; 6], 0xF001, 1, 2, 2, 3, 0);

struct AmbientDevice;

impl DeviceDefinition for AmbientDevice {
    type Buffers = BufferManager<4>;
    const DEVICE: &'static DeviceDescriptor = &DEVICE;

    type Params = NoParams;
    type ComObjects = AmbientObjects;
    type LinkLayer = MockLinkLayerBuilder<1>;
}

type Definition = Tp1<AmbientDevice>;

fn stack() -> Stack<'static, Definition> {
    let resources = Box::leak(Box::new(StackResources::<Definition>::new()));
    let injection = Box::leak(Box::new(Channel::<NoopRawMutex, InjectedFrame, 1>::new()));
    let (link, _) = MockLinkLayerBuilder::new(injection);
    let (stack, _) = crate::new(
        resources,
        link,
        SystemBStateInit::new(StaticIdentity::new([0; 6])),
        (),
        Definition::memory_map(),
        &(),
    )
    .expect("the test storage loads");

    stack
}

fn load<T: HasLoadStateMachine>(resource: &RefCell<T>) {
    let mut resource = resource.borrow_mut();

    resource.write_lsm(&[LoadEvent::StartLoading.into()], None);
    resource.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
}

fn start_application(stack: Stack<'_, Definition>) {
    let state = stack.state();

    load(state.app());
    state.app().borrow_mut().handle_run_event(RunEvent::Loaded, RunConditions::Fulfilled);
    state.app().borrow_mut().handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
}

fn load_tables(stack: Stack<'_, Definition>) {
    let state = stack.state();

    load(state.adt());
    load(state.ast());
    load(state.cot());
}

#[test]
fn unloaded_retained_tables_block_group_input_output_and_read_on_init() {
    use crate::{
        context::layer::LayerContext, layers::application::group_data::GroupDataProvider, objects::tables::TableMemory,
    };
    use zweidraehte_proto::messages::{
        apdu::group_value::GroupValueWriteRequest,
        builder::MessageBuilder,
        knx::{ApciCode, DestinationAddress, Priority, ServiceType},
    };

    for unloaded in 0..4 {
        let stack = stack();
        let state = stack.state();
        state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
        state.ast().borrow_mut().write(0, &[0, 1, 0, 1, 0, 1]);
        state.cot().borrow_mut().write(0, &[0, 2, 0xdf, 7, 0xdf, 0]);
        start_application(stack);
        load_tables(stack);

        let buffers = Box::leak(Box::new([[0u8; 128]; 4]));
        // SAFETY: both manager and backing memory live for the whole test run.
        let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
        let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
        let group = GroupDataProvider::new(state, &context);
        let frame = |value| {
            MessageBuilder::new_request(
                manager
                    .dyn_buffer_manager()
                    .try_alloc_with_size(GroupValueWriteRequest::full_msg_len(1))
                    .expect("small test pool"),
                ServiceType::T_GroupData_Ind,
                Priority::Low,
                DestinationAddress::ConnectionNr(1),
            )
            .with_application(ApciCode::GroupValueWrite)
            .with_data(|buffer| GroupValueWriteRequest::write_full(buffer, &[value]))
            .into_inner()
        };

        group.handle_write_or_response(&frame(99), ApciCode::GroupValueWrite);
        assert_eq!(u8::from(stack.objects().borrow().white.value), 99);

        match unloaded {
            0 => state.adt().borrow_mut().write_lsm(&[LoadEvent::Unload.into()], None),
            1 => state.ast().borrow_mut().write_lsm(&[LoadEvent::Unload.into()], None),
            2 => state.cot().borrow_mut().write_lsm(&[LoadEvent::Unload.into()], None),
            _ => state.app().borrow_mut().write_lsm(&[LoadEvent::Unload.into()], None),
        };

        group.handle_write_or_response(&frame(37), ApciCode::GroupValueWrite);
        assert_eq!(u8::from(stack.objects().borrow().white.value), 99, "unloaded resource {unloaded}");

        stack.objects().borrow_mut().white.status = ComObjectStatus::ReadQueued;
        group.send_group_value_request(0, true);
        assert_eq!(manager.dyn_buffer_manager().allocated_count(), 0, "unloaded resource {unloaded} must not send");

        // The first poll after the reset finds the configuration unusable,
        // so this reset has no read-on-init scan.
        stack.objects().borrow_mut().white.status = ComObjectStatus::Uninitialized;
        group.poll();
        assert!(group.next_deadline().is_none(), "unloaded resource {unloaded} must not start ROI");

        // Completing loading reuses the retained configuration without a
        // rewrite. Loading is no device reset, so it does not scan either.
        load_tables(stack);
        start_application(stack);
        group.poll();
        assert!(group.next_deadline().is_none(), "reloading resource {unloaded} must not start ROI");

        group.handle_write_or_response(&frame(37), ApciCode::GroupValueWrite);
        assert_eq!(u8::from(stack.objects().borrow().white.value), 37);

        stack.objects().borrow_mut().white.status = ComObjectStatus::ReadQueued;
        group.send_group_value_request(0, true);
        assert_eq!(manager.dyn_buffer_manager().allocated_count(), 1, "loaded configuration can send");
    }
}

/// A group value reaches an object only in the object's own encoding and
/// size: a one-octet object ignores a six-bit value and a value of another
/// length, and takes a full value of one octet as an update. Group Object
/// Diagnostics hands its local indications to the same delivery, so this
/// holds for them as for a frame from the bus.
#[test]
fn a_delivered_value_must_match_the_objects_encoding_and_size() {
    use crate::{
        context::layer::LayerContext,
        layers::application::group_data::{GroupDataProvider, GroupValue},
        objects::tables::TableMemory,
    };
    use zweidraehte_proto::messages::knx::ApciCode;

    let stack = stack();
    let state = stack.state();
    state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
    state.ast().borrow_mut().write(0, &[0, 1, 0, 1, 0, 1]);
    state.cot().borrow_mut().write(0, &[0, 2, 0xdf, 7, 0xdf, 0]);
    start_application(stack);
    load_tables(stack);

    let buffers = Box::leak(Box::new([[0u8; 128]; 4]));
    // SAFETY: both manager and backing memory live for the whole test run.
    let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
    let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
    let group = GroupDataProvider::new(state, &context);

    group.deliver_write(1, ApciCode::GroupValueWrite, GroupValue::Short(5), None);
    group.deliver_write(1, ApciCode::GroupValueWrite, GroupValue::Full(&[1, 2]), None);
    assert_eq!(u8::from(stack.objects().borrow().white.value), 0, "a mismatched value leaves the object alone");
    assert_ne!(stack.objects().borrow().white.status, ComObjectStatus::Updated);

    group.deliver_write(1, ApciCode::GroupValueWrite, GroupValue::Full(&[42]), None);
    assert_eq!(u8::from(stack.objects().borrow().white.value), 42);
    assert_eq!(stack.objects().borrow().white.status, ComObjectStatus::Updated);
}

/// A group read gets one response, from the first object in association
/// table order that may answer (03/03/07 §3.1.1). An object whose read flag
/// is clear passes the read on to the next one.
#[test]
fn a_group_read_gets_one_response_from_the_first_object_that_may_answer() {
    use crate::{
        context::layer::LayerContext, layers::application::group_data::GroupDataProvider, objects::tables::TableMemory,
    };
    use zweidraehte_proto::messages::knx::Priority;

    // Flags `0xdf` allow a read, `0xd7` clear the read flag (0x08).
    // (flags of ASAP 1, flags of ASAP 2, responses)
    for (first, second, responses) in [(0xdf, 0xdf, 1), (0xd7, 0xdf, 1), (0xd7, 0xd7, 0)] {
        let stack = stack();
        let state = stack.state();
        // One group address, linked to `white` (ASAP 1) and `enabled`
        // (ASAP 2).
        state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
        state.ast().borrow_mut().write(0, &[0, 2, 0, 1, 0, 1, 0, 1, 0, 2]);
        state.cot().borrow_mut().write(0, &[0, 2, first, 7, second, 0]);
        start_application(stack);
        load_tables(stack);

        let buffers = Box::leak(Box::new([[0u8; 128]; 4]));
        // SAFETY: both manager and backing memory live for the whole test run.
        let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
        let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
        let group = GroupDataProvider::new(state, &context);

        group.deliver_read(1, Priority::Low);
        assert_eq!(manager.dyn_buffer_manager().allocated_count(), responses, "flags {first:#04x}/{second:#04x}");
    }
}

/// A write or read response sent from one object updates the device's other
/// objects on the same group address (03/03/07 §3.1.1), as the same telegram
/// from the bus would. The sending object keeps the status of its own send.
#[test]
fn a_send_updates_the_other_objects_on_its_group_address() {
    use crate::{
        context::layer::LayerContext,
        layers::application::group_data::GroupDataProvider,
        objects::{
            comm::{ComObjects, HasCommObjects},
            tables::TableMemory,
        },
    };
    use zweidraehte_proto::messages::knx::Priority;

    let stack = stack();
    let state = stack.state();
    // One group address, linked to `white` (ASAP 1) and `enabled` (ASAP 2),
    // both coded as one-octet objects that may write, answer and update.
    state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
    state.ast().borrow_mut().write(0, &[0, 2, 0, 1, 0, 1, 0, 1, 0, 2]);
    state.cot().borrow_mut().write(0, &[0, 2, 0xdf, 7, 0xdf, 7]);
    start_application(stack);
    load_tables(stack);

    let buffers = Box::leak(Box::new([[0u8; 128]; 4]));
    // SAFETY: both manager and backing memory live for the whole test run.
    let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
    let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
    let group = GroupDataProvider::new(state, &context);
    let value = |logical| state.comm_objects().borrow().value(logical).expect("the object exists")[0];

    // A flagged write from `white` reaches `enabled`.
    state.comm_objects().borrow_mut().value_mut(0).expect("the object exists")[0] = 42;
    stack.objects().borrow_mut().white.status = ComObjectStatus::WriteRequest;
    group.send_next_flagged();
    assert_eq!(value(1), 42);
    assert_eq!(stack.objects().borrow().enabled.status, ComObjectStatus::Updated);
    assert_eq!(stack.objects().borrow().white.status, ComObjectStatus::Busy);

    // So does the response `white` gives to a read from the bus.
    state.comm_objects().borrow_mut().value_mut(0).expect("the object exists")[0] = 7;
    group.deliver_read(1, Priority::Low);
    assert_eq!(value(1), 7);
    assert_eq!(value(0), 7, "the responding object keeps its own value");

    // An object that still owes a send keeps its request when the other
    // object's send updates it, so both go out.
    // The earlier write is still waiting for its confirmation; drop it.
    context.group_data.pending_group_send.set(None);
    stack.objects().borrow_mut().white.status = ComObjectStatus::WriteRequest;
    stack.objects().borrow_mut().enabled.status = ComObjectStatus::WriteRequest;
    state.comm_objects().borrow_mut().value_mut(0).expect("the object exists")[0] = 3;
    group.send_next_flagged();
    assert_eq!(value(1), 3);
    assert_eq!(stack.objects().borrow().enabled.status, ComObjectStatus::WriteRequest);
}

/// Every group send ends in an event for its object: `Transmitted` once the
/// transport layer confirms it, `TransmitFailed` when it cannot go out. The
/// application learns the end of a send from the event instead of polling
/// the status.
#[test]
fn a_send_ends_in_a_transmitted_or_transmit_failed_event() {
    use crate::{
        context::layer::LayerContext, layers::application::group_data::GroupDataProvider,
        objects::comm::ComObjectEvent, objects::tables::TableMemory,
    };
    use zweidraehte_proto::messages::knx::ServiceType;

    let stack = stack();
    let state = stack.state();
    // `white` (ASAP 1) may transmit; `enabled` (ASAP 2) has its T flag
    // (0x40) clear. Both are linked to the one group address.
    state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
    state.ast().borrow_mut().write(0, &[0, 2, 0, 1, 0, 1, 0, 1, 0, 2]);
    state.cot().borrow_mut().write(0, &[0, 2, 0xdf, 7, 0x9f, 0]);
    start_application(stack);
    load_tables(stack);

    let buffers = Box::leak(Box::new([[0u8; 128]; 4]));
    // SAFETY: both manager and backing memory live for the whole test run.
    let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
    let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
    let group = GroupDataProvider::new(state, &context);
    let mut events = context.event_channel.subscriber().expect("a free subscriber slot");

    stack.objects().borrow_mut().enabled.status = ComObjectStatus::WriteRequest;
    group.send_next_flagged();
    assert_eq!(events.try_next_message_pure(), Some((Index::Enabled, ComObjectEvent::TransmitFailed)));
    assert_eq!(stack.objects().borrow().enabled.status, ComObjectStatus::WriteRequestError);

    stack.objects().borrow_mut().white.status = ComObjectStatus::WriteRequest;
    group.send_next_flagged();
    assert_eq!(events.try_next_message_pure(), None, "nothing has ended while the write waits");

    let mut sent = context.outbox.borrow_mut().take_next().expect("the write went to the outbox");
    sent.set_service_type(ServiceType::T_GroupData_Con);
    assert!(group.handle_tl_confirmation(&sent));
    assert_eq!(events.try_next_message_pure(), Some((Index::White, ComObjectEvent::Transmitted)));
}

/// A full write takes its length from the downloaded CO table, which may
/// disagree with what the object stores. Neither a longer nor a shorter
/// coded size may reach the wire: the send fails on the object instead.
#[test]
fn a_write_whose_coded_size_disagrees_with_the_storage_is_not_sent() {
    use crate::{
        context::layer::LayerContext, layers::application::group_data::GroupDataProvider, objects::tables::TableMemory,
    };

    // (coded type, sends): 2 octets coded for the 4-octet counter
    // (storage longer), 14 octets coded for it (storage shorter), and the
    // matching 4-octet code as the control that does send.
    for (code, sends) in [(8u8, false), (14, false), (10, true)] {
        let stack = stack();
        let state = stack.state();
        state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
        state.ast().borrow_mut().write(0, &[0, 1, 0, 1, 0, 3]);
        state.cot().borrow_mut().write(0, &[0, 3, 0xdf, 7, 0xdf, 0, 0xdf, code]);
        start_application(stack);
        load_tables(stack);

        let buffers = Box::leak(Box::new([[0u8; 128]; 4]));

        // SAFETY: both manager and backing memory live for the whole test run.
        let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
        let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
        let group = GroupDataProvider::new(state, &context);

        stack.objects().borrow_mut().counter.status = ComObjectStatus::WriteRequest;
        group.send_group_value_request(2, false);

        let allocated = manager.dyn_buffer_manager().allocated_count();
        let status = stack.objects().borrow().counter.status;

        if sends {
            assert_eq!(allocated, 1, "code {code} matches the storage and sends");
        } else {
            assert_eq!(allocated, 0, "code {code} must not send");
            assert_eq!(status, ComObjectStatus::WriteRequestError, "code {code} fails on the object");
        }
    }
}

/// The read-on-init scan sends one read per `READ_ON_INIT_INTERVAL`, however
/// often the router polls. The router polls every layer whenever any layer's
/// timer ends, so a scan that stepped on every poll would send its reads as
/// fast as unrelated timers fire.
#[test]
fn read_on_init_sends_one_read_per_interval_however_often_it_is_polled() {
    use crate::{
        context::layer::LayerContext, layers::application::group_data::GroupDataProvider, objects::tables::TableMemory,
    };

    let stack = stack();
    let state = stack.state();
    // Two linked objects with the read-on-init flag set: the address table
    // holds one group address, and the association table links both
    // objects to it.
    state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
    state.ast().borrow_mut().write(0, &[0, 2, 0, 1, 0, 1, 0, 1, 0, 2]);
    // Flags `0xff` include the read-on-init flag (0x20).
    state.cot().borrow_mut().write(0, &[0, 2, 0xff, 7, 0xff, 0]);
    start_application(stack);
    load_tables(stack);

    let buffers = Box::leak(Box::new([[0u8; 128]; 4]));
    // SAFETY: both manager and backing memory live for the whole test run.
    let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
    let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
    let group = GroupDataProvider::new(state, &context);

    stack.objects().borrow_mut().white.status = ComObjectStatus::Uninitialized;
    stack.objects().borrow_mut().enabled.status = ComObjectStatus::Uninitialized;
    // An object the scan has read no longer reports `Uninitialized`: its
    // read is under way (`Busy` while it waits for the transport layer).
    let read = || {
        let objects = stack.objects().borrow();
        (
            objects.white.status != ComObjectStatus::Uninitialized,
            objects.enabled.status != ComObjectStatus::Uninitialized,
        )
    };

    // The first poll starts the scan and reads the first object at once.
    group.poll();
    assert_eq!(read(), (true, false));
    let due = group.next_deadline().expect("the scan is still running");

    // Polls before the interval has passed, as another layer's timer would
    // cause them, send nothing and leave the scan's own deadline alone.
    group.poll();
    group.poll();
    assert_eq!(read(), (true, false));
    assert_eq!(group.next_deadline(), Some(due));
}

/// The application layer sends the flagged objects one at a time, in
/// object order: the confirmation of one send wakes the layer for the
/// next, and a confirmation of anything but a group send settles nothing.
#[test]
fn flagged_objects_go_out_one_at_a_time_in_object_order() {
    use crate::{
        context::layer::LayerContext, layers::application::group_data::GroupDataProvider, objects::tables::TableMemory,
    };
    use zweidraehte_proto::messages::knx::ServiceType;

    let stack = stack();
    let state = stack.state();
    // One group address; `white` (ASAP 1) and `counter` (ASAP 3) are
    // linked to it, and every object may transmit (flags `0xdf`).
    state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
    state.ast().borrow_mut().write(0, &[0, 2, 0, 1, 0, 1, 0, 1, 0, 3]);
    state.cot().borrow_mut().write(0, &[0, 3, 0xdf, 7, 0xdf, 0, 0xdf, 10]);
    start_application(stack);
    load_tables(stack);

    let buffers = Box::leak(Box::new([[0u8; 128]; 4]));
    // SAFETY: both manager and backing memory live for the whole test run.
    let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
    let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
    let group = GroupDataProvider::new(state, &context);

    // Flag the higher object first: the order of flagging does not matter.
    stack.objects().borrow_mut().counter.status = ComObjectStatus::WriteRequest;
    stack.objects().borrow_mut().white.status = ComObjectStatus::ReadQueued;
    let statuses = || {
        let objects = stack.objects().borrow();
        (objects.white.status, objects.counter.status)
    };

    group.send_next_flagged();
    assert_eq!(statuses(), (ComObjectStatus::Busy, ComObjectStatus::WriteRequest));

    // Another wake-up while the read waits for its confirmation sends
    // nothing.
    group.send_next_flagged();
    assert_eq!(manager.dyn_buffer_manager().allocated_count(), 1);

    let mut sent = context.outbox.borrow_mut().take_next().expect("the read went to the outbox");

    // The confirmation of a response this device sent is not the read's.
    sent.set_service_type(ServiceType::T_DataUnack_Con);
    assert!(!group.handle_tl_confirmation(&sent));
    assert_eq!(statuses(), (ComObjectStatus::Busy, ComObjectStatus::WriteRequest));

    sent.set_service_type(ServiceType::T_GroupData_Con);
    assert!(group.handle_tl_confirmation(&sent));
    drop(sent);
    assert_eq!(statuses(), (ComObjectStatus::ReadRequest, ComObjectStatus::WriteRequest));
    assert!(context.app_wake.signaled(), "the confirmation wakes the layer for the next object");

    group.send_next_flagged();
    assert_eq!(statuses(), (ComObjectStatus::ReadRequest, ComObjectStatus::Busy));
}

/// A group send whose confirmation never comes fails after
/// `PENDING_GROUP_SEND_TIMEOUT` instead of blocking every later send.
#[test]
fn an_unconfirmed_group_send_fails_after_the_timeout() {
    use super::PENDING_GROUP_SEND_TIMEOUT;
    use crate::{
        context::layer::LayerContext, layers::application::group_data::GroupDataProvider, objects::tables::TableMemory,
    };

    let stack = stack();
    let state = stack.state();
    state.adt().borrow_mut().write(0, &[0, 1, 0x10, 1]);
    state.ast().borrow_mut().write(0, &[0, 2, 0, 1, 0, 1, 0, 1, 0, 3]);
    state.cot().borrow_mut().write(0, &[0, 3, 0xdf, 7, 0xdf, 0, 0xdf, 10]);
    start_application(stack);
    load_tables(stack);

    let buffers = Box::leak(Box::new([[0u8; 128]; 4]));
    // SAFETY: both manager and backing memory live for the whole test run.
    let manager = Box::leak(Box::new(unsafe { BufferManager::new(buffers) }));
    let context = LayerContext::<Definition>::new(manager.dyn_buffer_manager(), &());
    let group = GroupDataProvider::new(state, &context);

    // Settle the read-on-init scan the application start owes, so that its
    // deadline does not stand in for the send's. No object has the flag.
    group.poll();

    stack.objects().borrow_mut().white.status = ComObjectStatus::WriteRequest;
    stack.objects().borrow_mut().counter.status = ComObjectStatus::WriteRequest;
    group.send_next_flagged();
    let sent_at = context.group_data.pending_group_send.get().expect("the write is in flight").sent_at;
    assert_eq!(group.next_deadline(), Some(sent_at + PENDING_GROUP_SEND_TIMEOUT));

    // Just before the timeout nothing changes.
    group.expire_pending_send(sent_at + PENDING_GROUP_SEND_TIMEOUT - embassy_time::Duration::from_ticks(1));
    assert_eq!(stack.objects().borrow().white.status, ComObjectStatus::Busy);
    assert!(!context.app_wake.signaled());

    group.expire_pending_send(sent_at + PENDING_GROUP_SEND_TIMEOUT);
    assert_eq!(stack.objects().borrow().white.status, ComObjectStatus::WriteRequestError);
    assert!(context.group_data.pending_group_send.get().is_none());
    assert!(context.app_wake.signaled(), "the timeout wakes the layer for the next object");

    group.send_next_flagged();
    assert_eq!(stack.objects().borrow().counter.status, ComObjectStatus::Busy);
}

/// The `Stack` methods only flag the request and wake the application
/// layer. Updating an object again before its write went out keeps one
/// request with the latest value; a sync request occupies its one slot
/// until the layer takes it.
#[test]
fn stack_requests_are_flags_that_coalesce() {
    use crate::{SyncError, SyncOptions};

    let stack = stack();
    start_application(stack);
    let context = stack.inner.layer_context;

    let white = Index::White;
    stack.update_object(white, DPT_Scaling::from(10)).expect("an idle object accepts an update");
    stack.update_object(white, DPT_Scaling::from(20)).expect("a queued write takes a newer value");
    assert_eq!(stack.objects().borrow().white.status, ComObjectStatus::WriteRequest);
    assert_eq!(u8::from(stack.objects().borrow().white.value), 20);
    assert!(context.app_wake.signaled());

    stack.objects().borrow_mut().white.status = ComObjectStatus::Busy;
    assert!(stack.update_object(white, DPT_Scaling::from(30)).is_err(), "an object on the bus is busy");
    assert!(stack.read_object(white).is_err(), "an object on the bus is busy");

    // The typed requests reach the object they name, here on System B
    // where the first wire ASAP is 1 and the typed index 0.
    stack.objects().borrow_mut().white.status = ComObjectStatus::IdleOk;
    stack.read_object(white).expect("an idle object accepts a read");
    assert_eq!(stack.objects().borrow().white.status, ComObjectStatus::ReadQueued);
    stack.objects().borrow_mut().white.status = ComObjectStatus::IdleOk;
    stack.write_object(white).expect("an idle object accepts a write");
    assert_eq!(stack.objects().borrow().white.status, ComObjectStatus::WriteRequest);

    let options = SyncOptions::default();
    stack.initiate_sync(0x1101, options).expect("the slot is free");
    assert_eq!(stack.initiate_sync(0x1102, options), Err(SyncError::Pending));
    assert_eq!(context.sync_request.take().map(|request| request.peer_ia), Some(0x1101));
}

/// A waiting read ends with the response to it, or at once with an error
/// when the read request could not be sent: no response can follow then,
/// and the timeout would report the failure late and as the wrong error.
#[test]
fn a_waiting_read_ends_on_its_response_or_its_failed_send() {
    use crate::{ReadObjectError, objects::comm::ComObjectEvent};
    use embassy_futures::{block_on, join::join};
    use embassy_time::Duration;

    let stack = stack();
    start_application(stack);
    let context = stack.inner.layer_context;
    let timeout = Some(Duration::from_secs(60));

    // The read subscribes and claims the object before its first await,
    // and `join` polls it first, so the events below reach its wait.
    let (answered, ()) = block_on(join(stack.read_object_with_timeout(Index::White, timeout), async {
        context.publish_event(Index::White, ComObjectEvent::Transmitted);
        context.publish_event(Index::White, ComObjectEvent::ReadResponse);
    }));
    assert_eq!(answered, Ok(()), "a sent read waits on for its response");

    stack.objects().borrow_mut().white.status = ComObjectStatus::IdleOk;
    let (failed, ()) = block_on(join(stack.read_object_with_timeout(Index::White, timeout), async {
        context.publish_event(Index::White, ComObjectEvent::TransmitFailed);
    }));
    assert_eq!(failed, Err(ReadObjectError::TransmitFailed));
}
