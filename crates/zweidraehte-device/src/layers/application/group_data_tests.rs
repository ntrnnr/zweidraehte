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

        group.handle_write_or_response(&mut frame(99), ApciCode::GroupValueWrite);
        assert_eq!(u8::from(stack.objects().borrow().white.value), 99);

        match unloaded {
            0 => state.adt().borrow_mut().write_lsm(&[LoadEvent::Unload.into()], None),
            1 => state.ast().borrow_mut().write_lsm(&[LoadEvent::Unload.into()], None),
            2 => state.cot().borrow_mut().write_lsm(&[LoadEvent::Unload.into()], None),
            _ => state.app().borrow_mut().write_lsm(&[LoadEvent::Unload.into()], None),
        };

        group.handle_write_or_response(&mut frame(37), ApciCode::GroupValueWrite);
        assert_eq!(u8::from(stack.objects().borrow().white.value), 99, "unloaded resource {unloaded}");

        stack.objects().borrow_mut().white.status = ComObjectStatus::ReadRequest;
        group.send_group_value_request(0, true);
        assert_eq!(manager.dyn_buffer_manager().allocated_count(), 0, "unloaded resource {unloaded} must not send");

        stack.objects().borrow_mut().white.status = ComObjectStatus::Uninitialized;
        assert!(group.next_deadline().is_none(), "unloaded resource {unloaded} must not start ROI");

        // Completing loading reuses the retained configuration without a rewrite.
        load_tables(stack);
        start_application(stack);
        assert!(group.next_deadline().is_some());

        group.handle_write_or_response(&mut frame(37), ApciCode::GroupValueWrite);
        assert_eq!(u8::from(stack.objects().borrow().white.value), 37);

        stack.objects().borrow_mut().white.status = ComObjectStatus::ReadRequest;
        group.send_group_value_request(0, true);
        assert_eq!(manager.dyn_buffer_manager().allocated_count(), 1, "loaded configuration can send");
    }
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
