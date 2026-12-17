//! KNX stack runner and factory function.
//!
//! The [`Runner`] drives the stack's async event loop. The [`new()`] factory
//! creates both a [`Stack`] handle and a `Runner` from pre-allocated resources.

use core::future::poll_fn;

use embassy_futures::select::{Either, Either3, select, select3};
use embassy_sync::{
    blocking_mutex::raw::NoopRawMutex,
    channel::{Channel, DynamicReceiver},
};
use embassy_time::Timer;

use crate::buffers::{Buffer, BufferPool};
use crate::{
    HasPersistence, StackState,
    composition::LayerStackBuilder,
    context::{StackContext, layer::LayerContext},
    definition::StackDefinition,
    layers::LinkLayerBuilderBase,
    resources::StackResources,
    service::LayerRegistry,
    stack_core::StackCore,
    stack_handle::Stack,
    storage::{DeviceStorage, Loaded, McTimerSlot},
};
use zweidraehte_proto::messages::builder::{ConfirmationMessage, IndicationMessage, RequestMessage};
use zweidraehte_proto::messages::knx::ServiceType;

// ============================================================================
// Runner
// ============================================================================

/// KNX stack runner.
///
/// You must call [`Runner::run()`] in a background task for the KNX stack to work.
pub struct Runner<'d, D: StackDefinition> {
    pub(crate) stack: Stack<'d, D>,
    pub(crate) link_layer_builder: D::LLB,
    pub(crate) link_layer_resources: &'d mut <D::LLB as LinkLayerBuilderBase>::Resources,
}

impl<'d, D> Runner<'d, D>
where
    D: StackDefinition,
    D::LayerBuilder: LayerStackBuilder<D>,
    D::Storage: DeviceStorage<D::State>,
{
    /// Run the KNX stack.
    ///
    /// You must call this in a background task to process KNX messages. This
    /// is also the assembly boundary that verifies the selected layer builder
    /// supports the definition's link layer and runtime context.
    pub async fn run(self) -> ! {
        // Run state machine initialization, DeviceControl sync, and lifecycle
        // events are handled by the DeviceModel via the registry's
        // `init_layers()` lifecycle pass.

        // ================================================================
        // Link layer channels
        // ================================================================
        //
        // The link layer stays as a separate async task connected via three
        // channels. The router replaces the inter-layer channels (NL<->TL,
        // TL<->AL) with a synchronous dispatch table.

        let ll_req: Channel<NoopRawMutex, RequestMessage<Buffer<'static>>, 1> = Channel::new();
        let ll_ind: Channel<NoopRawMutex, IndicationMessage<Buffer<'static>>, 1> = Channel::new();
        let ll_conf: Channel<NoopRawMutex, ConfirmationMessage<Buffer<'static>>, 1> = Channel::new();

        // ================================================================
        // Shared inter-layer channels (driven by LayerStackBuilder)
        // ================================================================
        //
        // The builder decides what shared channels are needed between
        // layers and the link layer. For PlainIpDeviceBuilder this is
        // a CemiTransportLayerChannelPair; for PlainDeviceBuilder it's ().

        type B<D> = <D as StackDefinition>::LayerBuilder;
        type Layers<'a, D> = <B<D> as LayerStackBuilder<D>>::Stack<'a>;

        let layer_channels = <B<D> as LayerStackBuilder<D>>::InterLayerChannels::default();

        // ================================================================
        // Layer construction (via LayerStackBuilder)
        // ================================================================

        let stack_context = StackContext::new(self.stack.inner, self.stack.interface_objects);

        let mut layers = B::<D>::build(&stack_context, &layer_channels);

        // Initialize all layers (e.g., AL starts read-on-init cycle if
        // the application is already running).
        layers.init_layers();

        // Do one poll pass straight after init so the layers get a
        // chance to evaluate their startup state — the AL uses this
        // to either begin read-on-init or settle on "nothing to do"
        // without waiting for the first timer deadline (which may
        // never arrive on a DUT with no application loaded).
        layers.poll_layers();
        self.stack.publish_status();

        // ================================================================
        // Link layer task
        // ================================================================

        let ll_task = B::<D>::run_link_layer(
            &layer_channels,
            self.link_layer_builder,
            self.link_layer_resources,
            &stack_context,
            ll_ind.sender().into(),
            ll_conf.sender().into(),
            ll_req.receiver(),
        );

        // ================================================================
        // Router dispatch loop
        // ================================================================
        //
        // A single async loop replaces the previous 3 concurrent layer
        // tasks. Messages flow through the synchronous dispatch table:
        //
        //   LL -> (L_Data_Ind) -> NL -> (N_*_Ind) -> TL -> (T_*_Ind) -> AL
        //   AL -> (T_*_Req)    -> TL -> (N_*_Req) -> NL -> (L_Data_Req) -> LL
        //
        // Each ServiceType maps to exactly one layer. The outbox collects
        // outputs; the drain loop re-dispatches until all messages are
        // consumed or sent to the LL.
        //
        // The router is fully generic: it only uses the `LayerRegistry` trait.
        // Service inputs (e.g., app service requests from user code, cEMI
        // events) are handled through `recv_service_input` /
        // `handle_service_input`.

        let router_task = async {
            let lctx = self.stack.inner.layer_context;
            let outbox = &lctx.outbox;

            loop {
                let layer_deadline = layers.next_layer_deadline();
                if layer_deadline.is_some() {
                    debug!("Router: layer_deadline is Some, will poll on timer");
                }

                // Wait for the next event: LL indication, LL confirmation,
                // service input, or layer timer.
                match select3(
                    ll_ind.receive(),
                    ll_conf.receive(),
                    select(layers.recv_service_input(), async {
                        match layer_deadline {
                            Some(deadline) => Timer::at(deadline).await,
                            None => core::future::pending().await,
                        }
                    }),
                )
                .await
                {
                    // LL indication -> push to outbox for dispatch
                    embassy_futures::select::Either3::First(ind) => {
                        outbox.borrow_mut().push(ind.into_inner());
                    }
                    // LL confirmation -> push to outbox for dispatch
                    embassy_futures::select::Either3::Second(conf) => {
                        outbox.borrow_mut().push(conf.into_inner());
                    }
                    embassy_futures::select::Either3::Third(third) => match third {
                        Either::First(input) => {
                            layers.handle_service_input(input);
                        }
                        Either::Second(_) => {
                            debug!("Router: timer expired, polling layers");
                            layers.poll_layers();
                        }
                    },
                }

                // Drain the outbox: dispatch each message through the table
                // until all messages are consumed or sent to the LL.
                //
                // Each take_next() is a short-lived RefCell borrow, released
                // before dispatch() — which may push new messages.
                //
                // After each LL send we yield so the LL task can transmit
                // the frame before the router produces the next one. This
                // preserves wire ordering (e.g., ACK before data response)
                // which matters for conformance tests that check message
                // order.
                loop {
                    let msg = outbox.borrow_mut().take_next();
                    let Some(msg) = msg else { break };

                    let st = msg.service_type();
                    if st == ServiceType::L_Data_Req {
                        // Write-through persistence: make every configuration
                        // change of the dispatch durable before a frame
                        // leaves for the link layer, so no response confirms
                        // a write that a power cut could undo. (A T_ACK sent
                        // earlier acknowledges receipt, not application.) A
                        // failed flush keeps the state dirty for the next
                        // pass and still sends the frame: holding a response
                        // back on a storage error would wedge the transport
                        // connection, and the failure shows in the
                        // persistence status.
                        let _ = self.stack.flush_pending_config();

                        // Wait for room in the one-slot request channel, and
                        // take what the link layer reports meanwhile. A link
                        // layer may wait for room in the indication or the
                        // confirmation channel before it takes the next
                        // request; were the router to wait on the request
                        // channel alone, each would wait for the other. What
                        // arrives goes to the back of the outbox and is
                        // dispatched in this pass.
                        loop {
                            match select3(
                                poll_fn(|cx| ll_req.poll_ready_to_send(cx)),
                                ll_ind.receive(),
                                ll_conf.receive(),
                            )
                            .await
                            {
                                Either3::First(()) => break,
                                Either3::Second(ind) => outbox.borrow_mut().push(ind.into_inner()),
                                Either3::Third(conf) => outbox.borrow_mut().push(conf.into_inner()),
                            }
                        }
                        ll_req
                            .try_send(RequestMessage::request(msg))
                            .expect("the router is the only sender and found room");
                        embassy_futures::yield_now().await;
                    } else if let Some(layer_idx) = Layers::<'_, D>::DISPATCH_TABLE.get(st) {
                        layers.dispatch_wire(layer_idx, msg);
                    } else {
                        warn!("Router: no layer for {:?}, dropping", st);
                    }
                }

                // Handle side-effect events emitted during this dispatch cycle
                // (e.g., run state machine transitions), then persist what a
                // dispatch without a response (a broadcast, a group write)
                // changed.
                layers.drain_events();
                let _ = self.stack.flush_pending_config();
                self.stack.publish_status();
            }
        };

        // Run link layer and router concurrently
        embassy_futures::join::join(ll_task, router_task).await;

        unreachable!();
    }
}

// ============================================================================
// Factory function
// ============================================================================

/// Force the feature/storage match at monomorphization, with no runtime work.
struct McTimerRequirement<L, S, St>(core::marker::PhantomData<(L, S, St)>);

impl<L: crate::layers::LinkLayerBuilderBase, S: DeviceStorage<St>, St> McTimerRequirement<L, S, St> {
    const CHECK: () = core::assert!(
        !L::REQUIRES_MC_TIMER || <S::McTimer as McTimerSlot>::PRESENT,
        "IP Secure routing requires an independent mc_timer store"
    );
}

/// The error a device's storage reports when it cannot be used.
type StorageError<D> = <<D as StackDefinition>::Storage as DeviceStorage<<D as StackDefinition>::State>>::Error;

/// Create a new KNX stack.
///
/// The runner creates the [`LayerContext`](crate::context::layer::LayerContext)
/// (buffer manager, outbox, channels) first, then calls
/// [`D::create_state()`](StackDefinition::create_state) so the device state
/// has access to runtime infrastructure from birth — no two-phase init.
///
/// # Arguments
///
/// * `resources` - Pre-allocated memory for the stack
/// * `link_layer_builder` - Link layer builder (e.g., TPUART, KNX/IP, mock)
/// * `state_init` - Inputs for state construction (identity, persisted snapshot, etc.)
/// * `platform` - Platform abstraction (IP config for KNX/IP, `()` for TP1)
/// * `memory_map` - Memory map for A_Memory_Read/Write services
/// * `storage` - The device's storage (`&()` for a device without one)
///
/// Before returning, `new` applies the stored configuration to the freshly
/// built state ([`DeviceStorage::load`]), or formats the storage with the
/// factory state when it holds none for this layout; the outcome is
/// [`Stack::loaded_at_boot`]. Loading here, rather than in each firmware's `main`,
/// means no device can forget it or run its stack before it.
///
/// # Errors
///
/// The storage's error when it cannot be used: a layout too large for the
/// medium (a sizing mistake of the firmware, found on its first boot) or a
/// medium error at boot (a hardware fault). Running on would lose every
/// change the device makes, so callers stop there.
pub fn new<D: StackDefinition, const BUF_SZ: usize>(
    resources: &'static mut StackResources<D, BUF_SZ>,
    link_layer_builder: D::LLB,
    state_init: D::StateInit,
    platform: D::Platform,
    memory_map: D::Mem,
    storage: &'static D::Storage,
) -> Result<(Stack<'static, D>, Runner<'static, D>), StorageError<D>>
where
    D::LayerBuilder: LayerStackBuilder<D>,
    D::Storage: DeviceStorage<D::State>,
{
    let () = McTimerRequirement::<D::LLB, D::Storage, D::State>::CHECK;

    // ================================================================
    // Step 1: Allocate buffers
    // ================================================================

    let buffers = resources.buffers.write(D::Buffers::storage());
    // SAFETY: the pool and backing storage stay in static resources; callers
    // cannot access either after the runner takes exclusive ownership.
    let buffer_manager = resources.buffer_manager.write(unsafe { D::Buffers::new(buffers) });

    // ================================================================
    // Step 2: Create LayerContext (before the state)
    // ================================================================

    let layer_context = LayerContext::new(buffer_manager.dyn_buffer_manager(), storage);
    let layer_ctx_static: &'static LayerContext<D> = resources.layer_context.write(layer_context);

    // ================================================================
    // Step 3: Create state via D::create_state()
    // ================================================================

    let state = D::create_state(state_init);

    // Validate that runtime max_apdu_length doesn't exceed compile-time buffer allocation
    let runtime_max_apdu = state.max_apdu_length();
    assert!(
        runtime_max_apdu <= D::MAX_APDU_LENGTH,
        "StackState::max_apdu_length() ({}) exceeds StackDefinition::MAX_APDU_LENGTH ({}). \
         The runtime limit must not exceed the compile-time buffer allocation.",
        runtime_max_apdu,
        D::MAX_APDU_LENGTH
    );

    // ================================================================
    // Step 4: Create StackCore and interface objects
    // ================================================================

    let inner = StackCore { state, platform, memory_map, layer_context: layer_ctx_static };
    let inner: &'static StackCore<D> = resources.inner.write(inner);

    // Build the device-wide augment chain. Borrowed by the IO container
    // for the lifetime of the stack — must outlive interface_objects.
    let augments = D::create_augments(&inner.state, &inner.platform, inner.layer_context);
    let augments: &'static D::Augments<'static> = resources.augments.write(augments);

    // Build interface objects with reference to the state stored in Inner.
    let interface_objects = D::create_interface_objects(&inner.state, &inner.platform, inner.layer_context, augments);
    let interface_objects: &'static D::InterfaceObjects<'static> = resources.interface_objects.write(interface_objects);

    // Channels live on LayerContext. Create sender/receiver
    // pairs for the Stack handle and the Runner.
    let lctx: &'static LayerContext<D> = inner.layer_context;

    // Only the receiver side is taken here — the sending side is managed
    // by `LayerContext::try_send_restart_request`.
    let restart_receiver: DynamicReceiver<'static, _> = lctx.restart_channel.receiver().into();

    // Initialize link layer resources using the builder
    let link_layer_resources = resources.link_layer_resources.write(link_layer_builder.create_resources());

    let stack = Stack { inner, interface_objects, restart_receiver };

    // ================================================================
    // Step 5: Restore the durable configuration
    // ================================================================
    //
    // The state is complete and nothing runs yet. What the load applies is
    // durable already, so the dirty flag it raises is cleared: otherwise the
    // router's first pass would flush it straight back.

    let loaded = match storage.load(&inner.state) {
        Ok(loaded) => loaded,
        Err(error) => {
            // The boot ends here. Forgetting the builder instead of dropping
            // it keeps its drop glue out of every firmware image: nothing it
            // holds needs releasing on a boot that stops.
            core::mem::forget(link_layer_builder);
            return Err(error);
        }
    };
    inner.state.clear_dirty();
    lctx.loaded.set(loaded);
    match loaded {
        Loaded::Restored => info!("config restored from storage"),
        Loaded::Fresh => info!("no stored config for this layout, starting fresh"),
    }

    stack.publish_status();

    let runner = Runner { stack, link_layer_builder, link_layer_resources };

    Ok((stack, runner))
}

#[cfg(test)]
mod write_through_tests {
    extern crate std;

    use core::cell::Cell;

    use crate::buffers::BufferManager;
    use embassy_futures::select::{Either, select};
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;
    use embassy_sync::channel::Channel;
    use std::boxed::Box;
    use zweidraehte_proto::device::{DeviceDescriptor, MaskVersion};
    use zweidraehte_proto::messages::knx::ServiceType;

    use crate::bcus::system_b::{SystemBStateInit, Tp1};
    use crate::layers::linklayers::mock::{CapturedLinkLayerMessage, InjectedFrame, MockLinkLayerBuilder};
    use crate::objects::comm::NoComObjects;
    use crate::storage::{DeviceStorage, FlushError, NoMcTimer, StaticIdentity};
    use crate::{DeviceDefinition, NoParams, StackResources};

    const DEVICE: DeviceDescriptor =
        DeviceDescriptor::new(MaskVersion::SystemBTp1, 0x00FA, [0; 6], 0xF001, 0x01, 1, 1, 1, 0);

    type Capture = Channel<NoopRawMutex, CapturedLinkLayerMessage, 4>;

    /// Write-through enabled; records how many frames the link layer had
    /// already taken when the first flush ran.
    struct FlushProbe {
        capture: &'static Capture,
        captured_at_first_flush: Cell<Option<usize>>,
    }

    impl<S> DeviceStorage<S> for FlushProbe {
        const WRITE_THROUGH: bool = true;

        fn mc_timer(&self) -> &NoMcTimer {
            &NoMcTimer
        }

        fn flush(&self, _state: &S) -> Result<(), FlushError> {
            if self.captured_at_first_flush.get().is_none() {
                self.captured_at_first_flush.set(Some(self.capture.len()));
            }
            Ok(())
        }
    }

    #[derive(Clone, Copy)]
    struct TestDefinition;

    impl DeviceDefinition for TestDefinition {
        type Buffers = BufferManager<4>;
        const DEVICE: &'static DeviceDescriptor = &DEVICE;

        type Params = NoParams;
        type ComObjects = NoComObjects;
        type LinkLayer = MockLinkLayerBuilder<1, 4>;
        type Storage = FlushProbe;
    }

    type TestStack = Tp1<TestDefinition>;

    /// A_DeviceDescriptor_Read, connectionless, from 1.1.1 to the factory
    /// address 15.15.255: TP1 frame without checksum.
    const DEVICE_DESCRIPTOR_READ: [u8; 8] = [0xBC, 0x11, 0x01, 0xFF, 0xFF, 0x61, 0x03, 0x00];

    /// A pending change is flushed before the response to the frame that
    /// arrives next reaches the link layer.
    ///
    /// The runner and this test are polled as one task, so what the test
    /// sees afterwards cannot tell a flush before the send from one at the
    /// end of the dispatch pass. The probe looks at the capture channel from
    /// inside the flush instead: before the send it is still empty.
    #[test]
    fn the_router_flushes_before_the_response_reaches_the_link_layer() {
        let resources = Box::leak(Box::new(StackResources::<TestStack>::new()));
        let injection = Box::leak(Box::new(Channel::<NoopRawMutex, InjectedFrame, 1>::new()));
        let capture: &'static Capture = Box::leak(Box::new(Channel::new()));
        let probe: &'static FlushProbe =
            Box::leak(Box::new(FlushProbe { capture, captured_at_first_flush: Cell::new(None) }));
        let (link, handle) = MockLinkLayerBuilder::with_capture(injection, capture);
        let (stack, runner) = crate::new(
            resources,
            link,
            SystemBStateInit::new(StaticIdentity::new([0; 6])),
            (),
            TestStack::memory_map(),
            probe,
        )
        .expect("the test storage loads");

        stack.state().mark_dirty();

        embassy_futures::block_on(async {
            let driver = async {
                handle.inject_bytes(&DEVICE_DESCRIPTOR_READ).await;
                loop {
                    let message = handle.receive_captured().await.expect("capture enabled");
                    if message.service_type == ServiceType::L_Data_Req {
                        return;
                    }
                }
            };
            match select(runner.run(), driver).await {
                Either::Second(()) => {}
            }
        });

        assert_eq!(
            probe.captured_at_first_flush.get(),
            Some(0),
            "the response reached the link layer before the pending change was flushed"
        );
        assert!(!stack.state().is_dirty(), "a successful flush clears the dirty flag");
    }
}

#[cfg(test)]
mod drain_tests {
    extern crate std;

    use embassy_futures::select::{Either, select};
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;
    use embassy_sync::channel::Channel;
    use embassy_time::{Duration, with_timeout};
    use std::boxed::Box;
    use zweidraehte_proto::device::{DeviceDescriptor, MaskVersion};
    use zweidraehte_proto::encoding::tp1;
    use zweidraehte_proto::messages::buffers::MessageBuffer;
    use zweidraehte_proto::messages::knx::{KnxMessageBuffer, ServiceType};

    use crate::bcus::system_b::{SystemBStateInit, Tp1};
    use crate::buffers::BufferManager;
    use crate::layers::linklayers::mock::{CapturedLinkLayerMessage, InjectedFrame, MockLinkLayerBuilder};
    use crate::objects::comm::NoComObjects;
    use crate::storage::StaticIdentity;
    use crate::{DeviceDefinition, NoParams, StackResources};

    const DEVICE: DeviceDescriptor =
        DeviceDescriptor::new(MaskVersion::SystemBTp1, 0x00FA, [0; 6], 0xF001, 0x01, 1, 1, 1, 0);

    type Capture = Channel<NoopRawMutex, CapturedLinkLayerMessage, 4>;

    #[derive(Clone, Copy)]
    struct TestDefinition;

    impl DeviceDefinition for TestDefinition {
        type Buffers = BufferManager<12>;
        const DEVICE: &'static DeviceDescriptor = &DEVICE;

        type Params = NoParams;
        type ComObjects = NoComObjects;
        type LinkLayer = MockLinkLayerBuilder<1, 4>;
    }

    type TestStack = Tp1<TestDefinition>;

    /// A_GroupValue_Write to 0/0/9, which no association names: a TP1
    /// frame without checksum.
    const GROUP_WRITE: [u8; 8] = [0xBC, 0x11, 0x01, 0x00, 0x09, 0xE1, 0x00, 0x81];

    /// One drain pass can hand the link layer more frames than the one-slot
    /// request channel holds while the link layer confirms the earlier ones.
    /// The link layer waits for room in the one-slot confirmation channel
    /// before it takes the next request, and the router, which empties that
    /// channel, must not wait for room in the request channel meanwhile.
    #[test]
    fn a_drain_of_many_frames_does_not_wedge_the_link_layer() {
        let resources = Box::leak(Box::new(StackResources::<TestStack>::new()));
        let injection = Box::leak(Box::new(Channel::<NoopRawMutex, InjectedFrame, 1>::new()));
        let capture: &'static Capture = Box::leak(Box::new(Channel::new()));
        let (link, handle) = MockLinkLayerBuilder::with_capture(injection, capture);
        let (stack, runner) = crate::new(
            resources,
            link,
            SystemBStateInit::new(StaticIdentity::new([0; 6])),
            (),
            TestStack::memory_map(),
            &(),
        )
        .expect("the test storage loads");

        // Four frames for the link layer, waiting for the next drain.
        const FRAMES: usize = 4;
        let context = stack.inner.layer_context;
        for _ in 0..FRAMES {
            let mut buffer = context.buffer_manager.try_alloc().expect("the pool has room");
            buffer.push_slice(&GROUP_WRITE);
            let frame = tp1::tp1_to_knx_message_no_checksum(buffer);
            context.push_outbox(KnxMessageBuffer::new(frame, ServiceType::L_Data_Req));
        }

        let sent = embassy_futures::block_on(async {
            let driver = async {
                // Any frame from the bus starts a drain.
                handle.inject_bytes(&GROUP_WRITE).await;

                let mut sent = 0;
                while sent < FRAMES {
                    let message = handle.receive_captured().await.expect("capture enabled");
                    if message.service_type == ServiceType::L_Data_Req {
                        sent += 1;
                    }
                }
            };
            match select(runner.run(), with_timeout(Duration::from_secs(2), driver)).await {
                Either::Second(result) => result.is_ok(),
            }
        });

        assert!(sent, "the router and the link layer wait on each other");
    }
}
#[cfg(test)]
mod boot_load_tests {
    extern crate std;

    use embassy_sync::blocking_mutex::raw::NoopRawMutex;
    use embassy_sync::channel::Channel;
    use std::boxed::Box;
    use zweidraehte_proto::device::{DeviceDescriptor, MaskVersion};

    use crate::bcus::system_b::{SystemBStateInit, Tp1};
    use crate::layers::linklayers::mock::{InjectedFrame, MockLinkLayerBuilder};
    use crate::objects::comm::NoComObjects;
    use crate::storage::{DeviceStorage, Loaded, NoMcTimer, StaticIdentity};
    use crate::{DeviceDefinition, HasPersistence, NoParams, Stack, StackResources};

    const DEVICE: DeviceDescriptor =
        DeviceDescriptor::new(MaskVersion::SystemBTp1, 0x00FA, [0; 6], 0xF001, 0x01, 1, 1, 1, 0);

    /// Storage whose boot load reports `outcome`, after touching the state
    /// the way applying stored sections does.
    struct LoadProbe {
        outcome: Result<Loaded, ()>,
    }

    impl<S: HasPersistence> DeviceStorage<S> for LoadProbe {
        const WRITE_THROUGH: bool = true;
        type Error = ();

        fn mc_timer(&self) -> &NoMcTimer {
            &NoMcTimer
        }

        fn load(&self, state: &S) -> Result<Loaded, ()> {
            state.mark_dirty();
            self.outcome
        }
    }

    #[derive(Clone, Copy)]
    struct TestDefinition;

    impl DeviceDefinition for TestDefinition {
        const DEVICE: &'static DeviceDescriptor = &DEVICE;

        type Params = NoParams;
        type ComObjects = NoComObjects;
        type LinkLayer = MockLinkLayerBuilder<1>;
        type Storage = LoadProbe;
    }

    type TestStack = Tp1<TestDefinition>;

    fn boot(outcome: Result<Loaded, ()>) -> Result<Stack<'static, TestStack>, ()> {
        let resources = Box::leak(Box::new(StackResources::<TestStack>::new()));
        let injection = Box::leak(Box::new(Channel::<NoopRawMutex, InjectedFrame, 1>::new()));
        let (link, _) = MockLinkLayerBuilder::new(injection);
        let storage = Box::leak(Box::new(LoadProbe { outcome }));

        crate::new(
            resources,
            link,
            SystemBStateInit::new(StaticIdentity::new([0; 6])),
            (),
            TestStack::memory_map(),
            storage,
        )
        .map(|(stack, _)| stack)
    }

    /// `new` applies the stored configuration, reports what it found, and
    /// leaves the state clean: what it just loaded is durable already.
    #[test]
    fn new_loads_the_configuration_and_reports_it() {
        let restored = boot(Ok(Loaded::Restored)).expect("the probe loads");
        assert_eq!(restored.loaded_at_boot(), Loaded::Restored);
        assert!(!restored.state().is_dirty(), "the load's changes are durable, not pending");

        let fresh = boot(Ok(Loaded::Fresh)).expect("the probe loads");
        assert_eq!(fresh.loaded_at_boot(), Loaded::Fresh);
    }

    /// Storage the device cannot use ends the boot with its error.
    #[test]
    fn new_returns_the_storage_error() {
        assert!(boot(Err(())).is_err());
    }
}
