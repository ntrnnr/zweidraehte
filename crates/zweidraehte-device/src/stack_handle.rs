//! KNX stack handle — the main user-facing API for interacting with the
//! running KNX protocol stack.

use core::cell::RefCell;

use embassy_sync::pubsub::PubSubBehavior;
use embassy_time::{Duration, TimeoutError, with_timeout};

use crate::{
    ReadObjectError, StackState, UpdateObjectError,
    definition::StackDefinition,
    layers::application::SyncRequest,
    lifecycle::LifecycleEvent,
    objects::{
        comm::{
            ComObject, ComObjectEvent, ComObjectIndex, ComObjectStatus, ComObjectValueType, ComObjects, HasCommObjects,
        },
        tables::{
            HasAddressTable, HasApplication, HasAssociationTable, HasCommunicationObjectTable, HasRunStateMachine,
        },
    },
    restart,
    stack_core::StackCore,
    state::HasPersistence,
    storage::{DeviceStorage, FlushError, Loaded},
};
use zweidraehte_proto::address::IndividualAddress;

use embassy_sync::channel::DynamicReceiver;

/// Options for [`Stack::initiate_sync`].
///
/// The two flags are independent, so they are named fields rather than an
/// enum: `tool_access` selects which key authenticates the request, while
/// `system_broadcast` sets a bit in the Security Control Field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SyncOptions {
    /// Authenticate with the tool key — falling back to the FDSK when no
    /// tool key is set — instead of the P2P key stored for the peer.
    pub tool_access: bool,
    /// Set the SCF system-broadcast flag on the outgoing request.
    pub system_broadcast: bool,
    /// The (assumed) KNX Serial Number of the peer, carried in the request.
    ///
    /// A broadcast request reaches every device, and this serial selects the
    /// one meant to answer, so it must not be zero with `system_broadcast`
    /// (03/03/07 §5.3.2); such a request is not sent.
    /// Point-to-point requests may carry the peer's serial or zero.
    pub serial_number: [u8; 6],
}

/// Error returned by [`Stack::initiate_sync`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SyncError {
    /// An earlier request is still queued: the application layer has not
    /// taken it yet.
    Pending,
}

impl core::fmt::Display for SyncError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SyncError::Pending => write!(f, "an earlier S-A_Sync_Req is still queued"),
        }
    }
}

impl core::error::Error for SyncError {}

/// KNX stack handle for interacting with the KNX protocol stack.
///
/// This is the main interface for applications to interact with the KNX stack.
/// It provides methods to update and read communication objects, subscribe to
/// events, and debug the system. The handle is `Copy`, so you can pass it by
/// value instead of by reference, making it easy to share across tasks.
///
/// # Usage
/// The Stack handle is obtained by calling [`new()`](crate::new) along with a [`Runner`](crate::Runner).
/// The Runner must be executed in a background task for the stack to function.
///
/// # Example
/// ```rust,ignore
/// // Define your stack configuration types that implement the required traits
/// struct MyStackDefinition;
/// impl StackDefinition for MyStackDefinition {
///     const MASK_VERSION: &'static [u8; 2] = &[0x07, 0xb0];
///     type ADT = MyAddressTable;      // implements AddressTable
///     type AST = MyAssociationTable;  // implements AssociationTable
///     type COT = MyComObjectTable;    // implements CommunicationObjectTable
///     type P = MyParameters;          // implements ConstDefault
///     type CO = MyComObjects;         // implements ComObjects
///     type State = SystemBDeviceState<..>;  // implements StackState
/// }
///
/// // Create stack resources and configuration
/// let mut resources = StackResources::<MyStackDefinition>::new();
/// let (stack, runner) = new(&mut resources, addr_tab, asso_tab, co_tab, comm_objs);
///
/// // Start the stack runner in a background task
/// embassy_executor::Spawner::spawn(async { runner.run().await }).unwrap();
///
/// // Use the stack handle to interact with KNX
/// stack.update_object(object_index, new_value);
/// stack.read_object(object_index);
/// ```
///
/// For a complete working example with all the trait implementations,
/// see the `zweidraehte-support` crate in this repository.
pub struct Stack<'d, D: StackDefinition> {
    pub(crate) inner: &'d StackCore<D>,
    pub(crate) interface_objects: &'d D::InterfaceObjects<'static>,
    pub(crate) restart_receiver: DynamicReceiver<'static, restart::RestartRequest>,
}

impl<'d, D: StackDefinition> Copy for Stack<'d, D> {}

impl<'d, D: StackDefinition> Clone for Stack<'d, D> {
    fn clone(&self) -> Self {
        *self
    }
}

fn _assert_covariant<'a, 'b: 'a, D: StackDefinition>(x: Stack<'b, D>) -> Stack<'a, D> {
    x
}

impl<'d, D: StackDefinition> Stack<'d, D> {
    /// Try to claim an object for transmission by setting its status.
    /// `logical` is the object's 0-based DSL index.
    ///
    /// Returns `true` if the object was claimed (status was not `Busy`),
    /// `false` if it was already busy transmitting.
    fn try_claim_object(&self, logical: u16, status: ComObjectStatus) -> bool {
        self.inner.with_comm_objs(|co| {
            if co.status(logical) == Some(ComObjectStatus::Busy) {
                return false;
            }
            co.set_status(logical, status);
            true
        })
    }

    /// Update a communication object with a new value and send it to the KNX bus.
    ///
    /// This method updates the local communication object value and flags a
    /// GroupValueWrite request, which the stack sends to the KNX bus to
    /// inform other devices of the change.
    ///
    /// The method is synchronous: the request is a flag on the object, as
    /// on a BCU, and the stack sends the flagged objects one after another.
    /// Updating an object again before its write went out sends only the
    /// latest value.
    ///
    /// # Arguments
    /// * `asap` - The communication object index to update
    /// * `value` - The new value to set. Must implement `AsRef<[u8]>` to provide the raw bytes
    ///
    /// # Behavior
    /// 1. Sets the communication object status to `WriteRequest`
    /// 2. Updates the local object value with the provided data
    /// 3. Publishes a `LocallyUpdated` event to notify subscribers
    /// 4. Wakes the stack, which sends the GroupValueWrite to the KNX bus
    ///
    /// # Returns
    /// * `Ok(())` - The update was accepted and will be transmitted
    /// * `Err(UpdateObjectError::Busy)` - The object is already transmitting
    ///
    /// # Example
    /// ```rust,ignore
    /// # async fn example(stack: zweidraehte_device::Stack<'_, MyStackDef>, switch_index: MyComObjectIndex) {
    /// use zweidraehte_proto::dpt::DPT_Switch;
    ///
    /// // Update a boolean switch object
    /// if stack.update_object(switch_index, DPT_Switch::from(true)).is_ok() {
    ///     println!("Update accepted");
    /// }
    /// # }
    /// ```
    pub fn update_object<T: AsRef<[u8]>>(
        &self,
        asap: <<D as StackDefinition>::CO as ComObjects>::Index,
        value: T,
    ) -> Result<(), UpdateObjectError> {
        // Claim the object and set its value atomically within one borrow.
        let accepted = self.inner.with_comm_objs(|co| {
            if co.status(asap.index()) == Some(ComObjectStatus::Busy) {
                return false;
            }
            co.set_status(asap.index(), ComObjectStatus::WriteRequest);
            co.info_mut(asap.index())
                .expect("typed comm-object Index is always in range")
                .value
                .copy_from_slice(value.as_ref());
            true
        });
        if !accepted {
            return Err(UpdateObjectError::Busy);
        }

        self.inner.layer_context.event_channel.publish_immediate((asap.clone(), ComObjectEvent::LocallyUpdated));

        self.inner.layer_context.wake_application();
        Ok(())
    }

    /// Send a write request for a communication object using its current value.
    ///
    /// Unlike `update_object`, this method does not modify the object's value - it simply
    /// sends the current value to the KNX bus. This is useful when the value has already
    /// been set through other means (e.g., via a shadow object in conformance testing).
    ///
    /// # Arguments
    /// * `asap` - The communication object index to send
    ///
    /// # Behavior
    /// 1. Sets the communication object status to `WriteRequest`
    /// 2. Wakes the stack, which sends a GroupValueWrite with the object's
    ///    current value to the KNX bus
    ///
    /// Note: This does NOT publish a `LocallyUpdated` event since the value is not being
    /// changed, only transmitted.
    ///
    /// # Returns
    /// * `Ok(())` - The write request was accepted
    /// * `Err(UpdateObjectError::Busy)` - The object is already transmitting
    pub fn write_object(
        &self,
        asap: <<D as StackDefinition>::CO as ComObjects>::Index,
    ) -> Result<(), UpdateObjectError> {
        // The typed index is logical; the `_by_asap` form takes the wire ASAP.
        self.write_object_by_asap(asap.index() + D::FIRST_ASAP)
    }

    /// Send a write request for a communication object by wire ASAP.
    ///
    /// This is a lower-level version of `write_object` that takes the raw
    /// wire ASAP (the number ETS shows and the association table carries,
    /// `logical + FIRST_ASAP`) instead of the type-safe Index type. An
    /// ASAP below the family base is rejected as `Busy` — it cannot name
    /// an object.
    ///
    /// # Returns
    /// * `Ok(())` - The write request was accepted
    /// * `Err(UpdateObjectError::Busy)` - The object is already transmitting
    pub fn write_object_by_asap(&self, asap: u16) -> Result<(), UpdateObjectError> {
        let Some(logical) = asap.checked_sub(D::FIRST_ASAP) else {
            return Err(UpdateObjectError::Busy);
        };
        if !self.try_claim_object(logical, ComObjectStatus::WriteRequest) {
            return Err(UpdateObjectError::Busy);
        }

        self.inner.layer_context.wake_application();
        Ok(())
    }

    /// Send a read request for a communication object.
    ///
    /// This method flags the read request for the stack to send and returns
    /// without waiting for a response. Use `read_object_with_timeout` if you
    /// need to wait for the response.
    ///
    /// # Returns
    /// * `Ok(())` - The read request was accepted
    /// * `Err(ReadObjectError::Busy)` - The object is already transmitting
    pub fn read_object(&self, asap: <<D as StackDefinition>::CO as ComObjects>::Index) -> Result<(), ReadObjectError> {
        // The typed index is logical; the `_by_asap` form takes the wire ASAP.
        self.read_object_by_asap(asap.index() + D::FIRST_ASAP)
    }

    /// Send a read request for a communication object by wire ASAP.
    ///
    /// This is a lower-level version of `read_object` that takes the raw
    /// wire ASAP (`logical + FIRST_ASAP`) instead of the type-safe Index
    /// type — see [`write_object_by_asap`](Self::write_object_by_asap).
    ///
    /// # Returns
    /// * `Ok(())` - The read request was accepted
    /// * `Err(ReadObjectError::Busy)` - The object is already transmitting
    pub fn read_object_by_asap(&self, asap: u16) -> Result<(), ReadObjectError> {
        let Some(logical) = asap.checked_sub(D::FIRST_ASAP) else {
            return Err(ReadObjectError::Busy);
        };
        if !self.try_claim_object(logical, ComObjectStatus::ReadQueued) {
            return Err(ReadObjectError::Busy);
        }

        self.inner.layer_context.wake_application();
        Ok(())
    }

    /// Send a read request for a communication object and optionally wait for the response.
    ///
    /// # Arguments
    /// * `asap` - The communication object index to read
    /// * `timeout` - Optional timeout duration. If `None`, the method returns immediately after
    ///   sending the request (same behavior as `read_object`). If `Some(duration)`,
    ///   it waits for a `ReadResponse` event for up to the specified duration.
    ///
    /// # Returns
    /// * `Ok(())` - The read request was sent successfully and (if timeout was specified) a response was received
    /// * `Err(ReadObjectError::Timeout)` - A timeout was specified but no response was received within the timeout period
    /// * `Err(ReadObjectError::Busy)` - The object is already transmitting
    /// * `Err(ReadObjectError::TransmitFailed)` - A timeout was specified and the read request
    ///   could not be sent
    ///
    /// # Example
    /// ```rust,ignore
    /// # use embassy_time::Duration;
    /// # async fn example(stack: zweidraehte_device::Stack<'_, MyStackDef>, asap: MyComObjectIndex) {
    /// // Fire-and-forget read request
    /// let _ = stack.read_object(asap);
    ///
    /// // Read request with 1 second timeout
    /// match stack.read_object_with_timeout(asap, Some(Duration::from_secs(1))).await {
    ///     Ok(()) => println!("Response received!"),
    ///     Err(zweidraehte_device::ReadObjectError::Timeout) => println!("No response within timeout"),
    ///     Err(zweidraehte_device::ReadObjectError::Busy) => println!("Object is busy"),
    ///     Err(zweidraehte_device::ReadObjectError::TransmitFailed) => println!("Read not sent"),
    /// }
    /// # }
    /// ```
    pub async fn read_object_with_timeout(
        &self,
        asap: <<D as StackDefinition>::CO as ComObjects>::Index,
        timeout: Option<Duration>,
    ) -> Result<(), ReadObjectError> {
        // If no timeout is specified, just flag the request and return immediately
        let Some(timeout_duration) = timeout else {
            return self.read_object(asap);
        };

        // Subscribe to events before flagging the request to avoid race conditions
        let mut event_subscriber = self.events();

        self.read_object(asap.clone())?;

        // Wait for ReadResponse event with timeout
        let wait_for_response = async {
            loop {
                let event = event_subscriber.next_message_pure().await;
                let (event_asap, event_type) = event;
                if event_asap.index() == asap.index() {
                    match event_type {
                        ComObjectEvent::ReadResponse => {
                            return Ok(());
                        }
                        // A read that never reached the bus cannot be
                        // answered; waiting out the timeout would only
                        // report the failure later and as the wrong error.
                        ComObjectEvent::TransmitFailed => {
                            return Err(ReadObjectError::TransmitFailed);
                        }
                        ComObjectEvent::Updated
                        | ComObjectEvent::LocallyUpdated
                        | ComObjectEvent::Read
                        | ComObjectEvent::Transmitted => {
                            // Continue waiting - these are not read responses
                            continue;
                        }
                    }
                }
                // Event for different object, keep waiting
            }
        };

        match with_timeout(timeout_duration, wait_for_response).await {
            Ok(result) => result,
            Err(TimeoutError) => Err(ReadObjectError::Timeout),
        }
    }

    /// Consume a typed object's current value while the application is operational.
    ///
    /// Select a named field from the generated object container. The stack checks
    /// profile readiness, copies the value and acknowledges its `Updated` flag
    /// within this synchronous call; no object borrow escapes to application code.
    ///
    /// Returns `None` while the application or a required table is unavailable,
    /// without acknowledging an update. The caller chooses its safe output value.
    /// Returns the current value on every operational call, even without a new
    /// telegram. The stored value remains available for KNX read responses, and
    /// pending transmission/read statuses are preserved.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let brightness = stack
    ///     .consume_object(|objects| &mut objects.white)
    ///     .map_or(0, u8::from);
    /// ```
    ///
    /// # Panics
    ///
    /// Panics if conflicting low-level state or object borrows are still held.
    pub fn consume_object<T: ComObjectValueType>(
        &self,
        select: impl FnOnce(&mut D::CO) -> &mut ComObject<T>,
    ) -> Option<T> {
        if !D::application_status(self.state()).is_operational() {
            return None;
        }

        let mut objects = self.objects().borrow_mut();
        let object = select(&mut objects);
        let value = object.value.clone();

        if object.status == ComObjectStatus::Updated {
            object.status = ComObjectStatus::IdleOk;
        }

        Some(value)
    }

    /// Get low-level access to the communication objects container.
    ///
    /// Application consumers normally use [`consume_object`](Self::consume_object)
    /// to read named, typed objects with readiness and acknowledgement handled.
    ///
    /// Returns a reference to the `RefCell` containing all communication objects.
    /// Use this to read object values, check statuses, or perform other operations
    /// on the communication objects.
    ///
    /// # Returns
    /// A reference to the `RefCell<D::CO>` containing all communication objects
    ///
    /// # Example
    /// ```rust,ignore
    /// # fn example(stack: zweidraehte_device::Stack<'_, MyStackDef>, switch_index: MyComObjectIndex) {
    /// // Read the current value of a communication object
    /// let objects = stack.objects();
    /// let current_value = objects.borrow().value(switch_index.index());
    ///
    /// // Check the status of a communication object
    /// let status = objects.borrow().status(switch_index.index());
    /// println!("Object status: {:?}", status);
    /// # }
    /// ```
    pub fn objects(&self) -> &RefCell<D::CO> {
        self.inner.state.comm_objects()
    }

    /// Get access to the interface objects container.
    ///
    /// Returns a reference to the interface objects container created during
    /// stack initialization. The container type is determined by the
    /// `InterfaceObjects` associated type in the `StackDefinition`.
    ///
    /// # Returns
    /// A reference to the interface objects container
    pub fn interface_objects(&self) -> &D::InterfaceObjects<'static> {
        self.interface_objects
    }

    /// Initiate an S-A_Sync_Req to a peer.
    ///
    /// Queues a sync request to the specified individual address to
    /// synchronize sequence numbers; the stack sends it on its next pass.
    ///
    /// The two flags are passed as a named-field [`SyncOptions`] rather than
    /// positional `bool`s: they are independent (one selects the key, the
    /// other sets an SCF bit) and adjacent booleans of the same type are
    /// trivially transposed at a call site without any compiler complaint.
    ///
    /// The call only queues the request, so it is synchronous. Why a
    /// queued request is not sent — no P2P key, no free buffer, or a stack
    /// built without Data Secure P2P support — the stack reports only to
    /// the log; the peer's `S-A_Sync_Res`, or its absence, is the outcome
    /// that matters to the caller.
    ///
    /// # Errors
    /// Returns [`SyncError::Pending`] if an earlier request is still
    /// queued.
    pub fn initiate_sync(&self, peer_ia: u16, options: SyncOptions) -> Result<(), SyncError> {
        let slot = &self.inner.layer_context.sync_request;
        let queued = slot.take();
        if queued.is_some() {
            slot.set(queued);
            return Err(SyncError::Pending);
        }
        slot.set(Some(SyncRequest {
            peer_ia,
            tool_access: options.tool_access,
            is_broadcast: options.system_broadcast,
            serial_number: options.serial_number,
        }));
        self.inner.layer_context.wake_application();
        Ok(())
    }

    /// Subscribe to communication object events.
    ///
    /// Returns a subscriber that receives events when communication objects are updated.
    /// This is useful for monitoring changes to objects caused by incoming KNX messages
    /// or local updates.
    ///
    /// # Returns
    /// A `DynSubscriber` that yields tuples of `(object_index, event_type)`
    ///
    /// # Subscriber limit
    /// At most **4** dynamic subscribers can be active simultaneously. Calling
    /// this method when 4 are already live panics. If you need more, raise the
    /// `SUBS` const in `context/layer.rs` (`PubSubChannel<…, 4, SUBS, 1>`).
    ///
    /// # Events
    /// * `ComObjectEvent::Updated` - Object was updated by an incoming GroupValueWrite
    /// * `ComObjectEvent::LocallyUpdated` - Object was updated locally via `update_object`
    /// * `ComObjectEvent::ReadResponse` - A response to a read request was received
    ///
    /// # Example
    /// ```rust,ignore
    /// # async fn example(stack: zweidraehte_device::Stack<'_, MyStackDef>) {
    /// use embassy_sync::pubsub::WaitResult;
    /// use zweidraehte_device::objects::comm::ComObjectEvent;
    ///
    /// let mut events = stack.events();
    ///
    /// loop {
    ///     match events.next_message().await {
    ///         WaitResult::Message((index, event)) => {
    ///             match event {
    ///                 ComObjectEvent::Updated => {
    ///                     println!("Object {:?} was updated remotely", index);
    ///                 }
    ///                 ComObjectEvent::LocallyUpdated => {
    ///                     println!("Object {:?} was updated locally", index);
    ///                 }
    ///                 ComObjectEvent::ReadResponse => {
    ///                     println!("Received read response for object {:?}", index);
    ///                 }
    ///             }
    ///         }
    ///         WaitResult::Lagged(count) => {
    ///             println!("Missed {} events due to slow processing", count);
    ///         }
    ///     }
    /// }
    /// # }
    /// ```
    pub fn events(
        &self,
    ) -> embassy_sync::pubsub::DynSubscriber<'_, (<<D as StackDefinition>::CO as ComObjects>::Index, ComObjectEvent)>
    {
        self.try_events().expect(
            "too many event subscribers: LayerContext event_channel allows at most 4; raise SUBS in context/layer.rs",
        )
    }

    /// Fallible [`events`](Self::events): returns `None` instead of
    /// panicking when the subscriber limit is already reached.
    ///
    /// Whether the limit is hit depends on how many callers subscribe, which
    /// a library built on top of this stack cannot know — so it needs a way
    /// to ask without risking a panic.
    pub fn try_events(
        &self,
    ) -> Option<
        embassy_sync::pubsub::DynSubscriber<'_, (<<D as StackDefinition>::CO as ComObjects>::Index, ComObjectEvent)>,
    > {
        self.inner.layer_context.event_channel.dyn_subscriber().ok()
    }

    /// Subscribe to application lifecycle events.
    ///
    /// Returns a subscriber that receives events when the application transitions
    /// into or out of the RUNNING state. This includes transitions caused by:
    /// - ETS programming completing (load state machine cascade)
    /// - Explicit run state control commands
    /// - Device startup with persisted loaded state
    ///
    /// # Subscriber limit
    /// At most **4** dynamic subscribers can be active simultaneously. Calling
    /// this method when 4 are already live panics. If you need more, raise the
    /// `SUBS` const in `context/layer.rs` (`PubSubChannel<…, 4, SUBS, 1>`).
    ///
    /// # Example
    /// ```rust,ignore
    /// # async fn example(stack: zweidraehte_device::Stack<'_, MyStackDef>) {
    /// use zweidraehte_device::prelude::LifecycleEvent;
    ///
    /// let mut lifecycle = stack.lifecycle_events();
    ///
    /// loop {
    ///     match lifecycle.next_message_pure().await {
    ///         LifecycleEvent::ApplicationStarted => {
    ///             // APP RSM entered RUNNING; watch_status gates application outputs.
    ///         }
    ///         LifecycleEvent::ApplicationStopped => {
    ///             // Set outputs to safe state, stop timers
    ///         }
    ///     }
    /// }
    /// # }
    /// ```
    pub fn lifecycle_events(&self) -> embassy_sync::pubsub::DynSubscriber<'_, LifecycleEvent> {
        self.try_lifecycle_events().expect(
            "too many lifecycle subscribers: LayerContext lifecycle_channel allows at most 4; raise SUBS in context/layer.rs",
        )
    }

    /// Fallible [`lifecycle_events`](Self::lifecycle_events): returns `None`
    /// instead of panicking when the subscriber limit is already reached.
    /// See [`try_events`](Self::try_events) for why this exists.
    pub fn try_lifecycle_events(&self) -> Option<embassy_sync::pubsub::DynSubscriber<'_, LifecycleEvent>> {
        self.inner.layer_context.lifecycle_channel.dyn_subscriber().ok()
    }

    /// Get the device's individual address.
    ///
    /// This is the unique address assigned to this device on the KNX bus.
    /// It is used as the source address for outgoing messages.
    ///
    /// # Returns
    /// The device's individual address
    pub fn individual_address(&self) -> IndividualAddress {
        self.inner.state.individual_address()
    }

    /// Set the device's individual address.
    ///
    /// This is typically set during device configuration or via
    /// `A_IndividualAddress_Write` when in programming mode.
    ///
    /// # Arguments
    /// * `addr` - The new individual address
    pub fn set_individual_address(&self, addr: IndividualAddress) {
        self.inner.state.set_individual_address(addr);
        self.publish_status();
    }

    /// Get access to the runtime state.
    ///
    /// Returns a reference to the runtime state containing programming mode
    /// and other shared configuration.
    pub fn state(&self) -> &D::State {
        &self.inner.state
    }

    /// The device's storage, as passed to [`new`](crate::new) and carried
    /// on the [`LayerContext`](crate::context::layer::LayerContext). The
    /// storage task reaches the stores through this instead of taking a
    /// second handle parameter.
    pub fn storage(&self) -> &'static D::Storage {
        self.inner.layer_context.storage
    }

    /// Receive the next restart request from the application layer.
    ///
    /// When the stack receives an A_Restart message from the KNX bus, it validates
    /// the request, sends the bus response immediately, and forwards the request
    /// here for user code to act on. User code should:
    ///
    /// 1. Call this method to receive the request
    /// 2. Execute the appropriate reset based on [`restart::EraseCode`]
    /// 3. Flush storage to persist any changes
    /// 4. Trigger platform restart
    ///
    /// The bus response (A_Restart_Response) is sent by the application layer
    /// before this request arrives — no response channel is needed.
    ///
    /// # Example
    /// ```rust,ignore
    /// # async fn handle_restart(stack: zweidraehte_device::Stack<'_, MyDevice>) {
    /// use zweidraehte_device::restart::{EraseCode, RestartRequest, RestartType};
    ///
    /// loop {
    ///     let request = stack.receive_restart_request().await;
    ///
    ///     // Execute the master reset's erase code; a basic restart erases nothing
    ///     match request.restart {
    ///         RestartType::Basic | RestartType::MasterReset(EraseCode::Confirmed) => {}
    ///         RestartType::MasterReset(EraseCode::FactoryReset) => {
    ///             device_state.factory_reset();
    ///         }
    ///         _ => continue, // Unsupported erase code — AL already rejected on bus
    ///     }
    ///
    ///     // Trigger platform restart
    ///     embassy_time::Timer::after(embassy_time::Duration::from_millis(100)).await;
    ///     use zweidraehte_platform::SystemControl;
    ///     let mut system = zweidraehte_platform::LinuxSystem;
    ///     let Err(e) = system.restart().await;
    ///     panic!("Failed to restart: {:?}", e);
    /// }
    /// # }
    /// ```
    pub async fn receive_restart_request(&self) -> restart::RestartRequest {
        self.restart_receiver.receive().await
    }

    /// Yield until the router's outbox has no pending messages.
    ///
    /// Call sites that mutate device state in reaction to stack events
    /// (most notably restart handlers after a `FactoryReset`) need to
    /// let the router drain any already-queued frames before wiping
    /// state. Otherwise the in-flight `A_Restart_Response` — pushed to
    /// the outbox by the application layer before the handler was
    /// woken — picks up the zeroed individual address on its way out.
    ///
    /// The wait polls the outbox per yield. There is no embedded
    /// timeout: callers with a timing budget should wrap this in
    /// `embassy_futures::select` against a `Timer`.
    pub async fn await_outbox_drained(&self) {
        loop {
            if self.inner.layer_context.outbox.borrow().is_empty() {
                return;
            }
            embassy_futures::yield_now().await;
        }
    }

    /// Returns the current buffer pool usage as `(allocated, total)`.
    ///
    /// Useful for monitoring pool pressure and diagnosing potential deadlocks
    /// in production. When `allocated` approaches `total`, incoming allocations
    /// may block.
    pub fn buffer_pool_status(&self) -> (u8, u8) {
        let bm = &self.inner.layer_context.buffer_manager;
        (bm.allocated_count(), bm.pool_size())
    }

    /// Returns the most buffers ever allocated at the same time, next to the
    /// pool size, as `(peak, total)` — the number to size `D::Buffers` by.
    #[cfg(feature = "pool-stats")]
    pub fn buffer_pool_peak(&self) -> (u8, u8) {
        let bm = &self.inner.layer_context.buffer_manager;
        (bm.peak_count(), bm.pool_size())
    }
}

// Table accessor methods
impl<'d, D: StackDefinition> Stack<'d, D> {
    /// Get access to the address table.
    ///
    /// The address table maps TSAPs (Transport Service Access Points) to group addresses.
    pub fn address_table(&self) -> &RefCell<<D::State as HasAddressTable>::ADT> {
        self.inner.state.adt()
    }

    /// Get access to the association table.
    ///
    /// The association table maps TSAPs to ASAPs (Application Service Access Points).
    pub fn association_table(&self) -> &RefCell<<D::State as HasAssociationTable>::AST> {
        self.inner.state.ast()
    }

    /// Get access to the communication object table.
    ///
    /// Contains type and flag information for each communication object
    /// (separate from the values stored in [`objects()`](Self::objects)).
    pub fn communication_object_table(&self) -> &RefCell<<D::State as HasCommunicationObjectTable>::COT> {
        self.inner.state.cot()
    }

    /// Check if the application is currently running.
    ///
    /// The application is running when the run state machine is in the RUNNING state.
    pub fn is_running(&self) -> bool {
        self.inner.state.app().borrow().is_running()
    }
}

impl<D: StackDefinition> Stack<'_, D> {
    /// Current application readiness and configuration durability.
    ///
    /// Read directly from state so initialization, erase operations and direct
    /// state updates are visible even before the router's next dispatch.
    pub fn status(&self) -> crate::status::DeviceStatus {
        use crate::state::HasPersistence;
        use crate::status::{DeviceStatus, PersistenceStatus};

        let context = self.inner.layer_context;

        DeviceStatus {
            application: D::application_status(&self.inner.state),
            persistence: PersistenceStatus {
                dirty: self.inner.state.is_dirty(),
                failures: context.save_failures.get(),
                restarting: context.restarting.get(),
            },
        }
    }

    /// What [`new`](crate::new) found in the storage at boot: the stored
    /// configuration ([`Loaded::Restored`]), or none, so the device runs on
    /// factory defaults and the storage now holds them ([`Loaded::Fresh`]).
    /// Storage that persists nothing always reports `Fresh`.
    ///
    /// A getter rather than a [`status`](Self::status) field: the fact never
    /// changes after boot, and a status field would be compared on every
    /// status publish of every device, for the few that ask.
    pub fn loaded_at_boot(&self) -> Loaded {
        self.inner.layer_context.loaded.get()
    }

    /// Subscribe to complete status snapshots, including the current value.
    ///
    /// A watch retains the newest snapshot when consumers lag. Intermediate
    /// revisions may coalesce; consumers must not interpret it as an event log.
    /// Returns `None` when all four observer slots are occupied.
    pub fn watch_status(&self) -> Option<embassy_sync::watch::DynReceiver<'_, crate::status::DeviceStatus>> {
        let receiver = self.inner.layer_context.status.dyn_receiver()?;

        self.publish_status();

        Some(receiver)
    }

    /// Publish after a completed state mutation or management operation.
    ///
    /// Normally the router and the storage task do this. Applications using
    /// the low-level `state()` escape hatch must call it after direct mutations
    /// if they need to wake status observers without waiting for bus traffic.
    pub fn publish_status(&self) {
        let status = self.status();

        self.inner.layer_context.status.sender().send_if_modified(|previous| {
            if *previous == Some(status) {
                return false;
            }

            *previous = Some(status);

            true
        });
    }
}

// ============================================================================
// Write-through flush
// ============================================================================
//
// Every place that makes configuration durable — the router after a
// dispatch, the storage task's restart, a host shell's quit path,
// the conformance DUT's exit — goes through these two methods, so the
// success and failure bookkeeping is written once.

impl<D> Stack<'_, D>
where
    D: StackDefinition,
    D::Storage: DeviceStorage<D::State>,
{
    /// Flush the state's configuration to the write-through store.
    ///
    /// On success the dirty flag is cleared. Otherwise the state stays
    /// dirty, so the next flush retries. A [`FlushError::Failed`] flush is
    /// counted in [`status`](Self::status) and logged; a deferred one is the
    /// normal full-bank path and is not. Whenever the store asks for
    /// compaction afterwards — a full bank, a log past its threshold — the
    /// flush wakes the storage task to compact under its guard. Status
    /// observers are not notified; the caller publishes when it is done.
    ///
    /// This flushes even a state that is not dirty: the store compares every
    /// Record with its durable copy, which also catches changes dirty
    /// tracking leaves out (such as the security failure counters). Use it
    /// where durability matters more than the cost of that comparison —
    /// before a restart or an exit. The router uses
    /// [`flush_pending_config`](Self::flush_pending_config) instead.
    ///
    /// Storage without write-through ([`DeviceStorage::WRITE_THROUGH`]
    /// false) has nothing to flush, and this returns `Ok` at no cost.
    pub fn flush_config(&self) -> Result<(), FlushError> {
        if !<D::Storage as DeviceStorage<D::State>>::WRITE_THROUGH {
            return Ok(());
        }

        let state = self.state();
        let storage = self.storage();
        let result = storage.flush(state);
        match result {
            Ok(()) => state.clear_dirty(),
            Err(FlushError::Deferred) => {}
            Err(FlushError::Failed) => {
                let failures = &self.inner.layer_context.save_failures;
                failures.set(failures.get().wrapping_add(1));
                crate::logging::warn!("config flush failed; changes remain pending");
            }
        }

        if storage.needs_compaction() {
            self.inner.layer_context.maintenance.signal(());
        }

        result
    }

    /// [`flush_config`](Self::flush_config), but only when the state is
    /// dirty. The router takes this step after every dispatch; for a
    /// storage handle without write-through it compiles away.
    pub fn flush_pending_config(&self) -> Result<(), FlushError> {
        if !<D::Storage as DeviceStorage<D::State>>::WRITE_THROUGH || !self.state().is_dirty() {
            return Ok(());
        }
        self.flush_config()
    }

    /// Wait until a flush asks the storage task for maintenance.
    pub(crate) async fn wait_maintenance(&self) {
        self.inner.layer_context.maintenance.wait().await;
    }
}
