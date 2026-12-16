//! Group Data Handling
//!
//! Handles all group communication services (A_GroupValue_*):
//! - Incoming `A_GroupValue_Write.ind` / `A_GroupValue_Response.ind`
//! - Incoming `A_GroupValue_Read.ind` with `A_GroupValue_Response` reply
//! - Outgoing `A_GroupValue_Write.req` / `A_GroupValue_Read.req`
//! - Read-on-init cycle for uninitialized communication objects
//! - TL confirmation tracking for pending group sends

use crate::buffers::{Buffer, DynBufferManager};
use crate::{
    DiagnosticsView, HasDiagnosticsContext, StackDefinition, StackState,
    context::layer::LayerContext,
    layers::application::capabilities::{GroupValueAddressedSender, GroupValueEncoding, GroupValueSender},
    lifecycle::LifecycleEvent,
    objects::{
        comm::{
            ComObjectBusHook, ComObjectEvent, ComObjectIndex, ComObjectStatus, ComObjects, HasCommObjects,
            HasGoSecurityView,
        },
        tables::{
            AssociationTable, ComObjectTableEntry, CommunicationObjectTable, HasApplication, HasAssociationTable,
            HasCommunicationObjectTable, HasRunStateMachine,
        },
    },
};
use embassy_sync::pubsub::PubSubBehavior;
use zweidraehte_proto::messages::{
    apdu::group_value::{GroupValueReadRequest, GroupValueWriteRequest},
    builder::MessageBuilder,
    knx::*,
};
use zweidraehte_proto::security::{GoSecurityFlags, go_flags_accept};

// ============================================================================
// Types
// ============================================================================

/// A group value as an `A_GroupValue_Write` or `A_GroupValue_Response`
/// carries it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum GroupValue<'v> {
    /// Up to six bits in the APCI octet itself.
    Short(u8),
    /// The octets after the APCI.
    Full(&'v [u8]),
}

impl<'v> GroupValue<'v> {
    /// The value a group telegram carries.
    ///
    /// A frame that ends with the APCI carries its value in the six low
    /// bits of the APCI octet; a longer one carries it in the octets that
    /// follow. The encoding must match the object it reaches, which
    /// `deliver_write` checks per object.
    pub(crate) fn of(msg: &'v KnxMessageBuffer<Buffer<'static>>) -> Self {
        if msg.len() == offsets::MSG_APDU {
            GroupValue::Short(msg.get_short_apci_data())
        } else {
            GroupValue::Full(&msg.buf()[offsets::MSG_APDU..])
        }
    }
}

/// Tracks a pending group value send for deferred CO status update.
#[derive(Debug, Clone, Copy)]
pub struct PendingGroupSend {
    /// The logical (DSL) index of the object being sent — not the wire
    /// ASAP, because the deferred update only touches `ComObjects`.
    pub logical: u16,
    /// Whether this was a read request (vs write)
    pub read: bool,
    /// When the request went to the transport layer, for
    /// [`PENDING_GROUP_SEND_TIMEOUT`].
    pub sent_at: embassy_time::Instant,
}

/// How long a group send may wait for its transport-layer confirmation.
///
/// Only one group send is in flight at a time, so a confirmation that
/// never comes would block every later one. Every path below the
/// application layer is meant to confirm, positively or negatively; this
/// bound only guards against one that does not. A link layer confirms a
/// frame well within it: on TP1 even four transmissions with bus-busy
/// waits take far less than a second.
///
/// A confirmation that arrives after the timeout is attributed to the
/// next send in flight, if there is one. That is the price of keeping no
/// per-frame identity in the confirmation path.
const PENDING_GROUP_SEND_TIMEOUT: embassy_time::Duration = embassy_time::Duration::from_secs(5);

/// The pause between two reads of the read-on-init scan, so that the scan
/// does not crowd out other traffic after a start-up.
const READ_ON_INIT_INTERVAL: embassy_time::Duration = embassy_time::Duration::from_millis(100);

/// State machine for the read-on-init cycle.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ReadOnInitState {
    /// The device has just been reset; the first poll decides whether this
    /// reset has a scan.
    Idle,
    /// Scanning objects, sending reads. The `u16` is the next wire ASAP
    /// to check (the scan walks the wire-indexed COT).
    Scanning(u16),
    /// This reset has had its scan: it completed, it was cancelled, or the
    /// application was not running on a usable configuration when the
    /// device came up. Only the next device reset scans again.
    Done,
}

/// Mutable bookkeeping shared between the AL's built-in group-data
/// handler and the [`GroupDataProvider`] capability used by augments.
///
/// Stored on [`LayerContext`](crate::context::layer::LayerContext) rather
/// than on `GroupDataProvider` itself — providers are transient views
/// built per call. Keeping the state behind interior mutability means a
/// fresh provider always sees the latest `read_on_init` cursor and
/// `pending_group_send` slot.
#[derive(Debug)]
pub struct GroupDataState {
    /// Read-on-init scan cursor. Advanced by the AL poll loop; it runs
    /// once per device reset.
    pub(crate) read_on_init: core::cell::Cell<ReadOnInitState>,

    /// When the scan may send its next read. The router polls every layer
    /// as soon as any layer's deadline elapses, so the scan keeps its own
    /// time instead of stepping on every poll. `None` while no step is
    /// scheduled, which lets the first step of a new scan run at once.
    pub(crate) read_on_init_due: core::cell::Cell<Option<embassy_time::Instant>>,

    /// Pending group value send awaiting TL confirmation. When
    /// populated, the next TL confirmation resolves the matching
    /// communication object status.
    pub(crate) pending_group_send: core::cell::Cell<Option<PendingGroupSend>>,

    /// One-shot flag tracking whether the conformance "read-on-init
    /// settled" notification has fired since the last app startup.
    /// Ensures external consumers (the IPC link layer's
    /// `drain_roi_and_announce`) see exactly one signal per AL startup
    /// cycle, whether the scan had work to do or not.
    ///
    /// Only observed when the `conformance` feature is enabled, but
    /// kept unconditional so the struct's layout doesn't change with
    /// the feature flag.
    pub(crate) roi_settled_fired: core::cell::Cell<bool>,
}

impl GroupDataState {
    pub const fn new() -> Self {
        Self {
            read_on_init: core::cell::Cell::new(ReadOnInitState::Idle),
            read_on_init_due: core::cell::Cell::new(None),
            pending_group_send: core::cell::Cell::new(None),
            roi_settled_fired: core::cell::Cell::new(false),
        }
    }
}

impl Default for GroupDataState {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// GroupDataProvider
// ============================================================================

/// Borrowed handle combining device state and runtime context for group data
/// handling.
///
/// All mutable bookkeeping (`read_on_init`, `pending_group_send`) lives on
/// [`LayerContext`] behind [`Cell`](core::cell::Cell), so a provider is a
/// transient two-field view built on demand — callers can construct one per
/// call without losing state between calls. The application layer builds one
/// for its built-in handlers, and interface object augments can build one via
/// [`ServiceCtx::group_value_sender`](crate::service::ServiceCtx::group_value_sender)
/// to request group sends through the same logic.
pub struct GroupDataProvider<'a, D: StackDefinition> {
    state: &'a D::State,
    lctx: &'a LayerContext<D>,
}

impl<'a, D: StackDefinition> GroupDataProvider<'a, D> {
    pub fn new(state: &'a D::State, lctx: &'a LayerContext<D>) -> Self {
        Self { state, lctx }
    }

    fn buffer_manager(&self) -> &'a DynBufferManager<'static> {
        &self.lctx.buffer_manager
    }

    // ========================================================================
    // Incoming Group Data
    // ========================================================================

    /// Handle `A_GroupValue_Write.ind` or `A_GroupValue_Response.ind`
    ///
    /// Updates local communication objects with values received from the bus.
    /// Only valid for `T_GroupData_Ind` service type.
    ///
    /// This checks what is particular to a frame from the bus — its service
    /// type and the Diagnostic Mode source filter — and hands the value to
    /// [`deliver_write`](Self::deliver_write), which Group Object Diagnostics
    /// shares.
    pub fn handle_write_or_response(&self, ind: &KnxMessageBuffer<Buffer<'static>>, apci: ApciCode) {
        // Validate service type
        if ind.service_type() != ServiceType::T_GroupData_Ind {
            warn!("AL {:?} with unexpected service type: {:?}", apci, ind.service_type());
            return;
        }

        debug!("AL received {:?}", apci);

        if !self.accepts_source(ind, apci) {
            return;
        }

        trace!("AL incoming TSAP: {:?}", ind.get_connection_nr());
        self.deliver_write(ind.get_connection_nr(), apci, GroupValue::of(ind), None);
    }

    /// Handle `A_GroupValue_Read.ind`
    ///
    /// Responds with the current value of the communication object.
    /// Only valid for `T_GroupData_Ind` service type.
    pub fn handle_read(&self, ind: &KnxMessageBuffer<Buffer<'static>>) {
        // Validate service type
        if ind.service_type() != ServiceType::T_GroupData_Ind {
            warn!("AL GroupValueRead with unexpected service type: {:?}", ind.service_type());
            return;
        }

        // Per KNX spec, GroupValue_Read should have a data field of 0x00
        // Some implementations (test case 1.4.1.7) send non-zero values which should be ignored
        let short_data = ind.get_short_apci_data();
        if short_data != 0 {
            debug!("AL GroupValueRead ignored: invalid data field 0x{:02X} (expected 0x00)", short_data);
            return;
        }

        debug!("AL received GroupValueRead");

        if !self.accepts_source(ind, ApciCode::GroupValueRead) {
            return;
        }

        // Get the priority from the incoming request - response should mirror it
        // This is BCU1/BCU2 compatible behavior as per EITT tests
        let request_priority = ind.ctrl_field().priority();

        let tsap = ind.get_connection_nr();
        trace!("AL incoming TSAP: {:?}", tsap);
        self.deliver_read(tsap, request_priority);
    }

    /// Whether the Diagnostic Mode source filter admits the group frame
    /// `ind`.
    ///
    /// In Diagnostic Mode with a filter set, only group telegrams from the
    /// filtered source reach the objects (03/05/01 §4.8.1.3.6). The filter
    /// limits senders on the bus only: it must not limit Group Object
    /// Diagnostics itself, whose local indications therefore enter below
    /// this check.
    fn accepts_source(&self, ind: &KnxMessageBuffer<Buffer<'static>>, apci: ApciCode) -> bool {
        let Some(filter_ia) = self.state.diagnostics().diagnostic_source_filter() else {
            return true;
        };
        let src = u16::from_be_bytes(ind.get_source_addr().0);
        if src != filter_ia {
            debug!("AL {:?} ignored: source 0x{:04X} doesn't match diagnostic filter 0x{:04X}", apci, src, filter_ia);
            return false;
        }
        true
    }

    // ========================================================================
    // Group Value Delivery
    // ========================================================================
    //
    // The Group Object Server's handling of an `A_GroupValue_Write.ind`,
    // `A_GroupValue_Response.ind` or `A_GroupValue_Read.ind` on one TSAP,
    // wherever the indication comes from: a frame from the bus, a write
    // or response one of this device's own objects transmits (03/03/07
    // §3.1.1), or a telegram that Group Object Diagnostics sends and also
    // indicates to this device's own application layer (03/05/01
    // §4.8.1.3.3 and §4.8.1.3.5). All run the same configuration-flag
    // checks, so a local indication reaches no object the bus could not
    // reach.

    /// Whether a local indication on `tsap` at `received` security reaches
    /// the objects there.
    ///
    /// The indication inherits the security of the request it mirrors
    /// (03/05/01 NOTE 37), so the objects take it on exactly the terms on
    /// which they take the same telegram from the bus: every object on the
    /// group address must accept that security, as the Secure Application
    /// Layer requires of a received frame. A device without KNX Data Secure
    /// has no flags, so everything passes.
    pub(crate) fn accepts_local_indication(&self, tsap: u16, received: GoSecurityFlags) -> bool {
        let ast = self.state.ast().borrow();
        go_flags_accept(ast.asaps_for_tsap(tsap).map(|asap| self.state.go_security_flags(asap)), received)
    }

    /// Indicate a write or response that object `sender` transmits in
    /// `msg` to this device's other objects on the same group address.
    ///
    /// The Application Layer "shall update all the ASAPs with the same
    /// TSAP" when it sends a write or read response via one of them
    /// (03/03/07 §3.1.1), and each of those indications carries the
    /// security of the request (03/05/01 NOTE 37). The sender itself keeps
    /// its value and the status of its own send.
    fn indicate_to_siblings(&self, sender: u16, apci: ApciCode, msg: &KnxMessageBuffer<Buffer<'static>>) {
        let tsap = msg.get_connection_nr();
        let received = match msg.required_security() {
            RequiredSecurity::AuthConf => GoSecurityFlags::AUTH_CONF,
            RequiredSecurity::Auth => GoSecurityFlags::AUTH,
            _ => GoSecurityFlags::PLAIN,
        };
        if !self.accepts_local_indication(tsap, received) {
            debug!("AL local {:?} from ASAP {} not indicated (security flags differ on TSAP {})", apci, sender, tsap);
            return;
        }
        self.deliver_write(tsap, apci, GroupValue::of(msg), Some(sender));
    }

    /// Deliver a group value written or reported on `tsap` to every
    /// object associated with it.
    ///
    /// `apci` is `GroupValueWrite` or `GroupValueResponse`. The objects
    /// must be operational. Each object then takes the value if its
    /// configuration flags admit the service and the value's encoding and
    /// size match the object; an object that does not is skipped and the
    /// others still update. `sender` names the object that transmitted
    /// the value itself, which this delivery passes over.
    pub(crate) fn deliver_write(&self, tsap: u16, apci: ApciCode, value: GroupValue<'_>, sender: Option<u16>) {
        // Unload retains table bytes for incremental downloads. Their presence
        // is not validity: every resource must be loaded before using them.
        if !D::application_status(self.state).is_operational() {
            debug!("AL {:?} ignored: application configuration not operational", apci);
            return;
        }

        for asap in self.state.ast().borrow().asaps_for_tsap(tsap) {
            trace!("AL processing ASAP: {}", asap);
            if Some(asap) == sender {
                continue;
            }

            let Some(cot_info) = self.state.cot().borrow().object(asap) else {
                error!("Invalid ASAP: {}", asap);
                continue;
            };

            // Check communication enable flag first (applies to both Write and Response)
            if !cot_info.flags.communication_enable() {
                debug!("AL {:?} for ASAP {} ignored (comm disabled)", apci, asap);
                continue;
            }

            // The two services are gated by *different* config flags.
            //
            // `A_GroupValue_Write.ind` is subject to Write Enable
            // (03/05/01 §4.18.3.1.2.1, whose wording is scoped to that
            // service alone). `A_GroupValue_Read.res` is subject to
            // Response Update Enable and nothing else (§4.18.4.1,
            // pulled into the System B descriptor verbatim by
            // §4.18.6.2.4.1.2).
            //
            // Write Enable must NOT additionally gate the response.
            // 03/04/01 §3.3.2 fig. 3 fn. b states the update is subject
            // to "the 'Update Enable' and 'Communication' flag when
            // used, else to the 'Write Enable' flag" — alternatives
            // selected by whether the realisation has a UE bit, never a
            // conjunction. System B has one, so UE applies and WE does
            // not. 08/03/07 §1.4.1.5 makes this observable: a response
            // received while Write Enable is disabled must still set the
            // update flag and update the value.
            let accepted = match apci {
                ApciCode::GroupValueWrite => cot_info.flags.write_enable(),
                ApciCode::GroupValueResponse => cot_info.flags.update_enable(),
                // Not reachable — the AL only dispatches the two APCIs
                // above into this handler. Accept rather than drop so a
                // future caller doesn't silently lose telegrams.
                _ => true,
            };
            if !accepted {
                debug!("AL {:?} for ASAP {} ignored (config flag disabled)", apci, asap);
                continue;
            }

            // An object of up to six bits takes only the short encoding,
            // any other object only the full encoding of exactly its size.
            // The NOTE 39 of 03/05/01 §4.8.1.3.3 makes a mismatch no error:
            // the object just keeps its value.
            let (object_size, is_short) = cot_info.object_type.size_in_bytes();
            let short_value;
            let bytes = match value {
                GroupValue::Short(v) if is_short => {
                    short_value = [v];
                    &short_value[..]
                }
                GroupValue::Full(bytes) if !is_short && bytes.len() == object_size => bytes,
                _ => {
                    debug!("AL {:?} for ASAP {} ignored (value does not match the object's size)", apci, asap);
                    continue;
                }
            };

            self.store_value(asap, apci, bytes);
        }
    }

    /// Store `value` into the object at wire ASAP `asap` as an accepted
    /// `A_GroupValue_Write.ind` or `A_GroupValue_Response.ind`.
    ///
    /// Sets the update flag, runs the application's write hook and
    /// publishes the event. The caller has checked the configuration flags
    /// and that `value` has the object's size. Returns `false` when the
    /// object's storage disagrees with that size or does not exist.
    pub(crate) fn store_value(&self, asap: u16, apci: ApciCode, value: &[u8]) -> bool {
        // The association table and the CO table are keyed by the wire
        // ASAP; `ComObjects` and the event `Index` are keyed by the
        // logical DSL index (wire = logical + FIRST_ASAP). A wire ASAP
        // below the family base cannot name an object.
        let Some(logical) = asap.checked_sub(D::FIRST_ASAP) else {
            error!("Invalid ASAP: {}", asap);
            return false;
        };

        {
            let mut objs = self.state.comm_objects().borrow_mut();

            // The ASAP comes from the downloaded association table and the
            // size from the downloaded CO table — neither is trusted. An
            // out-of-range ASAP or a size that disagrees with the actual
            // storage must drop the write, not panic the device.
            let Some(dst) = objs.value_mut(logical) else {
                warn!("AL ASAP {} outside comm-object range, dropping group write", asap);
                return false;
            };
            if dst.len() != value.len() {
                warn!("AL ASAP {} size mismatch: COT {} vs storage {}", asap, value.len(), dst.len());
                return false;
            }

            dst.copy_from_slice(value);

            // A BCU keeps the update flag apart from the transmission
            // status (03/05/01 §4.8.1 Table 33: bit 3 against bits 1–0), so
            // a value that arrives does not cancel a transmission the
            // object still owes. One status cannot hold both, so a pending
            // request wins: the object sends what it now holds, and its
            // confirmation settles the status as usual. This matters most
            // for two objects on one group address that both have a request
            // flagged: the first one's send updates the second, which must
            // still go out.
            let pending = matches!(
                objs.status(logical),
                Some(ComObjectStatus::WriteRequest | ComObjectStatus::ReadQueued | ComObjectStatus::Busy)
            );
            if !pending {
                objs.set_status(logical, ComObjectStatus::Updated);
            }

            // Call write hook
            objs.handle_write(logical);
        }

        // The hook is application code, and an application reacts to a
        // value by flagging requests: a BCU application that sets an
        // object's transmit request expects its Group Object Server to send
        // it (03/04/01 §3.3.2). Wake this layer so that a request the hook
        // flagged goes out as one flagged through the `Stack` would. With
        // nothing flagged, the wake-up costs one walk over the objects.
        self.lctx.wake_application();

        // Publish event to the event channel
        if let Some(index) = <<D as StackDefinition>::CO as ComObjects>::Index::from_index(logical) {
            let event = if apci == ApciCode::GroupValueResponse {
                ComObjectEvent::ReadResponse
            } else {
                ComObjectEvent::Updated
            };
            self.lctx.publish_event(index, event);
        }

        debug!(
            "AL ASAP {} updated via {:?}: {:?}",
            asap,
            apci,
            zweidraehte_util::fmt::Bytes(self.state.comm_objects().borrow().value(logical).unwrap_or(&[]))
        );
        true
    }

    /// Answer a group read on `tsap` at `priority`, from the first
    /// associated object that may respond.
    ///
    /// The Application Layer specification (03/03/07 §3.1.1) informs the
    /// associated objects in the order of the association table and allows
    /// one read response only: an object after the one that answered "is
    /// not informed if a read response is already obtained". An object
    /// that may not answer (C or R clear, or a value that does not fit)
    /// passes the read on to the next.
    pub(crate) fn deliver_read(&self, tsap: u16, priority: Priority) {
        if !D::application_status(self.state).is_operational() {
            debug!("AL GroupValueRead ignored: application configuration not operational");
            return;
        }

        for asap in self.state.ast().borrow().asaps_for_tsap(tsap) {
            trace!("AL processing GroupValueRead for ASAP: {}", asap);

            // Wire ASAP for COT/AST/security, logical index for
            // `ComObjects` — see `store_value`.
            let Some(logical) = asap.checked_sub(D::FIRST_ASAP) else {
                error!("Invalid ASAP: {}", asap);
                continue;
            };

            let Some(cot_info) = self.state.cot().borrow().object(asap) else {
                error!("Invalid ASAP: {}", asap);
                continue;
            };

            // Check if communication and read are enabled for this object
            if !cot_info.flags.communication_enable() || !cot_info.flags.read_enable() {
                debug!("AL GroupValueRead for ASAP {} ignored (comm/read flag)", asap);
                continue;
            }

            // Determine the size and offset for the response
            let (object_size, msg_offset) = get_object_size_and_offset(&cot_info);

            // Per 03/05/01 §6.3.15.3 NOTE 111: an
            // `A_GroupValue_Read.res` uses the responding GO's configured
            // security flags, not those of the initiating request. Resolve
            // that policy before sizing because a secure response needs
            // room for the 13-byte Data Secure envelope.
            let response_security = self.state.required_security_for_asap(asap);

            // Guard against CO types that wouldn't fit on the wire at
            // the device's current APDU ceiling. The CO size table
            // goes up to 252 bytes (`ComObjectType::Byte252`); on
            // reduced `state.max_apdu_length()` (e.g. USB interfaces
            // reporting a lower max) a big CO would silently produce
            // an over-spec frame. Spec does not define a negative
            // return code for group services — silently drop + warn.
            let response_len = object_size + msg_offset;
            let secure_envelope = matches!(response_security, RequiredSecurity::Auth | RequiredSecurity::AuthConf);

            let max_msg_len = max_outgoing_msg_len(self.state.max_apdu_length(), secure_envelope);
            if response_len > max_msg_len {
                warn!(
                    "AL GroupValueResponse for ASAP {} would exceed APDU ceiling ({} > {}); dropping",
                    asap, response_len, max_msg_len,
                );
                continue;
            }

            // Use the ASAP's sending TSAP for the response destination.
            // For GOs with separate receive/send GAs, this differs from the
            // incoming TSAP (which is the receiving GA's TSAP).
            let response_tsap = self.state.ast().borrow().sending_tsap(asap).unwrap_or(tsap);

            info!("AL sending GroupValueResponse for ASAP {} TSAP {} size {}", asap, response_tsap, object_size);

            // Call read hook
            self.state.comm_objects().borrow_mut().prepare_read(logical);

            // The ASAP comes from the downloaded association table; an entry
            // outside the device's comm-object range (or whose storage size
            // disagrees with the downloaded CO table) must not panic us.
            {
                let objs = self.state.comm_objects().borrow();
                let Some(value) = objs.value(logical) else {
                    warn!("AL ASAP {} outside comm-object range, dropping group read", asap);
                    continue;
                };
                if value.len() != object_size {
                    warn!("AL ASAP {} size mismatch: COT {} vs storage {}", asap, object_size, value.len());
                    continue;
                }
            }

            // Allocate a new message for the response
            let Some(msg_buf) = self.buffer_manager().try_alloc_with_size(response_len) else {
                warn!("AL no buffer for response");
                return;
            };

            let msg = MessageBuilder::new_request(
                msg_buf,
                ServiceType::T_GroupData_Req,
                priority,
                DestinationAddress::ConnectionNr(response_tsap),
            )
            .with_required_security(response_security)
            .with_application(ApciCode::GroupValueResponse)
            .with_data(|buf| {
                buf[msg_offset..msg_offset + object_size].copy_from_slice(
                    self.state.comm_objects().borrow().value(logical).expect("ASAP validated above in this iteration"),
                );
            });

            self.indicate_to_siblings(asap, ApciCode::GroupValueResponse, &msg);
            self.lctx.push_outbox(msg.into_inner());

            trace!(
                "AL sent GroupValueResponse for ASAP {}: {:?}",
                asap,
                zweidraehte_util::fmt::Bytes(self.state.comm_objects().borrow().value(logical).unwrap_or(&[]))
            );

            // Publish read event to the event channel
            if let Some(index) = <<D as StackDefinition>::CO as ComObjects>::Index::from_index(logical) {
                self.lctx.publish_event(index, ComObjectEvent::Read);
            }

            // One response per read: the objects after this one are not
            // informed.
            return;
        }
    }

    // ========================================================================
    // Outgoing Group Data
    // ========================================================================

    /// Transmit the first communication object that carries a request
    /// flag, unless a group send is still in flight.
    ///
    /// This is the BCU flag model: the application only sets
    /// [`WriteRequest`](ComObjectStatus::WriteRequest) or
    /// [`ReadQueued`](ComObjectStatus::ReadQueued) on an object and wakes
    /// the application layer, which calls this. The confirmation of the
    /// send wakes the layer again, so the flagged objects go out one after
    /// another, in ascending object order. A request the configuration
    /// refuses (communication or transmission disabled, no association)
    /// turns into an error status and does not hold up the objects after
    /// it.
    ///
    /// While the application is not running or its tables are not loaded,
    /// the flags stay set and nothing is sent. Starting the application
    /// resets every object, so a request flagged before a download does
    /// not go out after it.
    pub fn send_next_flagged(&self) {
        if self.lctx.group_data.pending_group_send.get().is_some() {
            return;
        }
        if !self.state.app().borrow().is_running() || !D::application_status(self.state).resources.all_loaded {
            return;
        }

        // The COT is wire-indexed and its stored count does not say which
        // ASAPs a table format covers (see `read_on_init_step`), so walk
        // the widest range and let the lookups reject what is not there.
        let entry_count = self.state.cot().borrow().entry_count();
        for asap in D::FIRST_ASAP..=entry_count {
            let logical = asap - D::FIRST_ASAP;
            let read = match self.state.comm_objects().borrow().status(logical) {
                Some(ComObjectStatus::WriteRequest) => false,
                Some(ComObjectStatus::ReadQueued) => true,
                _ => continue,
            };
            self.send_group_value_request(logical, read);
            if self.lctx.group_data.pending_group_send.get().is_some() {
                return;
            }
        }
    }

    /// Send `A_GroupValue_Write.req` or `A_GroupValue_Read.req`
    ///
    /// Sends the object at `logical` if it carries the matching request
    /// flag ([`WriteRequest`](ComObjectStatus::WriteRequest) or
    /// [`ReadQueued`](ComObjectStatus::ReadQueued)). `logical` is the
    /// object's 0-based DSL index (what `ComObject::index()` returns); the
    /// wire ASAP used for the COT and AST lookups is `logical + FIRST_ASAP`.
    ///
    /// While another group send waits for its confirmation, the flag stays
    /// set and [`send_next_flagged`](Self::send_next_flagged) sends the
    /// object later.
    ///
    /// Returns `true` if the request was processed, `false` if rejected because
    /// the application is not running.
    pub fn send_group_value_request(&self, logical: u16, read: bool) -> bool {
        let asap = logical + D::FIRST_ASAP;

        // Check if application is running before sending group data
        if !self.state.app().borrow().is_running() {
            debug!("AL GroupValue request ignored: application not running");
            return false;
        }

        if !D::application_status(self.state).resources.all_loaded {
            debug!("AL GroupValue request ignored: configuration tables not loaded");
            return true; // Not an "app not running" error, just a config issue
        }

        // One group send at a time: its confirmation names no object, so
        // a second one in flight could not be told apart from the first.
        if self.lctx.group_data.pending_group_send.get().is_some() {
            debug!("AL GroupValue request for ASAP {} deferred: another send is in flight", asap);
            return true;
        }

        let Some(cot_info) = self.state.cot().borrow().object(asap) else {
            error!("Invalid ASAP: {}", asap);
            return true; // Not an "app not running" error
        };

        let Some(status) = self.state.comm_objects().borrow().status(logical) else {
            error!("ASAP {} outside comm-object range", asap);
            return true; // Not an "app not running" error
        };

        if !read && status != ComObjectStatus::WriteRequest {
            return true;
        }

        if read && status != ComObjectStatus::ReadQueued {
            return true;
        }

        if !cot_info.flags.communication_enable() {
            // Communication disabled - set error status but preserve the request type
            // BCU1/BCU2 behavior: Read/Write request stays pending with error indication
            let new_status = if read { ComObjectStatus::ReadRequestError } else { ComObjectStatus::WriteRequestError };
            self.state.comm_objects().borrow_mut().set_status(logical, new_status);

            debug!("AL comm object {} not enabled for communication (flags=0x{:02x})", asap, cot_info.flags.to_byte());
            return true;
        }

        if !cot_info.flags.transmission_enable() {
            // Transmission disabled - set error status but preserve the request type
            let new_status = if read { ComObjectStatus::ReadRequestError } else { ComObjectStatus::WriteRequestError };
            self.state.comm_objects().borrow_mut().set_status(logical, new_status);

            debug!("AL comm object {} transmission not enabled", asap);

            return true;
        }

        self.state.comm_objects().borrow_mut().set_status(logical, ComObjectStatus::Busy);

        // We only send to the first TSAP per spec.
        // Extract TSAP before entering the block to avoid holding the RefCell
        // borrow across the buffer allocation and transport layer awaits below.
        let sending_tsap = self.state.ast().borrow().sending_tsap(asap);

        if let Some(tsap) = sending_tsap {
            trace!("AL found sending TSAP {} for ASAP {}", tsap, asap);

            // The outbound message length depends on the APCI service and,
            // for writes, on whether the object's DPT fits in the short
            // encoding (value packed into the second APCI byte) or needs
            // full APDU bytes. Size helpers live in
            // `apdu::group_value::GroupValue{Read,Write}Request`.
            let (object_size, is_short) = cot_info.object_type.size_in_bytes();

            // The size comes from the downloaded CO table, which is not
            // trusted. A full write sized from it must carry exactly the
            // octets the object stores: more would index past the frame,
            // fewer would send what the reused buffer last held. Drop the
            // send as the read response does.
            if !read && !is_short {
                let stored = self.state.comm_objects().borrow().value(logical).map(<[u8]>::len);
                if stored != Some(object_size) {
                    warn!("AL ASAP {} size mismatch: COT {} vs storage {:?}", asap, object_size, stored);
                    self.state.comm_objects().borrow_mut().set_status(logical, ComObjectStatus::WriteRequestError);

                    return true;
                }
            }

            let msg_len = if read {
                GroupValueReadRequest::MSG_LEN
            } else if is_short {
                GroupValueWriteRequest::SHORT_MSG_LEN
            } else {
                GroupValueWriteRequest::full_msg_len(object_size)
            };

            debug!(
                "AL preparing {} ASAP {} TSAP {} size {} msg_len {}",
                if read { "GroupValueRead" } else { "GroupValueWrite" },
                asap,
                tsap,
                object_size,
                msg_len,
            );

            // Spontaneous group sends use the originating GO's configured
            // security flags as `par_auth`/`par_conf`. Resolve the policy
            // before sizing so secure messages reserve their envelope.
            let send_security = self.state.required_security_for_asap(asap);

            // Bounds-check against the current wire APDU ceiling. A CO
            // configured with a size that exceeds `max_apdu_length()`
            // (common on USB stacks that report a reduced ceiling)
            // can't be transmitted; drop with an error status and warn.
            // Group services have no wire-level return code, so the
            // rejection surfaces through the CO status only.
            let secure_envelope = matches!(send_security, RequiredSecurity::Auth | RequiredSecurity::AuthConf);

            let max_msg_len = max_outgoing_msg_len(self.state.max_apdu_length(), secure_envelope);
            if msg_len > max_msg_len {
                warn!(
                    "AL GroupValue {} for ASAP {} would exceed APDU ceiling ({} > {})",
                    if read { "Read" } else { "Write" },
                    asap,
                    msg_len,
                    max_msg_len,
                );
                let new_status =
                    if read { ComObjectStatus::ReadRequestError } else { ComObjectStatus::WriteRequestError };
                self.state.comm_objects().borrow_mut().set_status(logical, new_status);
                return true;
            }

            // Without a buffer the request fails like any other send
            // error. Leaving the object `Busy` would block it for good,
            // and keeping the flag would retry it on every wake-up while
            // the pool is exhausted.
            let Some(msg_buf) = self.buffer_manager().try_alloc_with_size(msg_len) else {
                warn!("AL no buffer for GroupValue {} of ASAP {}", if read { "Read" } else { "Write" }, asap);
                let new_status =
                    if read { ComObjectStatus::ReadRequestError } else { ComObjectStatus::WriteRequestError };
                self.state.comm_objects().borrow_mut().set_status(logical, new_status);
                return true;
            };

            let builder = MessageBuilder::new_request(
                msg_buf,
                ServiceType::T_GroupData_Req,
                cot_info.flags.priority(),
                DestinationAddress::ConnectionNr(tsap),
            )
            .with_required_security(send_security);

            let msg = if read {
                builder.with_application(ApciCode::GroupValueRead).build()
            } else if is_short {
                // Short write: first byte of the CO value carries bits 5..0
                // in the second APCI byte. Multi-byte values never take
                // this branch because `size_in_bytes()` returns `(_, false)`
                // for them.
                let value_byte =
                    self.state.comm_objects().borrow().value(logical).and_then(|v| v.first().copied()).unwrap_or(0);
                builder
                    .with_application(ApciCode::GroupValueWrite)
                    .with_data(|buf| GroupValueWriteRequest::write_short(buf, value_byte))
            } else {
                // Full write: copy the CO value into the APDU area.
                let co = self.state.comm_objects().borrow();
                let value = co.value(logical).expect("ASAP status was validated at function entry");
                builder
                    .with_application(ApciCode::GroupValueWrite)
                    .with_data(|buf| GroupValueWriteRequest::write_full(buf, value))
            };

            // Store pending state so the TL confirmation (arriving later on
            // conf_rx) can update the CO status.
            let sent_at = embassy_time::Instant::now();
            self.lctx.group_data.pending_group_send.set(Some(PendingGroupSend { logical, read, sent_at }));

            // A write also updates this device's other objects on the
            // group address; a read asks only the other devices.
            if !read {
                self.indicate_to_siblings(asap, ApciCode::GroupValueWrite, &msg);
            }

            // Send fire-and-forget to TL — confirmation handled in handle_tl_confirmation
            debug!("AL -> TL: GroupValue {} ASAP {} TSAP {}", if read { "Read" } else { "Write" }, asap, tsap);
            self.lctx.push_outbox(msg.into_inner());
        } else {
            // No sending TSAP found - error
            let new_status = if read { ComObjectStatus::ReadRequestError } else { ComObjectStatus::WriteRequestError };
            self.state.comm_objects().borrow_mut().set_status(logical, new_status);

            error!("AL no sending TSAP or transmission flag not set for ASAP {} - Flags: {:?}", asap, cot_info.flags);
        }

        true
    }

    // ========================================================================
    // TL Confirmation
    // ========================================================================

    /// Handle TL confirmation for a pending group send.
    ///
    /// Only a `T_GroupData_Con` can complete a group send; the
    /// confirmation of a response this device sent must not settle it.
    /// Once settled, the application layer is woken to send the next
    /// flagged object.
    ///
    /// Returns `true` if a pending group send was found and processed,
    /// `false` if no group send was pending (confirmation is for something else).
    pub fn handle_tl_confirmation(&self, conf: &KnxMessageBuffer<Buffer<'static>>) -> bool {
        if conf.service_type() != ServiceType::T_GroupData_Con {
            return false;
        }
        let Some(pending) = self.lctx.group_data.pending_group_send.take() else {
            return false;
        };

        debug!("AL TL confirmation for CO {}: {:?}", pending.logical, conf.service_type());

        if conf.ctrl_field().c() == Confirm::NoError {
            if pending.read {
                self.state.comm_objects().borrow_mut().set_status(pending.logical, ComObjectStatus::ReadRequest);
            } else {
                self.state.comm_objects().borrow_mut().set_status(pending.logical, ComObjectStatus::IdleOk);
            }
        } else {
            let new_status =
                if pending.read { ComObjectStatus::ReadRequestError } else { ComObjectStatus::WriteRequestError };
            self.state.comm_objects().borrow_mut().set_status(pending.logical, new_status);
        }

        // Send the next flagged object from the wake-up dispatch rather
        // than from here: a confirmation can arrive outside the Secure
        // Application Layer's outbox window, and a send pushed from here
        // would then skip its encryption.
        self.lctx.wake_application();

        true
    }

    /// Give up on a group send whose confirmation is overdue.
    ///
    /// See [`PENDING_GROUP_SEND_TIMEOUT`]. The object gets the error
    /// status a negative confirmation would give it.
    fn expire_pending_send(&self, now: embassy_time::Instant) {
        let Some(pending) = self.lctx.group_data.pending_group_send.get() else {
            return;
        };
        if now < pending.sent_at + PENDING_GROUP_SEND_TIMEOUT {
            return;
        }
        warn!("AL no confirmation for the group send of CO {}; marking it failed", pending.logical);
        self.lctx.group_data.pending_group_send.set(None);
        let new_status =
            if pending.read { ComObjectStatus::ReadRequestError } else { ComObjectStatus::WriteRequestError };
        self.state.comm_objects().borrow_mut().set_status(pending.logical, new_status);
        self.lctx.wake_application();
    }

    // ========================================================================
    // Read-On-Init
    // ========================================================================

    /// Returns the next deadline of the read-on-init cycle or of the
    /// pending send's confirmation timeout, whichever comes first.
    pub fn next_deadline(&self) -> Option<embassy_time::Instant> {
        let send_timeout =
            self.lctx.group_data.pending_group_send.get().map(|pending| pending.sent_at + PENDING_GROUP_SEND_TIMEOUT);
        let read_on_init = self.read_on_init_deadline();
        match (send_timeout, read_on_init) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Returns the next deadline for the read-on-init cycle, if active.
    fn read_on_init_deadline(&self) -> Option<embassy_time::Instant> {
        match self.lctx.group_data.read_on_init.get() {
            ReadOnInitState::Scanning(_) => {
                Some(self.lctx.group_data.read_on_init_due.get().unwrap_or_else(embassy_time::Instant::now))
            }
            // The first poll after a reset decides whether the reset has a
            // scan; the router polls right after init in any case.
            ReadOnInitState::Idle => Some(embassy_time::Instant::now()),
            ReadOnInitState::Done => None,
        }
    }

    /// Poll the read-on-init state machine.
    ///
    /// Manages transitions between ROI states and processes one ROI step
    /// per call when scanning.
    pub fn poll(&self) {
        self.expire_pending_send(embassy_time::Instant::now());

        // The scan belongs to the device reset: the Resources specification
        // (03/05/01 §4.18.6.2.4.1.3) issues the reads "after reset of the
        // application", and the same document calls the device reset just
        // "a reset" (§4.24.2.3.3 Figure 65 note d), apart from the Restart
        // event of the run state machine. The first poll after a reset
        // therefore decides: an application running on a usable
        // configuration is scanned, anything else has no scan this time.
        // Neither a later application start nor a table that is loaded
        // later starts one; a download ends with a device restart, which
        // does. `read_on_init_step` skips any object that has a value by
        // the time the scan reaches it.
        if self.lctx.group_data.read_on_init.get() == ReadOnInitState::Idle {
            if D::application_status(self.state).is_operational() {
                info!("AL read-on-init: starting cycle after the device reset");
                self.lctx.group_data.read_on_init.set(ReadOnInitState::Scanning(D::FIRST_ASAP));
                self.lctx.group_data.read_on_init_due.set(None);
            } else {
                debug!("AL read-on-init: no usable application after the device reset; no scan");
                self.lctx.group_data.read_on_init.set(ReadOnInitState::Done);
            }
        }

        // Step the scan only when its own time has come. Another layer's
        // timer also ends in this poll, and stepping then would send the
        // reads faster than one every `READ_ON_INIT_INTERVAL`.
        let now = embassy_time::Instant::now();
        let scanning = matches!(self.lctx.group_data.read_on_init.get(), ReadOnInitState::Scanning(_));
        if scanning && self.lctx.group_data.read_on_init_due.get().is_none_or(|due| now >= due) {
            self.read_on_init_step();
            self.lctx.group_data.read_on_init_due.set(Some(now + READ_ON_INIT_INTERVAL));
        }

        // Publish `LifecycleEvent::ReadOnInitComplete` once per device
        // reset, when the scan lands on `Done`: it ran to completion, or
        // preconditions weren't met (e.g. factory-reset state with no
        // app loaded).
        //
        // The conformance IPC harness subscribes to this from the
        // DUT side; user code rarely needs to.
        let state = self.lctx.group_data.read_on_init.get();
        let settled = state == ReadOnInitState::Done;
        if settled && !self.lctx.group_data.roi_settled_fired.get() {
            self.lctx.group_data.roi_settled_fired.set(true);
            self.lctx.lifecycle_channel.publish_immediate(LifecycleEvent::ReadOnInitComplete);
        }
    }

    /// Process one step of the read-on-init cycle.
    ///
    /// Scans forward from the current cursor position to find the next
    /// communication object eligible for a read-on-init request and sends
    /// a `A_GroupValue_Read.req` for it. One object is processed per call
    /// to avoid blocking normal traffic.
    ///
    /// An object is eligible when ALL of these hold:
    /// 1. Its COT entry has the ROI flag set
    /// 2. Its runtime status is `Uninitialized` (value not yet valid)
    /// 3. It has at least one association in the AST (is linked)
    ///
    /// Objects that are not eligible (no ROI flag, already have a value,
    /// or not linked) are left untouched — they keep their current status.
    /// In particular, non-ROI objects stay `Uninitialized` until they
    /// actually receive a value via a write or response from the bus.
    fn read_on_init_step(&self) {
        let ReadOnInitState::Scanning(start) = self.lctx.group_data.read_on_init.get() else {
            return;
        };

        // Cancel if the application or its tables are no longer operational.
        // The scan is over for this reset: completing the load does not
        // resume it, only the next device reset scans again.
        if !D::application_status(self.state).is_operational() {
            debug!("AL read-on-init: cancelled (application configuration not operational)");
            self.lctx.group_data.read_on_init.set(ReadOnInitState::Done);
            return;
        }

        let entry_count = self.state.cot().borrow().entry_count();
        let mut cursor = start;

        // The COT is wire-indexed. Which ASAPs the stored count covers is
        // a table-format detail (RealizationType 7 serves 1..=count, System 7
        // serves 0..count), so scan the widest range either format can
        // answer and let `object()` reject what it doesn't hold.
        while cursor <= entry_count {
            let asap = cursor;
            cursor += 1;

            let Some(cot_info) = self.state.cot().borrow().object(asap) else {
                continue;
            };

            // 1. The table realization must support read-on-init and the
            // object's RT7 flag must be set.
            if !self.state.cot().borrow().read_on_init(asap) {
                continue;
            }

            // ComObjects below are keyed by the logical DSL index.
            let Some(logical) = asap.checked_sub(D::FIRST_ASAP) else {
                continue;
            };

            // 2. Object must still be uninitialized (value not yet valid).
            // An out-of-range ASAP (None) is skipped via the same branch.
            if self.state.comm_objects().borrow().status(logical) != Some(ComObjectStatus::Uninitialized) {
                debug!("AL read-on-init: ASAP {} skipped (value already valid)", asap);
                continue;
            }

            // 3. Object must be linked (has an association)
            if self.state.ast().borrow().sending_tsap(asap).is_none() {
                debug!("AL read-on-init: ASAP {} skipped (not linked)", asap);
                continue;
            }

            // ROI without Response Update Enable is a dead configuration:
            // the read goes out but `handle_write_or_response` drops the
            // answer, so this scan can never initialize the object. We
            // still send the read — the ROI flag is normative and the
            // traffic is what the downloaded table asked for — but the
            // combination is almost certainly an ETS-side mistake.
            if !cot_info.flags.update_enable() {
                warn!(
                    "AL read-on-init: ASAP {} has ROI set but Response Update Enable clear; \
                     the response will be discarded",
                    asap
                );
            }

            // Found an eligible object — send GroupValueRead.req.
            // The CO status update (ReadRequest or error) happens
            // asynchronously when the TL confirmation arrives on conf_rx.
            // While another send is in flight the read stays queued and
            // goes out with the next flagged object.
            info!("AL read-on-init: sending GroupValueRead for ASAP {}", asap);
            self.state.comm_objects().borrow_mut().set_status(logical, ComObjectStatus::ReadQueued);
            self.send_group_value_request(logical, true);

            // Save cursor for next call and return (one object per step)
            self.lctx.group_data.read_on_init.set(ReadOnInitState::Scanning(cursor));
            return;
        }

        // All objects scanned — cycle complete. The conformance "ROI
        // settled" signal is fired from `poll()` after the state
        // machine lands on `Done`, so `drain_roi_and_announce` on the
        // runner side can transition without hitting its safety-net
        // timer. The signal is also fired from `poll()` when ROI
        // preconditions can't be met on this startup.
        info!("AL read-on-init: cycle complete ({} objects scanned)", entry_count);
        self.lctx.group_data.read_on_init.set(ReadOnInitState::Done);
    }
}

// ============================================================================
// Capability impl — GroupValueSender
// ============================================================================

impl<D: StackDefinition> GroupDataProvider<'_, D> {
    /// Flag a group request on the object at `logical` and wake the
    /// application layer to send it; see
    /// [`send_next_flagged`](Self::send_next_flagged).
    ///
    /// An object already in transmission keeps its status: the request
    /// it carries is the one on the bus.
    fn flag_request(&self, logical: u16, request: ComObjectStatus) -> bool {
        if !self.state.app().borrow().is_running() {
            return false;
        }
        {
            let mut objects = self.state.comm_objects().borrow_mut();
            if objects.status(logical) != Some(ComObjectStatus::Busy) {
                objects.set_status(logical, request);
            }
        }
        self.lctx.wake_application();
        true
    }
}

impl<D: StackDefinition> GroupValueSender for GroupDataProvider<'_, D> {
    #[inline]
    fn request_group_write(&self, logical: u16) -> bool {
        self.flag_request(logical, ComObjectStatus::WriteRequest)
    }

    #[inline]
    fn request_group_read(&self, logical: u16) -> bool {
        self.flag_request(logical, ComObjectStatus::ReadQueued)
    }
}

impl<D: StackDefinition> GroupValueAddressedSender for GroupDataProvider<'_, D> {
    fn send_group_write_tsap(
        &self,
        tsap: u16,
        priority: Priority,
        encoding: GroupValueEncoding,
        data: &[u8],
        security: RequiredSecurity,
    ) {
        let msg_len = match encoding {
            GroupValueEncoding::Short => GroupValueWriteRequest::SHORT_MSG_LEN,
            GroupValueEncoding::Full => GroupValueWriteRequest::full_msg_len(data.len()),
        };

        // Bounds-check against the device's current APDU ceiling, which a
        // secure telegram shares with its Data Secure envelope. The
        // immediate caller (GO diagnostics direct-write) already caps
        // against `effective_apdu_budget`, but the trait is exposed to
        // any consumer — defend here so a future caller cannot push an
        // over-spec frame onto the bus.
        let secure_envelope = matches!(security, RequiredSecurity::Auth | RequiredSecurity::AuthConf);
        let max_msg_len = max_outgoing_msg_len(self.state.max_apdu_length(), secure_envelope);
        if msg_len > max_msg_len {
            warn!(
                "GroupValueAddressedSender: write to TSAP {} ({} bytes) exceeds APDU ceiling ({})",
                tsap, msg_len, max_msg_len,
            );
            return;
        }

        let Some(msg_buf) = self.buffer_manager().try_alloc_with_size(msg_len) else {
            warn!("GroupValueAddressedSender: no buffer for GroupValue_Write to TSAP {}", tsap);
            return;
        };

        // The stamp tells the Secure Application Layer what to do with the
        // telegram when it leaves the outbox: `Plain` passes, `Auth` and
        // `AuthConf` are wrapped with the group key of `tsap`, or refused
        // when there is none.
        let msg = MessageBuilder::new_request(
            msg_buf,
            ServiceType::T_GroupData_Req,
            priority,
            DestinationAddress::ConnectionNr(tsap),
        )
        .with_required_security(security)
        .with_application(ApciCode::GroupValueWrite)
        .with_data(|buf| match encoding {
            GroupValueEncoding::Short => {
                // Callers guarantee the value fits in 6 bits. An empty
                // slice would leave the APCI bits untouched, which is
                // the same observable behaviour as the previous inline
                // code — no need to special-case it here.
                if let Some(&v) = data.first() {
                    GroupValueWriteRequest::write_short(buf, v);
                }
            }
            GroupValueEncoding::Full => {
                GroupValueWriteRequest::write_full(buf, data);
            }
        });

        self.lctx.push_outbox(msg.into_inner());
    }

    fn send_group_read_tsap(&self, tsap: u16, priority: Priority, security: RequiredSecurity) {
        let Some(msg_buf) = self.buffer_manager().try_alloc_with_size(GroupValueReadRequest::MSG_LEN) else {
            warn!("GroupValueAddressedSender: no buffer for GroupValue_Read to TSAP {}", tsap);
            return;
        };

        // Same stamping as `send_group_write_tsap`.
        let msg = MessageBuilder::new_request(
            msg_buf,
            ServiceType::T_GroupData_Req,
            priority,
            DestinationAddress::ConnectionNr(tsap),
        )
        .with_required_security(security)
        .with_application(ApciCode::GroupValueRead)
        .build();

        self.lctx.push_outbox(msg.into_inner());
    }
}

// ============================================================================
// Helpers
// ============================================================================

/// Get the object size and message offset for a communication object.
///
/// Returns `(size_in_bytes, offset)` where offset is either:
/// - `offsets::MSG_APCI + 1` for objects > 6 bits (data starts after APCI byte)
/// - `offsets::MSG_APDU` for objects <= 6 bits (data fits in APCI low bits)
pub(crate) fn get_object_size_and_offset(cot_info: &ComObjectTableEntry) -> (usize, usize) {
    match cot_info.object_type.size_in_bytes() {
        (s, true) => (s, offsets::MSG_APCI + 1),
        (s, false) => (s, offsets::MSG_APDU),
    }
}

#[cfg(all(test, feature = "tp1"))]
#[path = "group_data_tests.rs"]
mod tests;
