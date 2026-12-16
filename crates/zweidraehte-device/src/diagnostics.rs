//! Diagnostics extension for KNX diagnostic mode and GO diagnostics.
//!
//! Provides two function properties:
//! - PID_OPERATION_MODE (PID 52) on the Application Program Object
//!   (IOT 0x0003) — switches the device between Normal and Diagnostic Mode.
//! - PID_GO_DIAGNOSTICS (PID 66) on the Group Object Table Object
//!   (IOT 0x0009) — diagnostic control of individual group objects.
//!
//! In Diagnostic Mode:
//! - The application has no access to Group Object values or runtime flags
//! - Incoming Group Object updates are filtered by source address
//! - The mode auto-returns to Normal after a configurable timeout
//!
//! # Architecture
//!
//! - [`DiagnosticsView`] — trait for querying diagnostic mode state
//! - [`HasDiagnosticsContext`](crate::HasDiagnosticsContext) — trait for device states that provide diagnostics
//! - [`OperationModeState`] — concrete state implementation
//! - [`DiagnosticsAugment`] — interface object augment for PID 52 and PID 66

use core::cell::Cell;

use embassy_time::Instant;

use crate::layers::application::capabilities::{GroupValueAddressedSender, GroupValueEncoding, GroupValueSender};
use crate::layers::application::group_data::GroupValue;
use crate::objects::comm::{ComObjects, HasCommObjects, HasGoSecurityView};
use crate::objects::interface::{
    FunctionPropertyRequest, FunctionPropertyResult, PropertyBuf, interface_object_augment, pid,
};
use crate::objects::tables::{
    AddressTable, AssociationTable, CommunicationObjectTable, HasAddressTable, HasApplication, HasAssociationTable,
    HasCommunicationObjectTable, HasRunStateMachine,
};
use crate::service::ServiceCtx;
use crate::timing::time_divisor;
use crate::{DiagnosticsView, HasSecurityMode, StackDefinition, StackState};
use zweidraehte_proto::access::AccessPolicy;
use zweidraehte_proto::dpt::{InterfaceObjectType, PDT_Function, PDT_UnsignedChar, PDT_UnsignedInt};
use zweidraehte_proto::messages::apdu::go_diagnostics::{
    GoConfigResponse, GoDiagReturnCode, GoStatusValueResponse, OperationModeResponse,
};
use zweidraehte_proto::messages::apdu::property_ext::PropertyReturnCode;
use zweidraehte_proto::messages::knx::{ApciCode, Priority, RequiredSecurity};
use zweidraehte_proto::security::{GoSecurityFlags, go_diagnostics_accept, go_flags_accept};

// ============================================================================
// State
// ============================================================================

/// Concrete diagnostic mode state.
///
/// Holds the current operation mode, timeout deadline, and source filter.
/// The timeout is tracked using `embassy_time::Instant` — when the
/// deadline passes, the mode auto-returns to Normal.
///
/// Deliberately **not** an `ExtensionState` and never persisted:
/// diagnostic mode is a transient maintenance state that must not
/// survive a restart (a device always powers up in Normal mode), so it
/// lives as a plain field on `SystemBDeviceState` outside the
/// config-mirroring machinery.
pub struct OperationModeState {
    mode: Cell<u8>,
    deadline: Cell<Option<Instant>>,
    source_filter: Cell<Option<u16>>,
}

impl Default for OperationModeState {
    fn default() -> Self {
        Self { mode: Cell::new(MODE_NORMAL), deadline: Cell::new(None), source_filter: Cell::new(None) }
    }
}

/// Operation mode value: Normal (the power-on default).
pub const MODE_NORMAL: u8 = 0x00;

/// Operation mode value: Diagnostic. Auto-returns to [`MODE_NORMAL`]
/// after [`OperationModeState::DIAGNOSTIC_TIMEOUT_SECS`].
pub const MODE_DIAGNOSTIC: u8 = 0x01;

/// `time_left` wire value meaning "no timeout running" (Normal mode).
/// Actual countdowns are clamped to `0..=254` seconds.
pub const TIME_LEFT_NONE: u8 = 0xFF;

impl OperationModeState {
    /// Diagnostic-mode auto-return timeout. The spec mandates ≥ 30 s
    /// and we don't expose a runtime override.
    pub const DIAGNOSTIC_TIMEOUT_SECS: u8 = 30;

    /// Create a new operation mode state in Normal mode.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the operation mode. Returns `true` if the mode was changed.
    ///
    /// When switching to diagnostic mode, sets the timeout deadline.
    /// When switching to normal mode, clears the deadline and source filter.
    pub fn set_mode(&self, mode: u8) {
        self.mode.set(mode);
        if mode == MODE_DIAGNOSTIC {
            // Diagnostic mode: start timeout countdown. In fast-mode
            // conformance runs the wall-clock window shrinks by the same
            // divisor every other protocol timer uses, and
            // `compute_time_left` scales the remainder back up so the wire
            // still reports logical seconds — without this, a 50x run waits
            // 40 ms of a 30 s countdown and the mode never times out
            // (TSS J 6.1.6 / 6.1.11 both read the ticking value).
            let millis = Self::DIAGNOSTIC_TIMEOUT_SECS as u64 * 1000 / time_divisor();
            let deadline = Instant::now() + embassy_time::Duration::from_millis(millis);
            self.deadline.set(Some(deadline));
        } else {
            // Normal mode: clear deadline and source filter.
            self.deadline.set(None);
            self.source_filter.set(None);
        }
    }

    /// Check if the diagnostic timeout has expired and auto-return to normal
    /// if so. Call this before reading the current state.
    fn check_timeout(&self) {
        let timed_out = self.mode.get() == MODE_DIAGNOSTIC
            && self.deadline.get().is_some_and(|deadline| Instant::now() >= deadline);

        if timed_out {
            self.mode.set(MODE_NORMAL);
            self.deadline.set(None);
            self.source_filter.set(None);
        }
    }

    /// Compute the time_left value for the response.
    ///
    /// 03/05/01 §4.4.1.2.1 Figure 13 calls this "the remaining time of
    /// the current Operation Mode", 0..=254 s, with 255 reserved for a
    /// mode that does not time out.
    ///
    /// Rounded **up**. Truncating would answer 29 the instant a 30 s
    /// diagnostic mode is entered — 29.999 s remain, and reporting 29
    /// understates by almost a full second at the one moment the answer
    /// is exactly known. Rounding up also makes the value reach 0 only
    /// when the mode really has expired, and it is what the reference
    /// device does: data security 6.1.6 activates and expects 1Eh, then
    /// reads two seconds later and expects 1Ch.
    fn compute_time_left(&self) -> u8 {
        if self.mode.get() == MODE_NORMAL {
            return TIME_LEFT_NONE;
        }
        match self.deadline.get() {
            Some(deadline) => {
                let now = Instant::now();
                if now >= deadline {
                    0
                } else {
                    // Scale the wall-clock remainder back to logical seconds
                    // (the deadline was divided by the same factor).
                    let remaining = ((deadline - now).as_millis() * time_divisor()).div_ceil(1000);
                    // Clamp below TIME_LEFT_NONE, which is reserved for
                    // "no timeout".
                    remaining.min((TIME_LEFT_NONE - 1) as u64) as u8
                }
            }
            None => TIME_LEFT_NONE,
        }
    }
}

impl DiagnosticsView for OperationModeState {
    fn is_diagnostic_mode(&self) -> bool {
        self.check_timeout();
        self.mode.get() == MODE_DIAGNOSTIC
    }

    fn operation_mode(&self) -> u8 {
        self.check_timeout();
        self.mode.get()
    }

    fn time_left(&self) -> u8 {
        self.check_timeout();
        self.compute_time_left()
    }

    fn diagnostic_source_filter(&self) -> Option<u16> {
        if self.is_diagnostic_mode() { self.source_filter.get() } else { None }
    }

    fn set_diagnostic_source_filter(&self, ia: Option<u16>) {
        self.source_filter.set(ia);
    }
}

// ============================================================================
// Augment
// ============================================================================

/// Interface object augment for diagnostics: PID_OPERATION_MODE (PID 52)
/// on the Application Program Object and PID_GO_DIAGNOSTICS (PID 66) on
/// the Group Object Table Object.
///
/// This augment does NOT add additional objects — it extends existing
/// objects with function properties for diagnostic mode and GO control.
///
/// Telegram emission is done through the shared [`ServiceCtx`]
/// (outbox + buffer manager accessors) or, for the `transmit`
/// diagnostic that maps onto a normal CO send, through the
/// [`GroupValueSender`](crate::layers::application::capabilities::GroupValueSender) capability. The augment itself holds only
/// its own operation-mode state.
// Both PIDs use PDT_FUNCTION and dispatch via FunctionPropertyCommand /
// FunctionPropertyStateRead. The macro generates the descriptor table,
// `property_descriptor`, `property_description_read`, and the
// per-target object-type guards; the hand-written closures below carry
// the imperative service-frame parsing logic.
//
// The `where_bounds(...)` argument adds the bounds on `D::State` that
// the function-property handlers need (state lookups for application,
// communication objects, tables). Nothing here names KNX Data Secure:
// the per-object security flags come from `HasGoSecurityView`, which
// every device state provides (empty without Data Secure), and a secure
// telegram is a stamped one that the Secure Application Layer wraps.
#[interface_object_augment(
    target_objects = [
        InterfaceObjectType::ApplicationProgram,
        InterfaceObjectType::GroupObjectTable,
    ],
    where_bounds(
        D::State: StackState
            + HasApplication
            + HasCommunicationObjectTable
            + HasCommObjects
            + HasAddressTable
            + HasAssociationTable,
    ),
)]
pub struct DiagnosticsAugment<'a> {
    state: &'a OperationModeState,

    // PID_OPERATION_MODE (52) on the ApplicationProgram object: Access
    // Policy 3FF/00C (AN193 v04 §2.2.4.6), access level 3/3 (03/05/01
    // §4.4.1). With Security Mode off anyone may use it; with it on, only
    // the Tool with A+C. 03/05/01 §4.4.1 states 15F/00C, which would refuse
    // an unlisted command while Security Mode is off — but TSS J 6.1.6
    // activates Diagnostic Mode with exactly that plain command and expects
    // it to succeed, so the certification test settles it for AN193.
    #[io(
        pid = pid::application::OPERATION_MODE,
        pdt = PDT_Function,
        access = RW,
        policy = AccessPolicy::new(0x3FF, 0x00C),
        rl = Controller, wl = Controller,
        intercepts,
        target = InterfaceObjectType::ApplicationProgram,
        function_command = |this: &Self, ctx: &ServiceCtx<'_, _>, req: &FunctionPropertyRequest<'_>| -> FunctionPropertyResult {
            this.handle_command(ctx.state, req)
        },
        function_state_read = |this: &Self, ctx: &ServiceCtx<'_, _>, req: &FunctionPropertyRequest<'_>| -> FunctionPropertyResult {
            this.handle_state_read(ctx.state, req)
        },
    )]
    _operation_mode_io: (),

    // PID_GO_DIAGNOSTICS (66) on the GroupObjectTable object.
    // Access policy `3FF/0CC` per AN193 v04 §"Object Type 9" — the
    // standard `READ_OPEN_WRITE_TOOL` baseline (read open, write
    // restricted to Tool in Security Mode). Note this is *more*
    // permissive than PID_OPERATION_MODE: roles may still trigger GO
    // diagnostics with A or A+C in Security Mode. 03/05/01 §4.8.1 leaves
    // the policy to the implementation but floors it per group object;
    // see `security_floor`. Access level 3/3 per the same clause.
    #[io(
        pid = pid::group_object::GO_DIAGNOSTICS,
        pdt = PDT_Function,
        access = RW,
        policy = AccessPolicy::READ_OPEN_WRITE_TOOL,
        rl = Controller, wl = Controller,
        intercepts,
        target = InterfaceObjectType::GroupObjectTable,
        function_command = |this: &Self, ctx: &ServiceCtx<'_, _>, req: &FunctionPropertyRequest<'_>| -> FunctionPropertyResult {
            this.handle_go_diag_command(ctx, req)
        },
        function_state_read = |this: &Self, ctx: &ServiceCtx<'_, _>, req: &FunctionPropertyRequest<'_>| -> FunctionPropertyResult {
            this.handle_go_diag_state_read(ctx, req)
        },
    )]
    _go_diagnostics_io: (),
}

// ============================================================================
// GO Diagnostics Response Helpers
// ============================================================================

/// Build a `PropertyBuf` carrying the three-byte `PID_OPERATION_MODE`
/// response body (`[service_id, mode, time_left]`). Works for both the
/// success ([`GoDiagReturnCode::Config`]) and negative
/// ([`GoDiagReturnCode::OperationModeError`]) paths, which share the same
/// data layout.
fn operation_mode_buf<const N: usize>(service_id: u8, mode: u8, time_left: u8) -> PropertyBuf<N> {
    let mut scratch = [0u8; OperationModeResponse::LEN];
    PropertyBuf::new(OperationModeResponse { service_id, operation_mode: mode, time_left }.write(&mut scratch))
}

/// Build the negative `PID_OPERATION_MODE` response shared by all
/// validation-failure paths: [`GoDiagReturnCode::OperationModeError`]
/// (`0xA0` — the success code `0x20` with the error bit set) with the
/// unchanged current mode echoed. The conformance 6.1.x expectations pin
/// both the code and the echoed values.
fn operation_mode_reject(service_id: u8, current_mode: u8, current_time_left: u8) -> FunctionPropertyResult {
    FunctionPropertyResult {
        return_code: GoDiagReturnCode::OperationModeError.into(),
        data: operation_mode_buf(service_id, current_mode, current_time_left),
    }
}

/// Parse and validate the two-octet `PID_GO_DIAGNOSTICS` service header
/// shared by the Command and StateRead paths.
///
/// Both directions are framed as `[reserved, service_id, ...]` — byte 0 is
/// reserved and must be `0x00`, byte 1 selects the sub-service. (The
/// service ID is a whole octet, not a bitfield packed into the reserved
/// byte: the reference frame `00 05 00 07 AA` decodes as reserved `0x00`,
/// service ID `0x05`.)
///
/// Returns the service ID, or the ready-made rejection to hand straight
/// back to the caller.
fn parse_go_diag_header(service_data: &[u8]) -> Result<u8, FunctionPropertyResult> {
    let reject = || Err(FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[]));

    let (&reserved, &service_id) = match service_data {
        [reserved, service_id, ..] => (reserved, service_id),
        _ => return reject(),
    };
    if reserved != 0x00 {
        return reject();
    }
    Ok(service_id)
}

/// Build a GO diagnostics success response (return code 0x21 —
/// `E_GD_GO_STATUS_VALUE`) with the standard `[service_id, go_idx,
/// status, value...]` envelope, serialised by
/// [`GoStatusValueResponse`].
/// The wire GO index of a request addressing one group object:
/// `[reserved, service_id, GO_idx_hi, GO_idx_lo, ...]`. A request too short
/// to carry it is left to the service handler's length checks.
fn go_index(service_data: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*service_data.get(2)?, *service_data.get(3)?]))
}

/// Refuse a GO Diagnostics request made at less security than the group
/// object it reaches requires: GO Diagnostics "shall not have lower
/// security access conditions to a GO than the access through the group
/// services" (03/05/01 §4.8.1). Without this a plain request, admitted by
/// the property's own policy while Security Mode is off, could set, send
/// or read an object that the group services admit only with A+C. The
/// standard Return Code for a refused access applies; §4.8.1 defines none
/// of its own for this.
fn security_floor(
    required: Option<GoSecurityFlags>,
    req: &FunctionPropertyRequest<'_>,
    service_id: u8,
) -> Option<FunctionPropertyResult> {
    if go_diagnostics_accept(required, req.ctx.security) {
        return None;
    }
    debug!("GO diag: service {:#04X} refused below the required security {:?}", service_id, required);
    Some(FunctionPropertyResult::with_code(PropertyReturnCode::AccessDenied, &[service_id]))
}

fn go_diag_success(service_id: u8, go_idx: u16, status: u8, value: &[u8]) -> FunctionPropertyResult {
    // 4-byte header + up to 60 value bytes fits comfortably inside
    // `PropertyBuf`. Values longer than this are truncated per the
    // GoStatusValueResponse contract — consistent with the prior
    // implementation's `.min(60)`.
    let mut resp = [0u8; 64];
    let out = GoStatusValueResponse { service_id, go_idx, status, value }.write(&mut resp);
    FunctionPropertyResult::go_diag(GoDiagReturnCode::GoStatusValue, out)
}

impl<'a> DiagnosticsAugment<'a> {
    pub fn new(state: &'a OperationModeState) -> Self {
        Self { state }
    }

    // ================================================================
    // FunctionProperty handlers
    // ================================================================

    /// Handle FunctionPropertyExtCommand for PID_OPERATION_MODE.
    ///
    /// WriteServiceID 0x00: Write the Operation Mode.
    /// Service data: [reserved, service_id, operation_mode]
    fn handle_command<S: StackState + HasApplication>(
        &self,
        stack_state: &S,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult {
        // Response format: [return_code, service_id, operation_mode, time_left]
        // On error: [E_OM_ERROR, service_id_echo, current_mode, current_time_left]

        let current_mode = self.state.operation_mode();
        let current_time_left = self.state.time_left();
        let reject = |service_id| operation_mode_reject(service_id, current_mode, current_time_left);

        // Validate data length: exactly 3 bytes (reserved + service_id + mode).
        if req.service_data.len() != 3 {
            let svc_id = if req.service_data.len() >= 2 { req.service_data[1] } else { 0x00 };
            return reject(svc_id);
        }

        let reserved = req.service_data[0];
        let service_id = req.service_data[1];
        let requested_mode = req.service_data[2];

        // Validate reserved octet and service ID, the requested mode
        // value, and that the application is running — any failure
        // echoes the unchanged current mode.
        if reserved != 0x00 || service_id != 0x00 || requested_mode > MODE_DIAGNOSTIC {
            return reject(service_id);
        }
        if !stack_state.app().borrow().is_running() {
            return reject(service_id);
        }

        // Set the requested operation mode.
        self.state.set_mode(requested_mode);

        let new_mode = self.state.operation_mode();
        let new_time_left = self.state.time_left();

        FunctionPropertyResult {
            return_code: GoDiagReturnCode::Config.into(),
            data: operation_mode_buf(service_id, new_mode, new_time_left),
        }
    }

    /// Handle FunctionPropertyExtStateRead for PID_OPERATION_MODE.
    ///
    /// ReadServiceID 0x00: Read the Operation Mode.
    /// Service data: [reserved, service_id]
    fn handle_state_read<S: StackState + HasApplication>(
        &self,
        _stack_state: &S,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult {
        let current_mode = self.state.operation_mode();
        let current_time_left = self.state.time_left();
        let reject = |service_id| operation_mode_reject(service_id, current_mode, current_time_left);

        // Validate data length: exactly 2 bytes (reserved + service_id).
        if req.service_data.len() != 2 {
            let svc_id = if !req.service_data.is_empty() { req.service_data[0] } else { 0x00 };
            return reject(svc_id);
        }

        let reserved = req.service_data[0];
        let service_id = req.service_data[1];

        if reserved != 0x00 || service_id != 0x00 {
            return reject(service_id);
        }

        // State reads always succeed — even when the app is halted.
        // Per spec §4.4.1 and conformance test 6.1.11: reads return the
        // current state regardless of the Run State Machine.
        FunctionPropertyResult {
            return_code: GoDiagReturnCode::Config.into(),
            data: operation_mode_buf(service_id, current_mode, current_time_left),
        }
    }

    // ================================================================
    // PID_GO_DIAGNOSTICS handlers
    // ================================================================

    /// Handle FunctionPropertyExtCommand for PID_GO_DIAGNOSTICS.
    fn handle_go_diag_command<D: StackDefinition>(
        &self,
        ctx: &ServiceCtx<'_, D>,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult
    where
        D::State: StackState + HasCommunicationObjectTable + HasCommObjects + HasAddressTable + HasAssociationTable,
    {
        let service_id = match parse_go_diag_header(req.service_data) {
            Ok(id) => id,
            Err(rejection) => return rejection,
        };

        // The commands that reach a group object carry its security flags.
        // The direct GroupValue_Write/_Read (01h, 03h) address a group
        // address, not an object, and are sent at whatever security the
        // request names: TSS J 6.2.7 requests authenticated and A+C
        // telegrams through a plain command and expects them sent.
        let required = match service_id {
            0x00 | 0x02 => go_index(req.service_data).and_then(|go_idx| ctx.state.go_security_flags(go_idx)),
            _ => None,
        };
        if let Some(denied) = security_floor(required, req, service_id) {
            return denied;
        }

        match service_id {
            0x00 => self.handle_go_diag_write_local(ctx, req),
            0x01 => self.handle_go_diag_direct_write(ctx, req),
            0x02 => self.handle_go_diag_transmit(ctx, req),
            0x03 => self.handle_go_diag_direct_read(ctx, req),
            0x04 => self.handle_go_diag_set_filter(req),
            _ => {
                // Invalid WriteServiceID → F2 (E_COMMAND_INVALID).
                FunctionPropertyResult::with_code(PropertyReturnCode::CommandInvalid, &[service_id])
            }
        }
    }

    /// Handle FunctionPropertyExtStateRead for PID_GO_DIAGNOSTICS.
    fn handle_go_diag_state_read<D: StackDefinition>(
        &self,
        ctx: &ServiceCtx<'_, D>,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult
    where
        D::State: StackState + HasCommunicationObjectTable + HasCommObjects + HasAddressTable + HasAssociationTable,
    {
        let service_id = match parse_go_diag_header(req.service_data) {
            Ok(id) => id,
            Err(rejection) => return rejection,
        };

        // Reading a value reaches the object; reading its configuration
        // does not, and reports the flags the floor would apply.
        let required = match service_id {
            0x01 => go_index(req.service_data).and_then(|go_idx| ctx.state.go_security_flags(go_idx)),
            _ => None,
        };
        if let Some(denied) = security_floor(required, req, service_id) {
            return denied;
        }

        match service_id {
            0x00 => self.handle_go_diag_read_config(ctx.state, req),
            0x01 => self.handle_go_diag_read_value(ctx.state, D::FIRST_ASAP, req),
            _ => {
                // Invalid ReadServiceID → F2 (E_COMMAND_INVALID).
                FunctionPropertyResult::with_code(PropertyReturnCode::CommandInvalid, &[service_id])
            }
        }
    }

    // ================================================================
    // WriteServiceID 0x00: Set Local GO Value
    // ================================================================

    /// Set a group object's value locally without bus transmission.
    ///
    /// Request: [reserved, 0x00, GO_idx_hi, GO_idx_lo, value...]
    /// Success: rc=0x21, [service_id, GO_idx_hi, GO_idx_lo, status, value...]
    ///
    /// 03/05/01 §4.8.1.3.2 handles the command "as an accepted
    /// A_GroupValue_Write-PDU for the GO", subject to its configuration
    /// flags: the object updates as it would from the bus, with the update
    /// flag, the application's write hook and the update event. NOTE 36
    /// confines it to the one object; other objects on the same group
    /// addresses keep their values.
    fn handle_go_diag_write_local<D: StackDefinition>(
        &self,
        ctx: &ServiceCtx<'_, D>,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult
    where
        D::State: StackState + HasCommunicationObjectTable + HasCommObjects,
    {
        let data = req.service_data;
        // Spec §4.8.1.3.2 splits the short-request cases:
        //   - `data.len() < 4` (no full GO index) — malformed; no
        //     specific RC is enumerated in Table 36, so fall through
        //     to the catchall `FF E_ERROR`.
        //   - `data.len() == 4` (GO index present but no value) —
        //     Table 36 explicitly calls this out as `A3 E_GD_GO_SIZE_-
        //     MISMATCH` ("the field Data is missing").
        if data.len() < 4 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[]);
        }
        if data.len() < 5 {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoSizeMismatch, &[0x00]);
        }

        let go_idx = u16::from_be_bytes([data[2], data[3]]);
        let value_data = &data[4..];

        let Some(entry) = ctx.state.cot().borrow().object(go_idx) else {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoVoid, &[0x00]);
        };

        // Check C (communication enable) and W (write enable) flags.
        if !entry.flags.communication_enable() || !entry.flags.write_enable() {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::ConfigFlags, &[0x00]);
        }

        // Validate data size matches GO type.
        let (expected_size, _short) = entry.object_type.size_in_bytes();
        if value_data.len() != expected_size {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoSizeMismatch, &[0x00]);
        }

        // The COT entry existing does not guarantee the comm-object
        // container covers this index (both tables are downloaded
        // independently), so a store that finds no storage of the
        // object's size names a void GO.
        if !ctx.group_value_sender().store_value(go_idx, ApciCode::GroupValueWrite, value_data) {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoVoid, &[0x00]);
        }

        go_status_value(ctx.state, D::FIRST_ASAP, 0x00, go_idx)
    }

    // ================================================================
    // WriteServiceID 0x01: Direct GroupValue_Write
    // ================================================================

    /// Send a GroupValue_Write to a specific group address with given data.
    ///
    /// Request: [reserved, 0x01, flags, GA_hi, GA_lo, value...]
    /// Success: rc=0x00, [service_id]
    ///
    /// 03/05/01 §4.8.1.3.3: the telegram goes on the bus at the requested
    /// security, and its `A_GroupValue_Write.ind` also reaches this
    /// device's own objects on the group address (NOTE 37), as a frame
    /// from the bus would. The return code does not depend on either.
    fn handle_go_diag_direct_write<D: StackDefinition>(
        &self,
        ctx: &ServiceCtx<'_, D>,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult
    where
        D::State: StackState + HasCommunicationObjectTable + HasCommObjects + HasAddressTable,
    {
        let data = req.service_data;
        // Need at least: reserved(1) + serviceID(1) + flags(1) + GA(2) + value(1).
        // Spec §4.8.1.3.3 Table 37 allows only `F8 E_DATA_VOID` and
        // `FF E_ERROR` as negative RCs — a malformed request that's
        // shorter than the fixed header isn't specifically enumerated,
        // so fall through to `FF` per §4.8.1.1.7.
        if data.len() < 6 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[]);
        }

        let flags = data[2];
        // Reserved bits 2-6 of the flags octet must be zero (bits 0-1
        // select security and are validated below; bit 7 passes through).
        const FLAGS_RESERVED_MASK: u8 = 0x7C;
        if flags & FLAGS_RESERVED_MASK != 0 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[0x01]);
        }

        let Some((requested, security)) = requested_security(flags) else {
            return FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[0x01]);
        };

        // Validate that the GA exists in the device's address table.
        let ga = zweidraehte_proto::address::GroupAddress([data[3], data[4]]);
        let Some(tsap) = ctx.state.adt().borrow().tsap(ga) else {
            return FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[0x01]);
        };

        // Security needs a group key for the GA (Table 37). A device
        // without KNX Data Secure has none, and would otherwise send the
        // stamped telegram plain.
        if !requested.is_plain() && !ctx.state.has_group_key(tsap) {
            return FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[0x01]);
        }

        let value = &data[5..];

        // Bounds-check the forwarded value against the effective APDU
        // budget before we try to emit. Per spec 03/05/01 §4.8.1.3.3
        // Table 37 + NOTE 39, data-size mismatch has no dedicated
        // return code — `FFh E_ERROR` is the catchall when no other RC
        // applies. A `Full`-encoded `GroupValue_Write` places `value`
        // at offset `MSG_APDU`, so the largest permissible length is
        // `budget - MSG_APDU`.
        let budget = ctx.effective_apdu_budget();
        let max_value_len = budget.saturating_sub(zweidraehte_proto::messages::knx::offsets::MSG_APDU);
        if value.len() > max_value_len {
            warn!(
                "GO diag: direct-write value too large for APDU budget (value_len={}, max={})",
                value.len(),
                max_value_len,
            );
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[0x01]);
        }

        // Bit 7 of flags: 1 = next full octet, 0 = 6 trailing bits after APCI.
        let full_octet = flags & 0x80 != 0;
        let (encoding, local_value) = if !full_octet && value.len() == 1 && value[0] < 64 {
            (GroupValueEncoding::Short, GroupValue::Short(value[0]))
        } else {
            (GroupValueEncoding::Full, GroupValue::Full(value))
        };

        debug!(
            "GO diag: GroupValue_Write to TSAP {} (GA 0x{:04X}) sec_bits={:#04X}",
            tsap,
            u16::from_be_bytes([data[3], data[4]]),
            requested.bits()
        );

        let group = ctx.group_value_sender();
        group.send_group_write_tsap(tsap, Priority::Low, encoding, value, security);
        if local_indication_accepted(ctx.state, tsap, requested) {
            group.deliver_write(tsap, ApciCode::GroupValueWrite, local_value);
        }

        FunctionPropertyResult::with_code(PropertyReturnCode::Success, &[0x01])
    }

    // ================================================================
    // WriteServiceID 0x02: Transmit Current GO Value
    // ================================================================

    /// Transmit the current value of a group object as GroupValue_Write.
    ///
    /// Request: [reserved, 0x02, GO_idx_hi, GO_idx_lo]
    /// Success: rc=0x21, [service_id, GO_idx_hi, GO_idx_lo, status, value...]
    ///
    /// 03/05/01 §4.8.1.3.4 initiates "the normal transmission of the GO":
    /// the command flags a write request on the object exactly as the
    /// application would, and the group object server sends it with the
    /// object's priority and security flags. The response reports the
    /// status right after flagging, a transmit request; the outcome shows
    /// in a later "Get local GO value". That includes an object linked to
    /// no group address, whose transmission fails (EXAMPLE 19).
    fn handle_go_diag_transmit<D: StackDefinition>(
        &self,
        ctx: &ServiceCtx<'_, D>,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult
    where
        D::State: StackState + HasCommunicationObjectTable + HasCommObjects,
    {
        let data = req.service_data;
        // Need exactly: reserved(1) + serviceID(1) + GO_idx(2)
        if data.len() != 4 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[]);
        }

        let go_idx = u16::from_be_bytes([data[2], data[3]]);

        let Some(entry) = ctx.state.cot().borrow().object(go_idx) else {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoVoid, &[0x02]);
        };

        // Check C (communication enable) and T (transmission enable) flags.
        if !entry.flags.communication_enable() || !entry.flags.transmission_enable() {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::ConfigFlags, &[0x02]);
        }

        // The wire GO index is the family ASAP; `ComObjects` is keyed by
        // the logical index. The COT entry existing does not guarantee the
        // comm-object container covers this index — both tables are
        // downloaded independently.
        let Some(logical) = go_idx.checked_sub(D::FIRST_ASAP) else {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoVoid, &[0x02]);
        };
        if ctx.state.comm_objects().borrow().status(logical).is_none() {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoVoid, &[0x02]);
        }

        // A stopped application sends nothing, so the command cannot be
        // carried out. None of the specific codes of Table 38 says that.
        if !ctx.group_value_sender().request_group_write(logical) {
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[0x02]);
        }

        go_status_value(ctx.state, D::FIRST_ASAP, 0x02, go_idx)
    }

    // ================================================================
    // WriteServiceID 0x03: Direct GroupValue_Read
    // ================================================================

    /// Send a GroupValue_Read to a specific group address.
    ///
    /// Request: [reserved, 0x03, flags, GA_hi, GA_lo]
    /// Success: rc=0x00, [service_id]
    ///
    /// 03/05/01 §4.8.1.3.5: like WriteServiceID 01h, the read goes on the
    /// bus at the requested security and its `A_GroupValue_Read.ind` also
    /// reaches this device's own objects on the group address, which answer
    /// according to their configuration and security flags.
    fn handle_go_diag_direct_read<D: StackDefinition>(
        &self,
        ctx: &ServiceCtx<'_, D>,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult
    where
        D::State: StackState + HasCommunicationObjectTable + HasCommObjects + HasAddressTable,
    {
        let data = req.service_data;
        // Spec §4.8.1.3.5 Figure 39: `[reserved, 0x03, flags, GA(2)]`.
        // Table 39 lists only `F2`, `F8`, `FF` as allowed negative RCs;
        // a malformed length maps to `FF E_ERROR` per §4.8.1.1.7 —
        // `F2` is reserved for "command not supported" which this isn't.
        if data.len() != 5 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[]);
        }

        let flags = data[2];
        // Validate flags: bits 2-7 must be zero (bit 7 / full-octet flag
        // is not valid for reads since there is no value data to format).
        if flags & 0xFC != 0 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[0x03]);
        }

        let Some((requested, security)) = requested_security(flags) else {
            return FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[0x03]);
        };

        // Validate that the GA exists in the device's address table.
        let ga = zweidraehte_proto::address::GroupAddress([data[3], data[4]]);
        let Some(tsap) = ctx.state.adt().borrow().tsap(ga) else {
            return FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[0x03]);
        };

        // Same group-key requirement as the direct write.
        if !requested.is_plain() && !ctx.state.has_group_key(tsap) {
            return FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[0x03]);
        }

        debug!(
            "GO diag: GroupValue_Read to TSAP {} (GA 0x{:04X}) sec_bits={:#04X}",
            tsap,
            u16::from_be_bytes([data[3], data[4]]),
            requested.bits()
        );

        let group = ctx.group_value_sender();
        group.send_group_read_tsap(tsap, Priority::Low, security);
        if local_indication_accepted(ctx.state, tsap, requested) {
            group.deliver_read(tsap, Priority::Low);
        }

        FunctionPropertyResult::with_code(PropertyReturnCode::Success, &[0x03])
    }

    // ================================================================
    // WriteServiceID 0x04: Set Source Address Filter
    // ================================================================

    /// Set the source-address filter for GO updates in diagnostic mode.
    ///
    /// Per spec §4.8.1.3.6 Figure 40 the command has no GO index — it
    /// limits **all** incoming group communication (A_GroupValue_Read /
    /// _Write) to a single sender IA. The filter is per-device and the
    /// MaS clears it automatically when leaving Diagnostic Mode. It does
    /// not limit the other GO diagnostics commands, whose local
    /// indications bypass it.
    ///
    /// Request: `[reserved=0x00, 0x04, IA_hi, IA_lo]` (4 bytes total).
    /// Success: rc=0x00, `[service_id]`.
    fn handle_go_diag_set_filter(&self, req: &FunctionPropertyRequest<'_>) -> FunctionPropertyResult {
        let data = req.service_data;

        // Spec §4.8.1.3.6 Table 40: requires Diagnostic Mode; otherwise
        // `F3h E_COMMAND_IMPOSSIBLE`. This check runs before the length
        // check so malformed requests outside Diagnostic Mode still
        // report the mode error (matches the conformance 6.2.22 behaviour).
        if !self.state.is_diagnostic_mode() {
            return FunctionPropertyResult::with_code(PropertyReturnCode::CommandImpossible, &[0x04]);
        }

        // Spec §4.8.1.3.6 Figure 40: `[reserved, 0x04, Sender_IA(2)]`.
        // Any other length is malformed — no Return Code fits precisely
        // (Table 40 lists only `E_COMMAND_IMPOSSIBLE`), so fall through
        // to the catchall `FFh E_ERROR` per §4.8.1.1.7. Conformance 6.2.23
        // verifies `FF` alone (no service-ID echo) on both too-few and
        // too-many-byte variants.
        if data.len() != 4 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[]);
        }

        let ia = u16::from_be_bytes([data[2], data[3]]);
        self.state.set_diagnostic_source_filter(Some(ia));

        FunctionPropertyResult::with_code(PropertyReturnCode::Success, &[0x04])
    }

    // ================================================================
    // ReadServiceID 0x00: Get GO Config
    // ================================================================

    /// Read the configuration of a group object.
    ///
    /// Request: [reserved, 0x00, GO_idx_hi, GO_idx_lo]
    /// Success: rc=0x20, [service_id, GO_idx_hi, GO_idx_lo, linked, sec_flags,
    ///          config_flags, priority, size_hi, size_lo]
    fn handle_go_diag_read_config<S: HasCommunicationObjectTable + HasAssociationTable + HasGoSecurityView>(
        &self,
        state: &S,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult {
        let data = req.service_data;
        if data.len() != 4 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[]);
        }

        let go_idx = u16::from_be_bytes([data[2], data[3]]);
        let cot = state.cot().borrow();

        let Some(entry) = cot.object(go_idx) else {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoVoid, &[0x00]);
        };

        // Spec §4.8.1.1.6 Figure 23 defines `GO_config` as a packed 16-bit
        // BE word. The low octet is identical to the Group Object
        // Descriptor high octet (`[U T I W R C Prio(2)]`), which is
        // exactly what `ComObjectFlags::to_byte()` already encodes
        // (Realisation Type 7, Table 87). No re-packing needed.
        let descriptor_hi = entry.flags.to_byte();
        drop(cot);

        // Linked: spec §4.8.1.1.6 NOTE 31 — set iff at least one GA is
        // linked to this GO; calculated at query time from the
        // association table.
        let linked = state.ast().borrow().tsaps_for_asap(go_idx).next().is_some();

        // Security flags: the per-GO `auth` / `conf` bits of
        // PID_GO_SECURITY_FLAGS. A device without KNX Data Secure, or an
        // object without an entry, reports 0 (plain).
        let flags = state.go_security_flags(go_idx).unwrap_or(GoSecurityFlags::PLAIN);
        let (auth, conf) = (flags.auth(), flags.conf());

        // `Size` is the Value Field Type code per Realisation Type 7
        // Table 87 — exactly the `ComObjectType` enum's `u8` repr, not
        // a raw byte count. Example codes: `0` = Uint1, `7` = Byte1,
        // `9` = Byte3.
        let size_code: u8 = u8::from(entry.object_type);

        let mut resp = [0u8; GoConfigResponse::LEN];
        // DPT_ID stays zero — spec §4.8.1.1.6 explicitly permits
        // reporting `00000000h` when the CO table does not track
        // datapoint identifiers.
        let out = GoConfigResponse {
            service_id: 0x00,
            go_idx,
            go_config: GoConfigResponse::pack_config(linked, conf, auth, descriptor_hi),
            size: size_code,
            dpt_main: 0x0000,
            dpt_sub: 0x0000,
        }
        .write(&mut resp);

        FunctionPropertyResult::go_diag(GoDiagReturnCode::Config, out)
    }

    // ================================================================
    // ReadServiceID 0x01: Get Local GO Value
    // ================================================================

    /// Read the current value of a group object.
    ///
    /// Request: [reserved, 0x01, GO_idx_hi, GO_idx_lo]
    /// Success: rc=0x21, [service_id, GO_idx_hi, GO_idx_lo, status, value...]
    /// The GO index on the wire is the family ASAP; `first_asap` (the
    /// stack's `FIRST_ASAP`) converts it to the logical index that keys
    /// `ComObjects` — passed in because this handler is generic over the
    /// state alone.
    fn handle_go_diag_read_value<S: StackState + HasCommunicationObjectTable + HasCommObjects>(
        &self,
        state: &S,
        first_asap: u16,
        req: &FunctionPropertyRequest<'_>,
    ) -> FunctionPropertyResult {
        let data = req.service_data;
        if data.len() != 4 {
            return FunctionPropertyResult::with_code(PropertyReturnCode::Error, &[]);
        }

        let go_idx = u16::from_be_bytes([data[2], data[3]]);

        // Validate GO exists.
        if state.cot().borrow().object(go_idx).is_none() {
            return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoVoid, &[0x01]);
        }

        go_status_value(state, first_asap, 0x01, go_idx)
    }
}

/// The `E_GD_GO_STATUS_VALUE` response for the object at wire index
/// `go_idx`: its GO Status and current value.
///
/// GO Status (03/05/01 §4.8.1.1.6 Figure 25) is the low nibble of the
/// object's BCU flags byte — update flag, data request flag and the
/// transmission status of Table 33 — without the idle indicator. An index
/// with no comm-object storage behind it is a void GO: the COT entry
/// existing does not guarantee the comm-object container covers it, as
/// both tables are downloaded independently.
fn go_status_value<S: HasCommObjects>(
    state: &S,
    first_asap: u16,
    service_id: u8,
    go_idx: u16,
) -> FunctionPropertyResult {
    let co = state.comm_objects().borrow();
    let Some((status, value)) =
        go_idx.checked_sub(first_asap).and_then(|logical| Some((co.status(logical)?, co.value(logical)?)))
    else {
        return FunctionPropertyResult::go_diag(GoDiagReturnCode::GoVoid, &[service_id]);
    };
    go_diag_success(service_id, go_idx, status.to_flags_byte() & 0x0F, value)
}

/// Decode the security bits of a direct GroupValue_Write/_Read flags
/// octet (03/05/01 §4.8.1.3.3), coded as the GO security flags: `00b`
/// plain, `01b` authenticated, `11b` authenticated and confidential.
/// Returns them with the stamp the telegram needs, or `None` for the
/// invalid `10b`.
fn requested_security(flags: u8) -> Option<(GoSecurityFlags, RequiredSecurity)> {
    let requested = GoSecurityFlags::from_entry(flags);
    match requested {
        GoSecurityFlags::PLAIN => Some((requested, RequiredSecurity::Plain)),
        GoSecurityFlags::AUTH => Some((requested, RequiredSecurity::Auth)),
        GoSecurityFlags::AUTH_CONF => Some((requested, RequiredSecurity::AuthConf)),
        _ => None,
    }
}

/// Whether the local indication of a diagnostic group telegram sent at
/// `requested` security reaches the objects on `tsap`.
///
/// The indication inherits the security of the request (03/05/01 NOTE 37),
/// so the objects take it on exactly the terms on which they take the same
/// telegram from the bus: every object on the group address must accept
/// that security, as the Secure Application Layer requires of a received
/// frame. A device without KNX Data Secure has no flags, so everything
/// passes.
fn local_indication_accepted<S: HasAssociationTable + HasGoSecurityView>(
    state: &S,
    tsap: u16,
    requested: GoSecurityFlags,
) -> bool {
    let ast = state.ast().borrow();
    go_flags_accept(ast.asaps_for_tsap(tsap).map(|asap| state.go_security_flags(asap)), requested)
}

// `Augment<D>` impl is generated by the
// `#[interface_object_augment(...)]` attribute on the struct above.

// ============================================================================
// Group Object Table Object — the host for PID_GO_DIAGNOSTICS
// ============================================================================

/// Augment providing the Group Object Table Object (Object Type 9) for
/// devices whose base profile has no such interface object.
///
/// [`DiagnosticsAugment`] puts PID_GO_DIAGNOSTICS (66) on Object Type 9,
/// which is where 06 Profiles v02.02.01 §9.2.1.1.1.1 requires it — that
/// clause lists the Group Object Table Object as **M** for the GO
/// Diagnostics profile module. A System B device already has the object
/// in its base roster, so it needs nothing here. System 7 does not: its
/// group object table is the System 7 format at an absolute address with no
/// interface object over it (`AddressSpace="None"` in the ETS master
/// data for MV-0705), so the object has to come from somewhere for
/// PID 66 to have a home.
///
/// It carries only what §9.1.2.6.3 asks of it — PID_OBJECT_TYPE (M) and
/// PID_OBJECT_NAME (O). In particular there is **no** load state
/// machine: nothing is downloaded *through* this object, the table it
/// names is still written by absolute memory writes, and adding a
/// PID_LOAD_STATE_CONTROL here would invent a fifth load state machine
/// that no product database drives.
///
/// Composing it is conditional in the same way GO Diagnostics itself is
/// (§9.1.2.4 row 6.2 footnote b): mandatory for S-Mode implementations
/// of KNX Data Security in devices that support Group Objects. A
/// non-secure System 7 device leaves it out and keeps its five-object
/// roster.
#[interface_object_augment(
    additional_objects = [InterfaceObjectType::GroupObjectTable],
)]
pub struct GroupObjectTableAugment {
    // PID 1 OBJECT_TYPE — fixed `InterfaceObjectType::GroupObjectTable`.
    #[io(
        pid = pid::OBJECT_TYPE,
        pdt = PDT_UnsignedInt,
        access = RO,
        policy = AccessPolicy::READ_OPEN_WRITE_TOOL, // 3FF/0CC
        rl = Runtime, wl = SystemManufacturer,
        read = |_this: &Self| -> [u8; 2] {
            let v: u16 = InterfaceObjectType::GroupObjectTable.into();
            v.to_be_bytes()
        },
    )]
    _object_type_io: (),

    // PID 2 OBJECT_NAME — optional per §9.1.2.6.3, carried so a scan of
    // this object returns something more useful than a bare type.
    #[io(
        pid = pid::OBJECT_NAME,
        pdt = PDT_UnsignedChar,
        access = RO,
        policy = AccessPolicy::READ_OPEN_WRITE_TOOL, // 3FF/0CC
        rl = Runtime, wl = SystemManufacturer,
        array(max = 12),
        read = |_this: &Self| -> [u8; 12] { *GO_TABLE_OBJECT_NAME },
    )]
    _object_name_io: (),
}

/// PID_OBJECT_NAME of the Group Object Table Object.
const GO_TABLE_OBJECT_NAME: &[u8; 12] = b"GroupObjTab\0";

impl GroupObjectTableAugment {
    /// The augment is stateless — the table itself lives in device
    /// memory, and PID 66 is answered by [`DiagnosticsAugment`].
    pub const fn new() -> Self {
        Self {}
    }
}

impl Default for GroupObjectTableAugment {
    fn default() -> Self {
        Self::new()
    }
}
