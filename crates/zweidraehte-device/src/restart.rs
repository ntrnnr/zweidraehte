//! A_Restart service types and traits.
//!
//! This module provides types for handling the KNX A_Restart application layer service,
//! which supports basic software restarts and various master reset operations.
//!
//! # Message Formats
//!
//! - **Basic A_Restart**: `03 80` - Simple software restart, config preserved
//! - **Master Reset**: `03 81 <erase_code> <channel>` - Reset with specific erase behavior
//! - **A_Restart_Response**: `03 A1 <error> <time_hi> <time_lo>` - Response to master reset
//!
//! # Erase Codes
//!
//! A master reset's erase code controls what data is reset (03/05/02
//! §3.7.1.2.3 Table 4); a basic restart has none:
//! - `0x01` Confirmed - Restart only, with response
//! - `0x02` Factory Reset - Reset everything including individual address
//! - `0x03` Reset IA - Reset individual address only
//! - `0x04` Reset AP - Reset application program
//! - `0x05` Reset Param - Reset parameters only
//! - `0x06` Reset Links - Reset address and association tables
//! - `0x07` Factory Reset (keep IA) - Reset everything except individual address
//!
//! # Usage
//!
//! The stack sends [`RestartRequest`] events when A_Restart messages are received,
//! after the application layer has already answered a master reset on the bus.
//! User code receives them with `Stack::receive_restart_request` and should:
//! 1. Execute the appropriate reset based on the master reset's erase code (for System B
//!    devices, `SystemBDeviceState::apply_erase_code` is the canonical
//!    per-code dispatch)
//! 2. Flush storage
//! 3. Trigger the platform restart

// `EraseCode` and `RestartError` are pure A_Restart wire enums, so they live in
// `zweidraehte-proto`. This module is the device's restart API surface and
// re-exports them for callers that already depend on it (the embedded device
// crates do not depend on `zweidraehte-proto` directly).
pub use zweidraehte_proto::messages::apdu::restart::{EraseCode, RestartError, RestartType};

/// Restart request event sent from the stack to user code.
///
/// When the stack receives an A_Restart message, it validates the request and
/// sends this event to user code. User code should:
/// 1. For a master reset, execute the reset for its erase code (for System
///    B devices, `SystemBDeviceState::apply_erase_code` is the canonical
///    per-code dispatch); a basic restart erases nothing
/// 2. Flush storage
/// 3. Trigger platform restart
///
/// User code sends no answer: the application layer has validated the
/// request and sent the A_Restart_Response before this event arrives.
///
/// `#[non_exhaustive]`: every construction/match site is inside this crate,
/// where the attribute has no effect — so in-crate exhaustiveness checking
/// is preserved while downstream crates stay insulated from new variants.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct RestartRequest {
    /// A basic restart, or a master reset with the erase code that says
    /// what to reset.
    pub restart: RestartType,
    /// Channel number (usually 0 for all channels, used by multi-channel devices).
    pub channel: u8,
    /// Access context of the requester.
    pub access_ctx: zweidraehte_proto::AccessContext,
    /// Whether an A_Restart_Response should be sent.
    ///
    /// True for an A_Restart master reset. False for a basic restart, and
    /// for the KNXnet/IP remote reset, which is never answered.
    pub needs_response: bool,
}
