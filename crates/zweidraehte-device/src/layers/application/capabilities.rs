//! Application-layer capability traits.
//!
//! Capabilities let augments and other stack components request
//! application-level services without knowing the wire format. A component
//! that wants to emit a group-value write does not need to build a
//! `T_GroupData_Req` telegram by hand — it calls
//! [`GroupValueSender::request_group_write`] on whichever type provides the
//! capability.
//!
//! Today the built-in capability provider is
//! `GroupDataProvider`. Additional
//! capabilities will appear here as they're introduced; they all follow the
//! `HasX` pattern used elsewhere in the codebase (e.g.
//! [`HasAddressTable`](crate::objects::tables::HasAddressTable)).

use zweidraehte_proto::messages::knx::{Priority, RequiredSecurity};

// ============================================================================
// GroupValueSender
// ============================================================================

/// Ability to request outgoing group-value reads and writes by
/// communication object.
///
/// A request is a flag on the object, as on a BCU: the provider sets the
/// object's request status and wakes the application layer, which sends
/// the flagged objects one at a time. Sending covers the full pipeline:
/// checking load and run state, resolving the TSAP via the association
/// table, building the `T_GroupData_Req` telegram, and bookkeeping the
/// pending send for the eventual transport-layer confirmation. Callers
/// just name the communication object by its 0-based logical (DSL) index —
/// what `ComObject::index()` returns; the provider derives the wire ASAP
/// (`logical + FIRST_ASAP`) itself.
pub trait GroupValueSender {
    /// Request a group-value write for the communication object at
    /// logical index `logical`.
    ///
    /// Returns `true` when the request was flagged (the send may still be
    /// suppressed by load state or a missing association); `false` means
    /// the application is not running and the request must be retried
    /// later.
    fn request_group_write(&self, logical: u16) -> bool;

    /// Request a group-value read for the communication object at
    /// logical index `logical`.
    ///
    /// Same return semantics as [`request_group_write`](Self::request_group_write).
    fn request_group_read(&self, logical: u16) -> bool;
}

// ============================================================================
// GroupValueAddressedSender
// ============================================================================

// Re-export the canonical `GroupValueEncoding` from the proto crate; it
// lives there alongside the `GroupValueWriteRequest` serializer that
// consumes it so the encoding choice and the byte-layout it drives are
// co-located.
pub use zweidraehte_proto::messages::apdu::group_value::GroupValueEncoding;

/// Ability to emit a `A_GroupValue_{Write,Read}` telegram to a known TSAP.
///
/// Unlike [`GroupValueSender`] (which looks up the TSAP from the
/// association table and drives the `ComObjectStatus` state machine),
/// this capability pushes a telegram directly. The caller has already
/// resolved the destination TSAP and chosen the value to send — the
/// provider just builds the wire representation and queues it on the
/// outbox.
///
/// Used by Group Object Diagnostics (WriteServiceIDs 01h and 03h), which
/// send to a group address rather than from a local communication object.
/// The caller names the security the telegram needs. On a device with
/// KNX Data Secure the Secure Application Layer wraps an `Auth` or
/// `AuthConf` telegram with the group key of the TSAP, or refuses it when
/// there is no key; a device without it sends every telegram as it is, so
/// such a caller checks for the key first. Sends go on the immediate
/// outbox in handler-call order; per EITT semantics (manual §11.2.3.6) the
/// management response and the resulting bus telegram form an unordered
/// block within the test window, so wire-order between them is not
/// constrained.
pub trait GroupValueAddressedSender {
    /// Build and queue a `A_GroupValue_Write` to `tsap` carrying `data`
    /// encoded as `encoding`, at `priority` and `security`.
    fn send_group_write_tsap(
        &self,
        tsap: u16,
        priority: Priority,
        encoding: GroupValueEncoding,
        data: &[u8],
        security: RequiredSecurity,
    );

    /// Build and queue a `A_GroupValue_Read` to `tsap` at `priority` and
    /// `security`.
    fn send_group_read_tsap(&self, tsap: u16, priority: Priority, security: RequiredSecurity);
}
