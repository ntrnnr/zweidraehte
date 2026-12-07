//! Load procedures: ordered load-control records.
//!
//! A procedure stays in the product schema's vocabulary. Each [`Control`]
//! wraps one `LdCtrl*` record plus the little state building attaches to it
//! (secure-only marking, the record a partial-download conversion replaced,
//! a patched task identity), or is an internal callback with no record.
//! Building inserts, removes and patches these; nothing is resolved against
//! a device until execution.

mod anomalies;
mod select;
mod step;

pub use select::{select_mask_procedure, subtype_options};
pub use step::{ProcedureStep, StepObject};

use crate::options::{AppliesTo, UnknownAppliesTo};
use zweidraehte_ets_files::schema::LoadControl;

/// A procedure that cannot be represented or normalized.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProcedureError {
    /// `choose` elements are expanded before a procedure is formed.
    #[error("procedure still contains a `choose` element")]
    UnexpandedChoose,

    #[error(transparent)]
    AppliesTo(#[from] UnknownAppliesTo),

    /// Normalization reached a shape that cannot be processed: removing
    /// the first control (a leading `Disconnect`, or a
    /// leading `Disconnect`/`Connect` pair).
    #[error("procedure starts with a disconnect that normalization would remove")]
    LeadingDisconnect,
}

/// An in-process step that building inserts and no record describes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InternalAction {
    /// Erase code that restores factory contents. Once the device confirms the
    /// reset, writes matching known factory data can be skipped.
    FactoryDataOptimization { erase_code: u8, restored: std::sync::Arc<crate::factory::Restored> },
    /// Report a credential to the project after it has been written.
    ReportCredential(CredentialReport),
    /// From here on, `failure` on the controls of `scope` does not stop the
    /// procedure (`tolerated`), or stops it again.
    Tolerate { failure: crate::access::AccessErrorKind, scope: ToleranceScope, tolerated: bool },
}

/// The controls a tolerance covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ToleranceScope {
    EveryControl,
    /// Property writes that address their object by index and do not
    /// verify.
    UnverifiedIndexedPropertyWrites,
}

impl InternalAction {
    /// The action's stable encoding in a build digest: a name that never
    /// changes, then its arguments.
    pub(crate) fn digest_fields(&self) -> (&'static str, Vec<u8>) {
        match self {
            // What the reset restores follows from the product, which a
            // project identifies apart from a build: the erase code alone
            // keeps the digests of builds stored so far.
            Self::FactoryDataOptimization { erase_code, .. } => ("factory-data-optimization", vec![*erase_code]),
            Self::ReportCredential(report) => ("report-credential", match report {
                CredentialReport::IpRoutingBackboneKey => b"ip-routing-backbone-key".to_vec(),
                CredentialReport::DeviceAuthenticationKey => b"device-authentication-key".to_vec(),
                CredentialReport::DeviceManagementPasswordHash => b"device-management-password-hash".to_vec(),
            }),
            Self::Tolerate { failure, scope, tolerated } => {
                ("tolerate", format!("{failure:?} {scope:?} {tolerated}").into_bytes())
            }
        }
    }
}

/// The credentials whose successful download is reported back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CredentialReport {
    IpRoutingBackboneKey,
    DeviceAuthenticationKey,
    DeviceManagementPasswordHash,
}

// Nearly every control is a record; boxing it would cost an allocation per
// control to shrink the rare internal one.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum Body {
    Record(LoadControl),
    Internal(InternalAction),
}

/// The application identity and PEI type building patches into a
/// `LdCtrlTaskSegment`, which its record does not carry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TaskIdentity {
    /// `None` until building patches an identity; the load-state payload then
    /// carries zero bytes.
    pub application_id: Option<Vec<u8>>,
    pub pei_type: u8,
}

/// One step of a procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    body: Body,
    secure_only: bool,
    transformed_from: Option<LoadControl>,
    task: Option<TaskIdentity>,
}

impl Control {
    /// Wrap a record. Its `AppliesTo` must be a schema value; `choose` is
    /// refused because it does not survive expansion.
    pub fn record(record: LoadControl) -> Result<Self, ProcedureError> {
        if matches!(record, LoadControl::Choose(_)) {
            return Err(ProcedureError::UnexpandedChoose);
        }

        if let Some(applies_to) = record.applies_to() {
            applies_to.parse::<AppliesTo>()?;
        }

        let task = matches!(record, LoadControl::LdCtrlTaskSegment(_)).then(TaskIdentity::default);

        Ok(Self { body: Body::Record(record), secure_only: false, transformed_from: None, task })
    }

    pub fn internal(action: InternalAction) -> Self {
        Self { body: Body::Internal(action), secure_only: false, transformed_from: None, task: None }
    }

    pub fn as_record(&self) -> Option<&LoadControl> {
        match &self.body {
            Body::Record(record) => Some(record),
            Body::Internal(_) => None,
        }
    }

    pub fn as_record_mut(&mut self) -> Option<&mut LoadControl> {
        match &mut self.body {
            Body::Record(record) => Some(record),
            Body::Internal(_) => None,
        }
    }

    pub fn as_internal(&self) -> Option<&InternalAction> {
        match &self.body {
            Body::Internal(action) => Some(action),
            Body::Record(_) => None,
        }
    }

    /// The control's effective scope. An absent attribute is the schema
    /// default `auto`; an internal control applies to everything.
    pub fn applies_to(&self) -> AppliesTo {
        match &self.body {
            Body::Record(record) => {
                record.applies_to().map(|value| value.parse().expect("validated on construction")).unwrap_or_default()
            }
            Body::Internal(_) => AppliesTo::All,
        }
    }

    /// Set the scope. An internal control has none and ignores this.
    pub fn set_applies_to(&mut self, applies_to: AppliesTo) {
        if let Body::Record(record) = &mut self.body {
            record.set_applies_to(Some(applies_to.as_str().to_owned()));
        }
    }

    /// Whether the control is skipped on a plain management connection.
    pub fn secure_only(&self) -> bool {
        self.secure_only
    }

    pub fn set_secure_only(&mut self, secure_only: bool) {
        self.secure_only = secure_only;
    }

    /// The record a partial-download conversion replaced with this control.
    pub fn transformed_from(&self) -> Option<&LoadControl> {
        self.transformed_from.as_ref()
    }

    pub fn set_transformed_from(&mut self, original: Option<LoadControl>) {
        self.transformed_from = original;
    }

    /// The patched identity of a `LdCtrlTaskSegment`; `None` for other
    /// controls.
    pub fn task_identity(&self) -> Option<&TaskIdentity> {
        self.task.as_ref()
    }

    pub fn task_identity_mut(&mut self) -> Option<&mut TaskIdentity> {
        self.task.as_mut()
    }

    /// Whether the control talks to the device and so needs a connection.
    /// Bookkeeping controls run without one; progress text counts as active.
    pub fn is_active(&self) -> bool {
        !matches!(self.as_internal(), Some(InternalAction::Tolerate { .. }))
            && !matches!(
                self.as_record(),
                Some(
                    LoadControl::LdCtrlDelay(_)
                        | LoadControl::LdCtrlDeclarePropDesc(_)
                        | LoadControl::LdCtrlClearCachedObjectTypes(_)
                        | LoadControl::LdCtrlMapError(_)
                        | LoadControl::LdCtrlMerge(_)
                        | LoadControl::LdCtrlSetControlVariable(_)
                )
            )
    }

    pub fn is_connect(&self) -> bool {
        matches!(self.as_record(), Some(LoadControl::LdCtrlConnect(_)))
    }

    pub fn is_disconnect(&self) -> bool {
        matches!(self.as_record(), Some(LoadControl::LdCtrlDisconnect(_)))
    }

    pub fn is_restart(&self) -> bool {
        matches!(self.as_record(), Some(LoadControl::LdCtrlRestart(_)))
    }
}

/// A position in a [`Procedure`] at which controls are inserted.
///
/// A cursor is an index. Inserting through a cursor advances it by one, so
/// successive insertions keep their order; inserting a sequence also advances
/// it by exactly one, whatever the sequence's length. Other cursors are not
/// rebased by insertions or removals. Compound procedures depend on these
/// semantics, so they are kept rather than corrected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cursor(usize);

impl Cursor {
    /// The position before the control at `index`.
    pub const fn at(index: usize) -> Self {
        Self(index)
    }

    pub const fn index(self) -> usize {
        self.0
    }

    pub fn advance(&mut self) {
        self.0 += 1;
    }
}

/// An ordered list of controls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Procedure {
    controls: Vec<Control>,
}

impl Procedure {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_controls(controls: Vec<Control>) -> Self {
        Self { controls }
    }

    pub fn controls(&self) -> &[Control] {
        &self.controls
    }

    pub fn controls_mut(&mut self) -> &mut [Control] {
        &mut self.controls
    }

    pub fn into_controls(self) -> Vec<Control> {
        self.controls
    }

    pub fn len(&self) -> usize {
        self.controls.len()
    }

    pub fn is_empty(&self) -> bool {
        self.controls.is_empty()
    }

    pub fn begin(&self) -> Cursor {
        Cursor(0)
    }

    pub fn end(&self) -> Cursor {
        Cursor(self.controls.len())
    }

    /// The control at `cursor`, or `None` at or past the end.
    pub fn get(&self, cursor: Cursor) -> Option<&Control> {
        self.controls.get(cursor.0)
    }

    pub fn get_mut(&mut self, cursor: Cursor) -> Option<&mut Control> {
        self.controls.get_mut(cursor.0)
    }

    pub fn find_first(&self, predicate: impl FnMut(&Control) -> bool) -> Option<Cursor> {
        self.controls.iter().position(predicate).map(Cursor)
    }

    pub fn find_last(&self, predicate: impl FnMut(&Control) -> bool) -> Option<Cursor> {
        self.controls.iter().rposition(predicate).map(Cursor)
    }

    /// Insert before `cursor` and advance it past the new control.
    pub fn insert(&mut self, cursor: &mut Cursor, control: Control) {
        self.controls.insert(cursor.0, control);
        cursor.advance();
    }

    /// Insert a sequence before `cursor`, advancing it by one.
    pub fn insert_all(&mut self, cursor: &mut Cursor, controls: impl IntoIterator<Item = Control>) {
        let index = cursor.0;
        self.controls.splice(index..index, controls);
        cursor.advance();
    }

    pub fn append(&mut self, control: Control) {
        self.controls.push(control);
    }

    pub fn append_all(&mut self, controls: impl IntoIterator<Item = Control>) {
        self.controls.extend(controls);
    }

    pub fn remove(&mut self, cursor: Cursor) -> Control {
        self.controls.remove(cursor.0)
    }

    /// Remove the leading `Connect` and trailing `Disconnect` when the procedure
    /// contains both.
    ///
    /// A task that opens the connection itself and still needs it after
    /// the procedure runs the procedure so. A `Disconnect` anywhere else
    /// in the procedure stays and is carried out: the device is then
    /// connected to again when the next control needs it.
    pub fn strip_outer_connection(&mut self) {
        if let [first, .., last] = self.controls.as_slice()
            && first.is_connect()
            && last.is_disconnect()
        {
            self.controls.pop();
            self.controls.remove(0);
        }
    }

    /// Keep only the controls `keep` accepts.
    pub fn retain(&mut self, keep: impl FnMut(&Control) -> bool) {
        self.controls.retain(keep);
    }
}

#[cfg(test)]
pub(crate) mod tests;
