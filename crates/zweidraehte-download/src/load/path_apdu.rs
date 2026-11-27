//! How long a frame the path to a device carries.
//!
//! A connection's APDU length is the interface's and the device's own. A
//! coupler on the way may pass on less, so a connection above a standard
//! frame is bounded by every coupler between the tool and the device. Each
//! is asked once per task, over a connection of its own, for the routing
//! APDU length its router object reports.
//!
//! [`Bounded`] wraps a task's device access and applies the bound to every
//! connection the task opens, so no stage has to remember it.
//!
//! A connection of long frames may still turn out to carry less than it
//! was opened for: something on the way drops what it cannot pass on, and
//! the tool sees its request go unanswered. An extended memory or property
//! service that fails so is therefore repeated once over frames of
//! [`FALLBACK_APDU`], which the connection then keeps.
//!
//! A coupler is asked once and for all, not once per task: what it
//! reports goes back to the caller ([`super::LoadOutcome::coupler_lengths`]),
//! who keeps it with the coupler and hands it in again
//! ([`PathCoupler::routing_apdu`]), together with what a coupler's product
//! declares. The tasks that record nothing else report the same
//! ([`super::TaskOutcome::coupler_lengths`]).

use std::collections::HashMap;

use zweidraehte_ets_files::MasterData;
use zweidraehte_proto::address::IndividualAddress;

use crate::access::{
    AccessError, AccessErrorKind, AccessResult, ConnectionFacts, Credential, DeviceManagement, MemorySpace,
    ObjectSelector, PropertyDescription,
};
use crate::interp::{PropertyTypes, Session, Target};
use crate::path::PathCoupler;
use crate::profile::{DeviceProfile, ResourceName};

/// The APDU length of a standard frame, which every coupler passes on.
const STANDARD_APDU: u16 = 15;
/// The longest APDU an extended frame carries.
const LONGEST_APDU: u16 = 254;
/// The APDU of a property write that carries one 16-octet key: the
/// service's five octets and the key.
const KEY_WRITE_APDU: u16 = 5 + 16;
/// What the frames of a secured connection must carry: a key write inside
/// the Data Secure envelope.
pub(super) const SECURED_FRAME_APDU: u16 = KEY_WRITE_APDU + zweidraehte_proto::messages::apdu::secure::OVERHEAD as u16;
/// The APDU of a confirmed restart's answer: the service's two octets, an
/// error code and the two octets of the time the restart takes.
const RESTART_ANSWER_APDU: u16 = 2 + 1 + 2;
/// What a secured connection must carry where a restart is all it is
/// opened for: the restart's answer inside the Data Secure envelope.
pub(super) const SECURED_RESTART_APDU: u16 =
    RESTART_ANSWER_APDU + zweidraehte_proto::messages::apdu::secure::OVERHEAD as u16;

/// What keeps a path's frames as short as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApduRestriction {
    /// The tool's interface sends no longer frames.
    Interface,
    /// A coupler between the interface and the device passes no longer
    /// frames on, or the project's ceiling for the device allows none.
    Path,
}

impl std::fmt::Display for ApduRestriction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Interface => "the interface",
            Self::Path => "the way to the device",
        })
    }
}

/// The APDU length a connection of longer frames falls back to when an
/// extended service fails on it.
const FALLBACK_APDU: u16 = 40;

/// The device object's manufacturer identifier and maximum APDU length.
const MANUFACTURER_ID: u16 = 12;
const MAX_APDU_LENGTH: u16 = 56;

// ================================================================================
// A device access whose connections are bounded by the path
// ================================================================================

/// A device access that bounds each connection it opens by what the
/// couplers on the way to the device pass on.
pub(super) struct Bounded<'a, D> {
    inner: &'a mut D,
    couplers: &'a [PathCoupler],
    master_data: &'a MasterData,
    /// Additional upper bound on APDU size, applied even when the route supports
    /// longer frames.
    ceiling: Option<u16>,
    /// Routing APDU limits by coupler, including prior project observations and
    /// limits observed or assumed during this task.
    lengths: HashMap<IndividualAddress, u16>,
    /// Routing APDU sizes actually reported during this task, in observation order.
    /// Include the target when it reports a coupler limit. Assumed limits are local
    /// to the task.
    reported: Vec<(IndividualAddress, u16)>,
    /// Whether the tool reaches the device by radio, in the device's own RF
    /// domain, past whatever the project's topology puts between them: no
    /// coupler is asked then.
    by_radio: bool,
    /// Whether connections are bounded. The connection that follows
    /// address programming is not.
    pub(super) bound: bool,
    /// Maximum service APDU size on the open connection.
    carried: u16,
    /// Reduced service APDU limit after fallback. Unset while the negotiated size is
    /// still in use.
    shortened: Option<u16>,
}

impl<'a, D: DeviceManagement> Bounded<'a, D> {
    pub(super) fn new(
        inner: &'a mut D,
        couplers: &'a [PathCoupler],
        master_data: &'a MasterData,
        ceiling: Option<u16>,
        by_radio: bool,
    ) -> Self {
        Self {
            inner,
            couplers,
            master_data,
            ceiling,
            // What the project already knows a coupler to pass on is not
            // asked for again. A length no frame can have is no knowledge.
            lengths: couplers
                .iter()
                .filter_map(|coupler| {
                    let known = coupler.routing_apdu.filter(|known| (STANDARD_APDU..=LONGEST_APDU).contains(known))?;
                    Some((coupler.address, known))
                })
                .collect(),
            reported: Vec::new(),
            by_radio,
            bound: true,
            carried: STANDARD_APDU,
            shortened: None,
        }
    }

    /// Reduce the APDU limit and retry after a failed extended service. An explicit
    /// device refusal does not trigger a retry. Once the service limit reaches
    /// [`FALLBACK_APDU`] or less, keep the current limit.
    fn falls_back(&mut self, extended: bool, error: &AccessError) -> bool {
        if !extended || error.kind != AccessErrorKind::Failed || self.carried <= FALLBACK_APDU {
            return false;
        }

        self.carried = self.inner.limit_apdu(FALLBACK_APDU);
        self.shortened = Some(self.carried);
        true
    }

    /// Return the effective routing APDU limit, or `None` if no limit is known.
    /// Apply the configured ceiling and cached coupler limits before probing unknown
    /// couplers in path order. Stop probing once only standard frames fit.
    async fn path_bound(&mut self, length: u16) -> Option<u16> {
        let mut bound = self.ceiling;

        let mut length = bound.map_or(length, |ceiling| length.min(ceiling));
        if length <= STANDARD_APDU {
            return bound;
        }

        let mut apply = |passes: u16, length: &mut u16| {
            bound = Some(bound.map_or(passes, |bound| bound.min(passes)));
            *length = (*length).min(passes);
        };
        let couplers = self.couplers;

        let mut unknown = Vec::new();
        for coupler in couplers {
            match self.lengths.get(&coupler.address) {
                Some(known) => apply(*known, &mut length),
                None if self.by_radio => continue,
                None => unknown.push(coupler.address),
            }

            if length <= STANDARD_APDU {
                break;
            }
        }

        for coupler in unknown {
            if length <= STANDARD_APDU {
                break;
            }

            let passes = self.ask(coupler).await;
            self.lengths.insert(coupler, passes);
            apply(passes, &mut length);
        }

        bound
    }

    /// Check that the route supports the required APDU length before opening the
    /// connection. Check the interface first. Cache coupler limits for reuse by the
    /// connection.
    pub(super) async fn require(&mut self, required: u16) -> Result<(), super::LoadError> {
        let mut available = self.inner.interface_apdu();
        let mut restricted_by = ApduRestriction::Interface;

        if available >= required
            && let Some(passed) = self.path_bound(available).await
            && passed < available
        {
            available = passed;
            restricted_by = ApduRestriction::Path;
        }

        let available = available.max(STANDARD_APDU);
        if available < required {
            return Err(super::LoadError::InsufficientApduLength { available, required, restricted_by });
        }

        Ok(())
    }

    /// Read the coupler's routing APDU limit. An unreachable coupler imposes no
    /// limit. If the coupler responds but cannot provide a routing limit, assume
    /// standard frames.
    async fn ask(&mut self, coupler: IndividualAddress) -> u16 {
        let Ok(facts) = self.inner.connect_coupler(coupler).await else { return LONGEST_APDU };

        let length = self.coupler_length(facts).await;
        let _ = self.inner.disconnect_coupler().await;

        if let Ok(length) = length {
            self.report(coupler, length);
        }

        length.unwrap_or(STANDARD_APDU)
    }

    /// Record the most recent routing APDU limit reported by `coupler` for later
    /// tasks. This can include the target when it is itself a coupler.
    pub(super) fn report(&mut self, coupler: IndividualAddress, length: u16) {
        self.reported.retain(|(reported, _)| *reported != coupler);
        self.reported.push((coupler, length));
    }

    /// Take the routing APDU limits learned during this task, indexed by coupler
    /// address.
    pub(super) fn take_reported(&mut self) -> Vec<(IndividualAddress, u16)> {
        std::mem::take(&mut self.reported)
    }

    /// The routing length of the coupler that has just been reached. The
    /// project knows a coupler on the way by its place alone, so it is read
    /// as its bare mask describes it.
    async fn coupler_length(&mut self, facts: ConnectionFacts) -> AccessResult<u16> {
        let mask = format!("MV-{:04X}", facts.descriptor);
        let profile = DeviceProfile::from_master_data(self.master_data, &mask, 0, Vec::new())
            .map_err(|error| AccessError::new(AccessErrorKind::Failed, format!("profile of mask {mask}: {error}")))?;
        let property_types = PropertyTypes::from_master_data(self.master_data);

        let mut session = Session::new(Credential::Plain);
        session.connected(facts);

        let mut access = Coupler(&mut *self.inner);
        let mut target = Target::new(&mut access, &profile, &property_types, session);
        routing_apdu_length(&mut target, facts.descriptor, true).await
    }
}

// ================================================================================
// What a coupler passes on
// ================================================================================

/// The routing APDU length the coupler behind `target` reports.
///
/// The TP1 line-coupler masks 0900, 0910, 0911 and 1900 pass standard
/// frames and are not asked. Any other coupler is asked for its mask's
/// routing-length resource (the router object's PID 58). One that does not
/// have it, or whose mask names none and which is asked `in_any_case`, is
/// asked for the device object's own APDU length instead; one that has
/// neither passes standard frames. A length outside 15..=254 is none.
pub(super) async fn routing_apdu_length<D: DeviceManagement>(
    target: &mut Target<'_, D>,
    descriptor: u16,
    in_any_case: bool,
) -> AccessResult<u16> {
    if matches!(descriptor, 0x0900 | 0x0910 | 0x0911 | 0x1900) {
        return Ok(STANDARD_APDU);
    }

    // The routing length, where the mask places it.
    let resource = target.profile.remote_resource(ResourceName::MaxRoutingApduLength);

    let located = resource.and_then(|resource| Some((resource.location?, resource.length)));
    if located.is_none() && !in_any_case {
        return Ok(STANDARD_APDU);
    }

    let mut reported = None;

    if let Some((location, length)) = located {
        match target.read_resource(&location, length).await {
            Ok(bytes) => reported = Some(bytes),
            Err(error) if absent(error.kind) => {}
            Err(error) => return Err(error),
        }
    }

    // Else the device object's own length.
    let reported = match reported {
        Some(reported) => reported,
        None => match target.device.read_property(ObjectSelector::Index(0), MAX_APDU_LENGTH, 1, 1, 2).await {
            Ok(bytes) => bytes,
            Err(error) if absent(error.kind) => return Ok(STANDARD_APDU),
            Err(error) => return Err(error),
        },
    };

    let mut length = match reported[..] {
        [single] => u16::from(single),
        [high, low, ..] => u16::from_be_bytes([high, low]),
        [] => STANDARD_APDU,
    };

    // Line couplers of mask 0912 from manufacturer 0002 report 255 and
    // pass 56 octets.
    if length == 255 && descriptor == 0x0912 {
        let manufacturer = target.device.read_property(ObjectSelector::Index(0), MANUFACTURER_ID, 1, 1, 2).await;

        if matches!(manufacturer.as_deref(), Ok([0, 2])) {
            length = 56;
        }
    }

    Ok(if (STANDARD_APDU..=LONGEST_APDU).contains(&length) { length } else { STANDARD_APDU })
}

/// Whether the error represents an unavailable or denied resource that the caller
/// may skip.
fn absent(kind: AccessErrorKind) -> bool {
    matches!(
        kind,
        AccessErrorKind::ResourceUnavailable | AccessErrorKind::WriteProtected | AccessErrorKind::ResourceNotFound
    )
}

/// Management adapter restricted to the coupler services needed to read its routing
/// APDU limit.
struct Coupler<'a, D>(&'a mut D);

fn not_on_a_coupler<T>() -> AccessResult<T> {
    Err(AccessError::new(AccessErrorKind::Failed, "a coupler on the way is only asked for its properties"))
}

impl<D: DeviceManagement> DeviceManagement for Coupler<'_, D> {
    async fn connect(&mut self, _connectionless: bool, _credential: &Credential) -> AccessResult<ConnectionFacts> {
        not_on_a_coupler()
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.0.disconnect_coupler().await
    }

    fn is_connected(&self) -> bool {
        true
    }

    async fn synchronize(&mut self) -> AccessResult<()> {
        not_on_a_coupler()
    }

    async fn read_memory(&mut self, _: MemorySpace, _: u32, _: u32, _: bool) -> AccessResult<Vec<u8>> {
        not_on_a_coupler()
    }

    async fn write_memory(&mut self, _: MemorySpace, _: u32, _: &[u8], _: bool, _: bool) -> AccessResult<()> {
        not_on_a_coupler()
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        self.0.read_coupler_property(object, pid, start, count, element_size).await
    }

    async fn write_property(
        &mut self,
        _: ObjectSelector,
        _: u16,
        _: u16,
        _: u16,
        _: &[u8],
        _: bool,
    ) -> AccessResult<()> {
        not_on_a_coupler()
    }

    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription> {
        self.0.describe_coupler_property(object, pid).await
    }

    async fn control_property(&mut self, _: ObjectSelector, _: u16, _: &[u8]) -> AccessResult<u8> {
        not_on_a_coupler()
    }

    async fn function_property(&mut self, _: ObjectSelector, _: u16, _: &[u8], _: bool) -> AccessResult<Vec<u8>> {
        not_on_a_coupler()
    }

    async fn restart(&mut self) -> AccessResult<()> {
        not_on_a_coupler()
    }

    async fn master_reset(&mut self, _: u8, _: u8) -> AccessResult<u16> {
        not_on_a_coupler()
    }

    async fn authorize(&mut self, _: u32) -> AccessResult<u8> {
        not_on_a_coupler()
    }

    async fn write_tool_key(&mut self, _: [u8; 16]) -> AccessResult<()> {
        not_on_a_coupler()
    }

    async fn write_key(&mut self, _: u8, _: u32) -> AccessResult<u8> {
        not_on_a_coupler()
    }

    async fn read_adc(&mut self, _: u8, _: u8) -> AccessResult<u16> {
        not_on_a_coupler()
    }

    async fn delay(&mut self, milliseconds: u32) {
        self.0.delay(milliseconds).await;
    }
}

// ================================================================================
// The bounded access is the device's access
// ================================================================================

impl<D: DeviceManagement> DeviceManagement for Bounded<'_, D> {
    async fn connect(&mut self, connectionless: bool, credential: &Credential) -> AccessResult<ConnectionFacts> {
        let mut facts = self.inner.connect(connectionless, credential).await?;

        if self.bound
            && let Some(passed) = self.path_bound(facts.max_apdu).await
        {
            facts.max_apdu = facts.max_apdu.min(self.inner.limit_apdu(passed));
        }

        self.carried = facts.max_apdu;
        self.shortened = None;

        Ok(facts)
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.shortened = None;
        self.inner.disconnect().await
    }

    fn carried_apdu(&self) -> Option<u16> {
        self.shortened
    }

    fn envelope(&self) -> u16 {
        self.inner.envelope()
    }

    fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    async fn synchronize(&mut self) -> AccessResult<()> {
        self.inner.synchronize().await
    }

    async fn read_memory(
        &mut self,
        space: MemorySpace,
        address: u32,
        count: u32,
        extended: bool,
    ) -> AccessResult<Vec<u8>> {
        match self.inner.read_memory(space, address, count, extended).await {
            Err(error) if self.falls_back(extended, &error) => {
                self.inner.read_memory(space, address, count, extended).await
            }
            result => result,
        }
    }

    async fn write_memory(
        &mut self,
        space: MemorySpace,
        address: u32,
        data: &[u8],
        verify: bool,
        extended: bool,
    ) -> AccessResult<()> {
        match self.inner.write_memory(space, address, data, verify, extended).await {
            Err(error) if self.falls_back(extended, &error) => {
                self.inner.write_memory(space, address, data, verify, extended).await
            }
            result => result,
        }
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        // A type-addressed property service is the extended one.
        let extended = matches!(object, ObjectSelector::Type { .. });

        match self.inner.read_property(object, pid, start, count, element_size).await {
            Err(error) if self.falls_back(extended, &error) => {
                self.inner.read_property(object, pid, start, count, element_size).await
            }
            result => result,
        }
    }

    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        data: &[u8],
        verify: bool,
    ) -> AccessResult<()> {
        let extended = matches!(object, ObjectSelector::Type { .. });

        match self.inner.write_property(object, pid, start, count, data, verify).await {
            Err(error) if self.falls_back(extended, &error) => {
                self.inner.write_property(object, pid, start, count, data, verify).await
            }
            result => result,
        }
    }

    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription> {
        self.inner.describe_property(object, pid).await
    }

    async fn control_property(&mut self, object: ObjectSelector, pid: u16, data: &[u8]) -> AccessResult<u8> {
        self.inner.control_property(object, pid, data).await
    }

    async fn function_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        data: &[u8],
        read: bool,
    ) -> AccessResult<Vec<u8>> {
        self.inner.function_property(object, pid, data, read).await
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.inner.restart().await
    }

    async fn master_reset(&mut self, erase_code: u8, channel: u8) -> AccessResult<u16> {
        self.inner.master_reset(erase_code, channel).await
    }

    async fn authorize(&mut self, key: u32) -> AccessResult<u8> {
        self.inner.authorize(key).await
    }

    async fn write_tool_key(&mut self, key: [u8; 16]) -> AccessResult<()> {
        self.inner.write_tool_key(key).await
    }

    async fn write_key(&mut self, level: u8, key: u32) -> AccessResult<u8> {
        self.inner.write_key(level, key).await
    }

    async fn read_adc(&mut self, channel: u8, count: u8) -> AccessResult<u16> {
        self.inner.read_adc(channel, count).await
    }

    async fn delay(&mut self, milliseconds: u32) {
        self.inner.delay(milliseconds).await;
    }

    fn interface_apdu(&self) -> u16 {
        self.inner.interface_apdu()
    }

    fn interface_address(&self) -> Option<IndividualAddress> {
        self.inner.interface_address()
    }

    fn limit_apdu(&mut self, max_apdu: u16) -> u16 {
        self.carried = self.inner.limit_apdu(max_apdu);
        self.carried
    }

    fn limit_memory_services(&mut self, octets: Option<u16>) {
        self.inner.limit_memory_services(octets);
    }

    async fn accept_unacknowledged_frames(&mut self) {
        self.inner.accept_unacknowledged_frames().await;
    }

    async fn connect_coupler(&mut self, coupler: IndividualAddress) -> AccessResult<ConnectionFacts> {
        self.inner.connect_coupler(coupler).await
    }

    async fn read_coupler_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        self.inner.read_coupler_property(object, pid, start, count, element_size).await
    }

    async fn describe_coupler_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
    ) -> AccessResult<PropertyDescription> {
        self.inner.describe_coupler_property(object, pid).await
    }

    async fn disconnect_coupler(&mut self) -> AccessResult<()> {
        self.inner.disconnect_coupler().await
    }
}
