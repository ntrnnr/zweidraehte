//! Device access and route limits shared by programming tasks.
//!
//! [`DeviceLink::perform`] runs a task. [`DeviceLink::open`] creates a target with
//! its management connection, mask profile and effective transfer limits. The link
//! also manages fast-reception windows for slow RF Multi receivers
//! ([`FastReception`]).
//!
//! A connection starts with the APDU limit supported by the interface and target.
//! For extended frames, each intervening coupler can impose a smaller routing limit.
//! Reuse known limits from [`PathCoupler::routing_apdu`], query previously unknown
//! couplers, and apply the smallest limit to each connection. Return new
//! observations in [`super::LoadOutcome::coupler_lengths`] so later tasks can reuse
//! them.
//!
//! An unanswered extended memory or property transfer may indicate that a coupler
//! dropped an oversized frame. Retry once with [`FALLBACK_APDU`] and retain that
//! reduced limit for the connection.

use std::collections::HashMap;
use std::sync::Arc;

use zweidraehte_proto::address::IndividualAddress;

use super::target::standard_routing_apdu_length;
use super::task::TaskRequest;
use crate::access::{
    AccessError, AccessErrorKind, AccessResult, ConnectionFacts, CouplerAccess, Credential, DeviceManagement,
    FastReception, InterfaceControl, MemorySpace, ObjectSelector, PropertyDescription, RfFrames, RfWay, Tool,
    ToolAccess,
};
use crate::interp::{PropertyTypes, Session, Target};
use crate::path::PathCoupler;
use crate::profile::{DeviceProfile, LOCKED_MASK_VERSION};

/// The APDU length of a standard frame, which every coupler passes on.
pub(super) const STANDARD_APDU: u16 = 15;
/// The longest APDU an extended frame carries.
pub(super) const LONGEST_APDU: u16 = 254;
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

/// The device object's serial number property.
const SERIAL_NUMBER: u16 = 11;

/// The APDU length a connection of longer frames falls back to when an
/// extended service fails on it.
const FALLBACK_APDU: u16 = 40;

// ================================================================================
// A device access whose connections are bounded by the path
// ================================================================================

/// Management access to one device through a route. Each connection observes the
/// APDU limits of the intervening couplers. The link implements the same
/// device-access interface as its underlying transport.
pub struct DeviceLink<'a, D> {
    inner: &'a mut D,
    /// The device the link leads to and how the tool reaches it.
    request: TaskRequest<'a>,
    /// The couplers still on the way: the request's, until the tool
    /// connects to the device itself.
    couplers: &'a [PathCoupler],
    /// Master Data's property types, built when the first target needs
    /// them and shared by every target of the task.
    property_types: Option<Arc<PropertyTypes>>,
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
    /// Whether connections are bounded. The connection that follows
    /// address programming is not.
    pub(super) bound: bool,
    /// Maximum service APDU size on the open connection.
    carried: u16,
    /// Reduced service APDU limit after fallback. Unset while the negotiated size is
    /// still in use.
    shortened: Option<u16>,
    /// Fast-reception timing state for the target device.
    reception: FastReception,
    /// RF route and frame-format choices for discovery and connections. Direct radio
    /// communication within the target's domain requires no coupler commands.
    pub(super) way: RfWay,
    /// Whether this task has already opened a bounded transport connection. The
    /// first such connection configures the couplers for the task. Earlier
    /// connectionless requests do not count.
    connected_before: bool,
    /// Whether the task tells the coupler for itself at all, beside what
    /// each connection tells it.
    tells_for_task: bool,
}

impl<'a, D: ToolAccess> DeviceLink<'a, D> {
    /// Create a device link from the target and route in `request` and the
    /// management services in `device`.
    pub fn new(device: &'a mut D, request: TaskRequest<'a>) -> Self {
        Self::with_tool(device, request, Tool::of(request.local, &request.path.couplers))
    }

    /// The same way for a tool that is what `tool` says. Whether its
    /// interface is an RF Multi one the interface says itself.
    pub(super) fn with_tool(inner: &'a mut D, request: TaskRequest<'a>, tool: Tool) -> Self {
        let tool = Tool { multi: inner.rf_multi_interface(), ..tool };
        let device = request.device;
        let couplers = &request.path.couplers[..];

        Self {
            inner,
            request,
            couplers,
            property_types: None,
            // The project's ceiling for the device holds whatever the
            // path carries.
            ceiling: device.max_apdu,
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
            bound: true,
            carried: STANDARD_APDU,
            shortened: None,
            reception: FastReception::of(device.rf.receives_slowly()),
            way: RfWay::new(couplers, device, tool),
            connected_before: false,
            tells_for_task: true,
        }
    }

    /// The device the link leads to, and how the tool reaches it.
    pub(super) fn request(&self) -> TaskRequest<'a> {
        self.request
    }

    /// The tool is what `tool` says, for a task that knows more of it
    /// than the request does. Said before the first connection: the way
    /// starts over.
    pub(super) fn use_tool(&mut self, tool: Tool) {
        let tool = Tool { multi: self.inner.rf_multi_interface(), ..tool };

        self.way = RfWay::new(self.couplers, self.request.device, tool);
    }

    /// Apply product-specific communication quirks before the first bus request.
    /// Apply mask-dependent quirks later, once [`Target::new`] has identified the
    /// device.
    pub(super) async fn prepare_bus(&mut self, quirks: &crate::QuirkSet) {
        if quirks.applies(crate::Quirk::UnacknowledgedFramesAccepted) {
            self.inner.accept_unacknowledged_frames().await;
        }
    }

    /// The task tells a media coupler only what each of its connections
    /// tells it: a comparison, which reads a device as the load before it
    /// left the coupler.
    pub(super) fn tell_per_connection_only(&mut self) {
        self.tells_for_task = false;
    }

    /// The device was made an RF Multi device ([`RfWay::made_multi`]).
    pub(super) async fn made_multi(&mut self) -> AccessResult<()> {
        self.way.made_multi(self.inner).await
    }

    /// Before the task works on the device ([`RfWay::before_device_work`]).
    pub(super) async fn before_device_work(&mut self) {
        self.way.before_device_work(self.inner).await;
    }

    /// Select the route frame format on an RF Multi interface ([`RfWay::say_way`]).
    pub(super) async fn say_way(&mut self) -> AccessResult<()> {
        self.way.say_way(self.inner).await
    }

    /// Open a connection with `credential`. Use `known_by` to wake a slow receiver
    /// first. A secure device can require its key for the wake request even when the
    /// subsequent connection uses plaintext.
    async fn open_connection(
        &mut self,
        connectionless: bool,
        credential: &Credential,
        known_by: &Credential,
    ) -> AccessResult<ConnectionFacts> {
        // A bounded connection is a task's own: the way is told how to send
        // to this device before it, and passes the command that wakes a
        // slow receiver. The session that configures a device's address is
        // not bounded; what it is told was told while the device was found.
        let first = self.bound && !connectionless && !std::mem::replace(&mut self.connected_before, true);
        let mut frames =
            self.way.before_connection(self.inner, !self.bound, connectionless, first, self.tells_for_task).await?;
        self.way.say_connection(self.inner, frames).await?;

        // A slow receiver that heard the command in fast frames is then
        // spoken to fast.
        if self.reception.wake_through(self.inner, known_by, self.bound.then_some(&self.way)).await
            && frames == Some(RfFrames::Slow)
        {
            frames = Some(RfFrames::Fast);
        }

        self.way.say_connection(self.inner, frames).await?;

        // An RF Multi program the way said nothing for is tried once more
        // in RF Ready frames where it does not answer: it may be an RF
        // Ready device still.
        let mut facts = match self.inner.connect(connectionless, credential).await {
            Err(error) if error.kind == AccessErrorKind::DeviceNotFound && self.way.retried_in_ready(first) => {
                self.way.say_connection(self.inner, Some(RfFrames::Ready)).await?;
                self.inner.connect(connectionless, credential).await?
            }
            connected => connected?,
        };

        self.reception.opened(known_by);

        if self.bound
            && let Some(passed) = self.path_bound(facts.max_apdu).await
        {
            facts.max_apdu = facts.max_apdu.min(self.inner.limit_apdu(passed));
        }

        self.carried = facts.max_apdu;
        self.shortened = None;

        Ok(facts)
    }

    // ================================================================================
    // Before the mask is known
    // ================================================================================

    /// Ask the device behind the fresh connection `facts` describes how it is
    /// managed, for a connection that has no profile of the device at hand
    /// ([`crate::interp::management_style`]). Every connection to a device
    /// whose mask leaves the style to it asks, whatever it is opened for.
    ///
    /// Returns the profile the descriptor names, for what else such a
    /// connection owes the device.
    pub(super) async fn ask_management_style(&mut self, facts: ConnectionFacts) -> Option<DeviceProfile> {
        // A mask version that needs more than its descriptor to be told apart
        // names no style of its own.
        if crate::profile::mask_has_variants(facts.descriptor) {
            return None;
        }

        let mask = crate::profile::mask_id(facts.descriptor, None);
        let profile = crate::build::device_profile(self.request.master_data, &mask, self.request.device).ok()?;
        crate::interp::management_style(self, &profile, facts.max_apdu).await;

        Some(profile)
    }

    /// The device object's serial number, where the device has one. Security
    /// reconciliation reads it before the mask is known; later stages read the
    /// mask's serial-number resource.
    pub(super) async fn device_object_serial(&mut self) -> Result<Option<[u8; 6]>, super::LoadError> {
        match self.read_property(ObjectSelector::Index(0), SERIAL_NUMBER, 1, 1, 6).await {
            Ok(bytes) => Ok(bytes.try_into().ok()),
            Err(error) if matches!(error.kind, AccessErrorKind::ResourceUnavailable | AccessErrorKind::ValueVoid) => {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    // ================================================================================
    // From a connection to a known device
    // ================================================================================

    /// Master Data's property types.
    pub(super) fn property_types(&mut self) -> Arc<PropertyTypes> {
        let master_data = self.request.master_data;

        self.property_types.get_or_insert_with(|| Arc::new(PropertyTypes::from_master_data(master_data))).clone()
    }

    /// The profile of the device the fresh connection `facts` describes
    /// reached: its exact mask is asked for, and Master Data and the
    /// configured device's program say what that mask can do.
    ///
    /// # Errors
    ///
    /// A failed read of the mask's variant, and [`LoadError::Profile`]
    /// where Master Data holds no profile for the mask.
    ///
    /// [`LoadError::Profile`]: super::LoadError::Profile
    pub(super) async fn identify(&mut self, facts: ConnectionFacts) -> Result<DeviceProfile, super::LoadError> {
        let mask = crate::interp::device_mask_id(self, facts).await?;

        crate::build::device_profile(self.request.master_data, &mask, self.request.device)
            .map_err(|source| super::LoadError::Profile { mask, source })
    }

    /// The target a task works on, from the connection `facts` describes
    /// to a device of `profile`. The device is asked how it is managed
    /// where its mask leaves that to it, and a secured `session` agrees on
    /// its sequence number, in that order: the question is asked in plain.
    pub(super) async fn settle(
        &mut self,
        facts: ConnectionFacts,
        profile: DeviceProfile,
        session: Session,
    ) -> Result<Target<'_, Self>, super::LoadError> {
        let management_style = crate::interp::management_style(self, &profile, facts.max_apdu).await;

        if session.is_secure() {
            self.synchronize().await?;
        }

        Ok(self.adopt(facts, profile, session.managed(management_style)))
    }

    /// Construct a target from the open connection, its reported capabilities and
    /// the resolved device profile.
    pub(super) fn adopt(
        &mut self,
        facts: ConnectionFacts,
        profile: DeviceProfile,
        mut session: Session,
    ) -> Target<'_, Self> {
        session.connected(facts);

        let property_types = self.property_types();

        Target::new(self, profile, property_types, session)
    }

    /// Connect to the device as `session` is secured, identify it and hand
    /// back the target a task works on ([`Self::identify`],
    /// [`Self::settle`]).
    ///
    /// # Errors
    ///
    /// The step that failed, with what the connection reported where it
    /// stood by then: a task records the frame length it carried whatever
    /// became of it afterwards.
    pub(super) async fn open(&mut self, session: Session) -> Result<Target<'_, Self>, OpenFailure> {
        let facts = self
            .connect(false, session.credential())
            .await
            .map_err(|error| OpenFailure { error: error.into(), connected: None })?;
        let failed = |error| OpenFailure { error, connected: Some(facts) };
        let profile = self.identify(facts).await.map_err(failed)?;

        self.settle(facts, profile, session).await.map_err(failed)
    }

    /// Open a plain connection without a transport connection to a device
    /// that holds the key of `known_by`.
    pub(super) async fn connect_in_plain(&mut self, known_by: &Credential) -> AccessResult<ConnectionFacts> {
        self.open_connection(true, &Credential::Plain, known_by).await
    }

    /// Leave a slow receiver awake as it is when the open connection is
    /// closed ([`FastReception::keep`]).
    pub(super) fn keep_awake(&mut self) {
        self.reception.keep();
    }

    /// Close the connection a task that failed left open, as a completed
    /// task leaves none.
    pub(super) async fn close_after(&mut self, failed: bool) {
        if failed && self.inner.is_connected() {
            let _ = self.disconnect().await;
        }
    }

    /// Reduce the APDU limit and retry after a failed extended service. An explicit
    /// device refusal does not trigger a retry. Once the service limit reaches
    /// [`FALLBACK_APDU`] or less, keep the current limit.
    fn falls_back(&mut self, extended: bool, error: &AccessError) -> bool {
        if !extended
            || !matches!(error.kind, AccessErrorKind::Failed | AccessErrorKind::MemoryRefused)
            || self.carried <= FALLBACK_APDU
        {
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
                None if self.way.by_radio() => continue,
                None => unknown.push(coupler),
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
            self.lengths.insert(coupler.address, passes);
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

    /// Read the coupler's routing APDU limit, under its tool key where it has
    /// one. An unreachable coupler imposes no limit. If the coupler responds but
    /// cannot provide a routing limit, assume standard frames.
    async fn ask(&mut self, coupler: &PathCoupler) -> u16 {
        let credential = coupler.tool_key.map_or(Credential::Plain, |key| Credential::secure(key, None));
        let coupler = coupler.address;

        let Ok(facts) = self.inner.connect_coupler(coupler, &credential).await else { return LONGEST_APDU };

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
        // A secured coupler whose key the project does not have withholds its
        // mask, and Master Data says nothing about it. Every coupler that can
        // be secured keeps its lengths at the standard places.
        if facts.descriptor == LOCKED_MASK_VERSION {
            return standard_routing_apdu_length(&mut Coupler(&mut *self.inner)).await;
        }

        let mask = crate::profile::mask_id(facts.descriptor, None);
        let profile = DeviceProfile::from_master_data(self.request.master_data, &mask, 0, Vec::new())
            .map_err(|error| AccessError::new(AccessErrorKind::Failed, format!("profile of mask {mask}: {error}")))?;
        let property_types = self.property_types();

        let mut session = Session::new(Credential::Plain);
        session.connected(facts);

        // The rules about couplers are the ones the task's device came with.
        let quirks = &self.request.device.quirks;

        let mut access = Coupler(&mut *self.inner);
        let mut target = Target::new(&mut access, profile, property_types, session);
        target.routing_apdu_length(quirks, true).await
    }
}

/// A connection that did not become a target ([`DeviceLink::open`]).
#[derive(Debug)]
pub(super) struct OpenFailure {
    pub(super) error: super::LoadError,
    /// Capabilities reported by the connection, or `None` if it never opened.
    pub(super) connected: Option<ConnectionFacts>,
}

impl From<OpenFailure> for super::LoadError {
    fn from(failure: OpenFailure) -> Self {
        failure.error
    }
}

// ================================================================================
// What a coupler passes on
// ================================================================================

/// Management adapter restricted to the coupler services needed to read its routing
/// APDU limit.
struct Coupler<'a, D>(&'a mut D);

fn not_on_a_coupler<T>() -> AccessResult<T> {
    Err(AccessError::new(AccessErrorKind::Failed, "a coupler on the way is only asked for its properties"))
}

impl<D: ToolAccess> DeviceManagement for Coupler<'_, D> {
    async fn connect(&mut self, _connectionless: bool, _credential: &Credential) -> AccessResult<ConnectionFacts> {
        not_on_a_coupler()
    }

    /// A coupler on the way is asked in standard frames, which nothing
    /// narrows.
    fn limit_apdu(&mut self, max_apdu: u16) -> u16 {
        max_apdu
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

    async fn keep_fast_reception(&mut self, _: u8, _: &Credential) -> AccessResult<()> {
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

impl<D: ToolAccess> DeviceManagement for DeviceLink<'_, D> {
    async fn connect(&mut self, connectionless: bool, credential: &Credential) -> AccessResult<ConnectionFacts> {
        self.open_connection(connectionless, credential, credential).await
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.shortened = None;
        let closed = self.inner.disconnect().await;
        self.reception.release(self.inner).await;

        closed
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

    async fn keep_fast_reception(&mut self, seconds: u8, credential: &Credential) -> AccessResult<()> {
        self.inner.keep_fast_reception(seconds, credential).await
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

    async fn switch_to_direct(&mut self, serial: [u8; 6], credential: &Credential) -> bool {
        let switched = self.inner.switch_to_direct(serial, credential).await;

        // A connection to the device itself passes no coupler.
        if switched {
            self.couplers = &[];
        }

        switched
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
}

impl<D: ToolAccess> InterfaceControl for DeviceLink<'_, D> {
    fn interface_apdu(&self) -> u16 {
        self.inner.interface_apdu()
    }

    fn interface_address(&self) -> Option<IndividualAddress> {
        self.inner.interface_address()
    }

    fn rf_multi_interface(&self) -> bool {
        self.inner.rf_multi_interface()
    }

    async fn set_interface_frames(&mut self, frames: RfFrames) -> AccessResult<()> {
        self.inner.set_interface_frames(frames).await
    }
}

impl<D: ToolAccess> CouplerAccess for DeviceLink<'_, D> {
    async fn set_rf_coupler_frames(
        &mut self,
        coupler: IndividualAddress,
        unicast: Option<RfFrames>,
        broadcast: Option<RfFrames>,
    ) -> AccessResult<()> {
        self.inner.set_rf_coupler_frames(coupler, unicast, broadcast).await
    }

    async fn connect_coupler(
        &mut self,
        coupler: IndividualAddress,
        credential: &Credential,
    ) -> AccessResult<ConnectionFacts> {
        self.inner.connect_coupler(coupler, credential).await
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
