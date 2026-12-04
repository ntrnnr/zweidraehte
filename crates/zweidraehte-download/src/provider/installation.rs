//! Installation choices for one device, independent of its target.
//!
//! Product-specific parsing resolves into this model. Key bytes and
//! mask-specific table positions deliberately do not: the host project store
//! and future installation frontends can feed the same builder boundary
//! without learning either concern.

use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_project::{CouplerRoutingPolicy, DomainAddress, IpAssignment, IpSecurityIntent, ProjectInstallationId};
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use zweidraehte_ets_files::product::ComObjectDef;

/// Exhaustive by design: a group link is either the object's primary address or an additional one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipRole {
    Primary,
    Additional,
}

/// One group address linked to one group object.
///
/// A device's memberships list every primary link before any additional one;
/// [`super::Device::new`] establishes that order.
///
/// Exhaustive by design: one group link is its address, object and role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectMembership {
    pub group_address: GroupAddress,
    /// The group object number (ASAP) as the product database numbers it.
    /// The selected association-table codec checks its wire width.
    pub com_object: u16,
    pub role: MembershipRole,
}

impl ObjectMembership {
    /// The link that defines the object's sending group address.
    pub fn primary(group_address: GroupAddress, com_object: u16) -> Self {
        Self { group_address, com_object, role: MembershipRole::Primary }
    }

    /// A further group address the object listens to.
    pub fn additional(group_address: GroupAddress, com_object: u16) -> Self {
        Self { group_address, com_object, role: MembershipRole::Additional }
    }
}

/// Installation intent for one group address. `Automatic` is resolved
/// only after the selected key sources are available.
///
/// Exhaustive by design: it mirrors the four net security choices of the project language.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NetSecurityPolicy {
    Plain,
    #[default]
    Automatic,
    Authentication,
    AuthenticationConfidentiality,
}

/// Effective typed value consumed by a product load-procedure `choose`.
///
/// These values remain distinct from [`EncodedParameter`], which is already
/// encoded for its target storage. A procedure branches on the semantic value
/// of the referenced ETS control, including a ref-specific default, rather
/// than on the bytes eventually patched into a base parameter.
///
/// Exhaustive by design: these are the value kinds a load-procedure condition compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcedureParameterValue {
    Signed(i64),
    Unsigned(u64),
    Boolean(bool),
    Text(String),
    Bytes(Vec<u8>),
}

/// Post-evaluation state of one parameter referenced by a product load
/// procedure.
///
/// Activity is explicit because an inactive selector has no value and skips
/// the whole `choose`. Omitting a selector and falling
/// back to its product default would therefore compile a different procedure.
///
/// Exhaustive by design: a selector is its activity and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcedureParameter {
    pub active: bool,
    pub value: ProcedureParameterValue,
}

pub use zweidraehte_ets_files::product::{MaterializedModule, MaterializedModuleArgument};

/// Exact group-routing image requested for one line or backbone coupler.
///
/// Filter addresses are derived from the complete active project topology,
/// not copied from one device's application program. Route-all and block-all
/// policies deliberately retain an empty set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupFilterConfiguration {
    pub policy: CouplerRoutingPolicy,
    pub addresses: BTreeSet<GroupAddress>,
}

impl GroupFilterConfiguration {
    /// A filter with `policy` and no explicitly passed group addresses.
    pub fn new(policy: CouplerRoutingPolicy) -> Self {
        Self { policy, addresses: BTreeSet::new() }
    }
}

/// Complete non-secret standard KNX/IP Parameter Object intent for a product
/// whose `ApplicationProgram/@IPConfig` is `Tool`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolManagedIpConfiguration {
    pub project_installation_id: ProjectInstallationId,
    pub assignment: IpAssignment,
    pub routing_multicast_address: [u8; 4],
    pub multicast_ttl: u8,
    pub friendly_name: String,
    pub additional_individual_addresses: Vec<IndividualAddress>,
    pub security: Option<IpSecurityIntent>,
    pub password_users: Vec<std::num::NonZeroU8>,
}

impl ToolManagedIpConfiguration {
    /// An unsecured interface without a friendly name, extra tunnelling
    /// addresses or password users.
    pub fn new(
        project_installation_id: ProjectInstallationId,
        assignment: IpAssignment,
        routing_multicast_address: [u8; 4],
        multicast_ttl: u8,
    ) -> Self {
        Self {
            project_installation_id,
            assignment,
            routing_multicast_address,
            multicast_ttl,
            friendly_name: String::new(),
            additional_individual_addresses: Vec::new(),
            security: None,
            password_users: Vec::new(),
        }
    }
}

// ================================================================================
// RF Multi
// ================================================================================

/// Expected acknowledgements for a group telegram transmitted or forwarded onto RF.
/// Separate 64-bit masks describe fast and slow receivers. Bit `n` represents slot
/// `n`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RfMultiAcknowledgers {
    /// An RF Ready device receives the address too: it is also sent as an
    /// RF Ready frame, which nobody acknowledges.
    pub ready: bool,
    pub fast: u64,
    pub slow: u64,
}

/// Acknowledgement behavior when a media coupler forwards a group telegram from RF
/// onto another medium.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RfMultiCoupling {
    pub acknowledges_fast: bool,
    pub acknowledges_slow: bool,
}

/// RF Multi acknowledgement and forwarding tables derived from the installation.
///
/// Each table is keyed by group address. The installation assigns receiver slots.
/// When programming the device, omit addresses absent from its address table or, for
/// a coupler, its filter table. Empty tables represent a device with no peers in its
/// RF domain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RfMultiTables {
    /// The slot, 0 to 63, in which the device acknowledges an address it
    /// receives.
    pub receive: BTreeMap<GroupAddress, u8>,
    /// Expected acknowledgements for the device's outgoing group addresses.
    pub transmit: BTreeMap<GroupAddress, RfMultiAcknowledgers>,
    /// A slow resender repeats the telegrams of RF Ready devices slowly,
    /// for receivers that hear nothing else: those devices, and per group
    /// address the slots of its slow receivers. It repeats only where
    /// both are given.
    pub ready_devices: BTreeSet<IndividualAddress>,
    pub slowly_repeated: BTreeMap<GroupAddress, u64>,
    /// Acknowledgement settings for a media coupler forwarding group traffic to and
    /// from RF.
    pub to_rf: BTreeMap<GroupAddress, RfMultiAcknowledgers>,
    pub from_rf: BTreeMap<GroupAddress, RfMultiCoupling>,
}

/// Non-secret topology and device-medium values required by medium and router masks.
///
/// The open-medium domain belongs to the authored RF line. Whether a device
/// is an RF Multi device is not here: its product says so
/// ([`super::Device::rf`]). KNX/IP values use the distinct `ip` aggregate. Keeping these values beside the structural configuration lets the
/// generic image compiler use project topology without leaking it into the
/// compiler input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopologyConfiguration {
    pub domain_address: Option<DomainAddress>,
    pub group_filter: Option<GroupFilterConfiguration>,
    pub ip: Option<ToolManagedIpConfiguration>,
    /// A PL110 repeater is among the devices in the device's domain.
    pub pl_repeater_in_domain: bool,
    /// The device itself is a PL110 repeater.
    pub pl_repeater: bool,
    /// Retransmitter setting for hardware that supports RF retransmission. `None`
    /// skips the configuration write on unsupported hardware.
    pub rf_retransmitter: Option<bool>,
    /// The sub-segment the device couples to its line, when it is a segment
    /// coupler.
    pub segment_coupler: Option<SegmentCouplerConfiguration>,
    /// Domain-wide RF settings used when building an RF Multi program.
    pub rf_multi: RfMultiTables,
}

/// The sub-segment behind a segment coupler.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SegmentCouplerConfiguration {
    /// The low octet of each individual address in the sub-segment, the
    /// coupler's own and every additional address included: the addresses
    /// its individual-address filter passes into the sub-segment.
    pub addresses: BTreeSet<u8>,
}

/// Authored security choices, before key sources are consulted.
///
/// Resolving key material consumes this intent and yields a
/// [`super::ResolvedKeyMaterial`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityIntent {
    /// Serial number that binds the device's FDSK and serial-number addressing.
    pub serial_number: Option<[u8; 6]>,
    /// Project-selected application-security state. Product capability is
    /// checked separately before lowering or touching the bus.
    pub data_secure_enabled: bool,
    pub net_security: BTreeMap<GroupAddress, NetSecurityPolicy>,
}

/// Installation choices supplied alongside checked product evaluation.
///
/// Encoded parameters and effective objects come exclusively from that
/// evaluation ([`EncodedConfiguration`]); callers cannot inject a second
/// product image through this input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationConfiguration {
    pub individual_address: IndividualAddress,
    /// Group links in any order; primary links are encoded first.
    pub object_memberships: Vec<ObjectMembership>,
    pub topology: TopologyConfiguration,
    /// Optional project-authored ceiling applied after live interface and
    /// target capability discovery. It can reduce chunks for a problematic
    /// target but cannot enable long frames. `None` leaves capability
    /// negotiation authoritative instead of silently forcing standard frames.
    pub max_apdu: Option<u16>,
    pub security: SecurityIntent,
}

impl InstallationConfiguration {
    /// An installation at `individual_address` with no links, topology,
    /// APDU ceiling or security choices.
    pub fn new(individual_address: IndividualAddress) -> Self {
        Self {
            individual_address,
            object_memberships: Vec::new(),
            topology: TopologyConfiguration::default(),
            max_apdu: None,
            security: SecurityIntent::default(),
        }
    }
}

/// The product-side result of evaluating one configured device.
///
/// [`super::encode`] produces these from a checked product evaluation.
/// Adapters holding an evaluation made elsewhere supply them directly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EncodedConfiguration {
    /// Stored parameter values in write order; a later entry for the same
    /// storage overwrites an earlier one.
    pub parameters: Vec<EncodedParameter>,
    /// The effective group-object roster.
    pub com_objects: Vec<ComObjectDef>,
    /// Typed values for the product parameters referenced by load-procedure
    /// choices. Storage bytes alone cannot preserve a `ParameterRef` override
    /// or distinguish numeric, text, Boolean, and opaque comparisons.
    pub procedure_parameters: BTreeMap<String, ProcedureParameter>,
}

/// A parameter value encoded for its target storage.
///
/// Distinct from the typed `zweidraehte_ets_files::runtime::model::ParameterValue`
/// an editor holds: this is the byte image the compiler patches.
///
/// Exhaustive by design: an encoded parameter is its identifier and bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedParameter {
    /// The parameter's full MTXML identifier.
    pub id: String,
    /// Raw bytes in device-memory order. For a `BinaryValue` restriction,
    /// an empty vector denotes native null: own the declared bytes while
    /// retaining their seed. An explicitly empty binary payload is padded
    /// to the declared width during product evaluation instead.
    pub value: Vec<u8>,
}
