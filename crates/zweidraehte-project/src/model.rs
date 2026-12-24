//! Semantic model of the human-authored project document.
//!
//! These types retain source spans for diagnostics while expressing topology,
//! products, parameters, group memberships, and security intent independently
//! of product XML and mutable commissioning state.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::NonZeroU8;
use std::str::FromStr;

use thiserror::Error;
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSpan {
    pub start: usize,
    pub end: usize,
}

/// A name that the project grammar cannot express as an identifier.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("`{0}` is not a project identifier (start with a letter or `_`, then letters, digits, `_` or `-`)")]
pub struct InvalidIdentifier(String);

/// Check `id` against the project grammar's `identifier` rule: an ASCII
/// letter or `_`, followed by ASCII letters, digits, `_` or `-`.
fn identifier(id: String) -> Result<String, InvalidIdentifier> {
    let mut characters = id.chars();
    let starts = characters.next().is_some_and(|first| first.is_ascii_alphabetic() || first == '_');

    if starts && characters.all(|next| next.is_ascii_alphanumeric() || matches!(next, '_' | '-')) {
        Ok(id)
    } else {
        Err(InvalidIdentifier(id))
    }
}

// A project identifier type wraps a private `String` that satisfies the
// grammar's `identifier` rule, so that an identifier rendered into a project
// document parses back to the same name. Both identifier types share their
// whole surface; this macro writes it once.
macro_rules! project_identifier {
    ($(#[$attribute:meta])* $name:ident) => {
        $(#[$attribute])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(id: impl Into<String>) -> Result<Self, InvalidIdentifier> {
                identifier(id.into()).map(Self)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl FromStr for $name {
            type Err = InvalidIdentifier;

            fn from_str(id: &str) -> Result<Self, Self::Err> {
                Self::new(id)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        // Ordering and hashing are those of the wrapped string, so maps
        // keyed by the identifier can be queried with a borrowed name.
        impl std::borrow::Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }
    };
}

project_identifier!(
    /// The authored name of one device, unique within a project.
    ProjectDeviceId
);

project_identifier!(
    /// The authored name of one net, unique within a project.
    NetId
);

project_identifier!(
    /// The authored name of one space of the building, unique within a
    /// project. A device names its place by it, so the space can be renamed
    /// for the reader or moved in the building without touching its devices.
    SpaceId
);

// ================================================================================
// What a project says for its reader
// ================================================================================
//
// Names, descriptions, comments, the building and the names of group-address
// ranges document an installation. None of them reaches a device, so none may
// enter a device image, a programming record or a programming status.

/// The free text a project keeps of one of its parts. The identifier stays
/// the key everywhere else, so changing a label orphans nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Labels {
    pub name: Option<String>,
    pub description: Option<String>,
    pub comment: Option<String>,
}

/// Where one `keyword value` declaration stands, and its value within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeclarationSpans {
    pub declaration: SourceSpan,
    pub value: SourceSpan,
}

/// Where the attributes of a declaration stand in its body, so an editor can
/// change one of them and leave the rest as written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AttributeSpans {
    pub name: Option<DeclarationSpans>,
    pub description: Option<DeclarationSpans>,
    pub comment: Option<DeclarationSpans>,
    pub location: Option<DeclarationSpans>,
    pub central: Option<DeclarationSpans>,
    pub unfiltered: Option<DeclarationSpans>,
    /// The first item of the body, whatever it is. `None` for an empty body.
    pub first_item: Option<SourceSpan>,
}

macro_rules! space_kinds {
    ($($variant:ident = $spelling:literal),+ $(,)?) => {
        /// What a space of the building is: the kinds the KNX project schema
        /// has (`SpaceType_t`).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum SpaceKind {
            $($variant),+
        }

        impl SpaceKind {
            pub const ALL: &[Self] = &[$(Self::$variant),+];

            /// The spelling in the project language.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $spelling),+
                }
            }

            #[cfg(feature = "syntax")]
            pub(crate) fn from_spelling(spelling: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|kind| kind.as_str() == spelling)
            }
        }
    };
}

space_kinds! {
    Building = "building",
    BuildingPart = "building_part",
    Floor = "floor",
    Room = "room",
    DistributionBoard = "distribution_board",
    Stairway = "stairway",
    Corridor = "corridor",
    Area = "area",
    Ground = "ground",
    Segment = "segment",
}

/// One space as authored. Spaces nest in any order: a distribution board
/// stands in a room as well as in a building.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Space {
    pub id: SpaceId,
    pub kind: SpaceKind,
    pub labels: Labels,
    /// The space this one is in; `None` at the top of the building.
    pub parent: Option<SpaceId>,
    pub(crate) kind_span: SourceSpan,
    pub(crate) attributes: AttributeSpans,
    pub span: SourceSpan,
}

/// One space with everything in it, as an editor shows the building.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildingSpace {
    pub id: SpaceId,
    pub kind: SpaceKind,
    pub labels: Labels,
    /// The devices in this space itself, by address.
    pub devices: Vec<ProjectDeviceId>,
    pub spaces: Vec<BuildingSpace>,
}

/// A main group (`1`) or a middle group (`1/2`) of group addresses. A main
/// group orders before its middle groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupRange {
    main: u8,
    middle: Option<u8>,
}

impl GroupRange {
    /// `None` for a main group above 31 or a middle group above 7.
    pub const fn new(main: u8, middle: Option<u8>) -> Option<Self> {
        match middle {
            _ if main > 31 => None,
            Some(middle) if middle > 7 => None,
            _ => Some(Self { main, middle }),
        }
    }

    pub const fn main(self) -> u8 {
        self.main
    }

    pub const fn middle(self) -> Option<u8> {
        self.middle
    }
}

impl std::fmt::Display for GroupRange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.middle {
            Some(middle) => write!(formatter, "{}/{middle}", self.main),
            None => write!(formatter, "{}", self.main),
        }
    }
}

/// What a project says of a range of group addresses as such. A range needs
/// no address in it, and an address needs no declared range around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoredGroupRange {
    pub range: GroupRange,
    pub name: Option<String>,
    /// Whether couplers pass on every address in the range, as with
    /// [`Net::unfiltered`].
    pub unfiltered: bool,
    pub(crate) range_span: SourceSpan,
    pub(crate) name_span: Option<SourceSpan>,
    pub(crate) unfiltered_spans: Option<DeclarationSpans>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Medium {
    Tp1,
    Pl110,
    Rf,
    Ip,
}

/// Open-medium or routing domain shared by one authored segment.
///
/// Keeping the medium in the type prevents the commissioning compiler from
/// confusing the PL110 domain number, the six-octet RF domain and the
/// four-octet KNX/IP multicast address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DomainAddress {
    /// The PL110 domain number: the 8-bit address space of 03/02/03 §4.2.2,
    /// sent as two octets `[0, number]`.
    Pl(u8),
    Rf([u8; 6]),
    /// KNX/IP routing multicast address (the four-octet IP domain).
    Ip([u8; 4]),
}

impl std::fmt::Display for DomainAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pl(value) => write!(formatter, "{value:02X}"),
            Self::Rf(value) => {
                for (index, byte) in value.iter().enumerate() {
                    if index != 0 {
                        formatter.write_char(':')?;
                    }

                    write!(formatter, "{byte:02X}")?;
                }

                Ok(())
            }
            Self::Ip(value) => write!(formatter, "{}.{}.{}.{}", value[0], value[1], value[2], value[3]),
        }
    }
}

/// KNX/IP PID 51, split into its two semantic fields instead of exposing the
/// packed wire integer to project authors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectInstallationId {
    project: u16,
    installation: u8,
}

impl ProjectInstallationId {
    pub const fn new(project: u16, installation: u8) -> Option<Self> {
        if project <= 0x0fff && installation <= 0x0f { Some(Self { project, installation }) } else { None }
    }

    pub const fn encode(self) -> u16 {
        (self.project << 4) | self.installation as u16
    }

    pub const fn project(self) -> u16 {
        self.project
    }

    pub const fn installation(self) -> u8 {
        self.installation
    }
}

impl std::fmt::Display for ProjectInstallationId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}", self.project, self.installation)
    }
}

/// Shared values of one authored KNX/IP routing backbone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpLineConfiguration {
    pub project_installation_id: ProjectInstallationId,
    pub multicast_latency_tolerance_ms: Option<u16>,
    pub sync_latency_fraction: Option<u8>,
    /// Whether routing on this line is secured with the project's backbone
    /// key, where the line says. Every router on a line shares one
    /// multicast group and one backbone key, so this is the line's choice
    /// and not a device's: a device that routed plainly on a secure line
    /// would not be heard.
    pub routing: Option<IpServiceSecurity>,
}

impl IpLineConfiguration {
    /// The multicast latency tolerance (PID 95) of a KNX IP Secure network
    /// that configures none: 2000 ms, the default of the KNX IP Secure
    /// specification.
    pub const DEFAULT_MULTICAST_LATENCY_TOLERANCE_MS: u16 = 2000;
    /// The sync latency fraction (PID 96, DPT 5.001) of a network that
    /// configures none: 26/255, the 10.2 % a device has ex factory.
    pub const DEFAULT_SYNC_LATENCY_FRACTION: u8 = 26;

    /// The multicast latency tolerance of `line`'s secure network: its own,
    /// or the default. A device without a KNX/IP line passes `None`.
    pub fn multicast_latency_tolerance_ms_of(line: Option<&Self>) -> u16 {
        line.and_then(|line| line.multicast_latency_tolerance_ms)
            .unwrap_or(Self::DEFAULT_MULTICAST_LATENCY_TOLERANCE_MS)
    }

    /// The sync latency fraction of `line`'s secure network: its own, or the
    /// default. A device without a KNX/IP line passes `None`.
    pub fn sync_latency_fraction_of(line: Option<&Self>) -> u8 {
        line.and_then(|line| line.sync_latency_fraction).unwrap_or(Self::DEFAULT_SYNC_LATENCY_FRACTION)
    }

    /// The routing security of `line`: its own, or plain where it declares
    /// none. A device without a KNX/IP line, such as a KNXnet/IP interface
    /// on a twisted-pair line, routes on no line the project knows, and
    /// passes `None`.
    pub fn routing_of(line: Option<&Self>) -> IpServiceSecurity {
        line.and_then(|line| line.routing).unwrap_or(IpServiceSecurity::Plain)
    }
}

/// Desired configured IP assignment method (PID 55).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpAssignment {
    AutomaticDhcp,
    Fixed { address: [u8; 4], subnet_mask: [u8; 4], default_gateway: [u8; 4] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpServiceSecurity {
    Plain,
    Secure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpTunnellingUserBinding {
    pub user_id: NonZeroU8,
    pub address_index: u8,
}

/// Public IP Secure policy. Key bytes and password hashes deliberately live
/// in the project key store and never enter this inspectable topology value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpSecurityIntent {
    /// The routing security of the device's KNX/IP line
    /// ([`IpLineConfiguration::routing_of`]), resolved like the secure
    /// timing below so that a device carries everything it is loaded with.
    pub routing: IpServiceSecurity,
    pub device_management: IpServiceSecurity,
    pub tunnelling: IpServiceSecurity,
    pub multicast_latency_tolerance_ms: u16,
    pub sync_latency_fraction: u8,
    pub tunnelling_users: Vec<IpTunnellingUserBinding>,
}

/// Device-local portion of tool-managed KNX/IP configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpDeviceConfiguration {
    pub assignment: IpAssignment,
    pub multicast_ttl: u8,
    pub friendly_name: String,
    pub additional_individual_addresses: Vec<IndividualAddress>,
    pub security: Option<IpSecurityIntent>,
    /// User IDs whose pre-derived 16-byte password hashes must be resolved
    /// from the private project key store.
    pub password_users: Vec<NonZeroU8>,
}

/// Routing behavior configured on an address-zero topology coupler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CouplerRoutingPolicy {
    Filter,
    RouteAll,
    BlockAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CouplerRole {
    Line,
    Backbone,
}

/// Public, span-free view of one authored topology line: its main segment.
///
/// Parser spans remain private editor state. Commissioning consumers receive
/// only the values which can affect a device image or procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineTopology {
    pub area: u8,
    pub line: u8,
    pub medium: Medium,
    pub domain: Option<DomainAddress>,
    pub ip: Option<IpLineConfiguration>,
}

/// One segment of the installation: a line's main segment (number 0) or a
/// sub-segment behind a segment coupler.
///
/// The backbone is area 0, line 0; an area's main line is line 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SegmentRef {
    pub area: u8,
    pub line: u8,
    pub segment: u8,
}

impl SegmentRef {
    pub const BACKBONE: Self = Self { area: 0, line: 0, segment: 0 };

    pub fn main(area: u8, line: u8) -> Self {
        Self { area, line, segment: 0 }
    }

    pub fn is_main(&self) -> bool {
        self.segment == 0
    }
}

impl std::fmt::Display for SegmentRef {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}/{}", self.area, self.line, self.segment)
    }
}

/// Public, span-free view of one authored segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentTopology {
    pub at: SegmentRef,
    pub medium: Medium,
    pub domain: Option<DomainAddress>,
    /// The coupler connecting this segment to its parent: the line or
    /// backbone coupler (x.y.0) of a main segment, the declared coupler of a
    /// sub-segment. `None` for the backbone, and for a main segment whose
    /// coupler the project does not contain.
    pub router: Option<ProjectDeviceId>,
    /// IP line values, on a main segment only.
    pub ip: Option<IpLineConfiguration>,
}

// ================================================================================
// The authored topology as an editor shows it
// ================================================================================

/// One area as authored, with every line it declares, including lines
/// without devices. Unlike [`LineTopology`] and [`SegmentTopology`], which
/// carry what a download needs, this view carries what an editor shows and
/// edits: the names and the devices each container holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyArea {
    pub number: u8,
    pub name: String,
    pub lines: Vec<TopologyLine>,
}

/// One line as authored: its main segment's medium, domain and KNX/IP
/// values, the devices on its main segment and its sub-segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyLine {
    pub area: u8,
    pub number: u8,
    pub name: String,
    pub medium: Medium,
    pub domain: Option<DomainAddress>,
    pub ip: Option<IpLineConfiguration>,
    /// The devices on the main segment, by address.
    pub devices: Vec<ProjectDeviceId>,
    pub segments: Vec<TopologySegment>,
}

/// One sub-segment as authored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologySegment {
    pub at: SegmentRef,
    pub name: String,
    pub medium: Medium,
    pub domain: Option<DomainAddress>,
    /// The segment coupler, declared on the segment.
    pub coupler: ProjectDeviceId,
    /// The segment's other devices, by address.
    pub devices: Vec<ProjectDeviceId>,
}

/// What a coupler on the way connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterRole {
    /// An area's main line to the backbone (x.0.0).
    Backbone,
    /// A line to its area's main line (x.y.0).
    Line,
    /// A sub-segment to its line's main segment.
    Segment,
}

/// One coupler between two segments, and the direction in which a frame
/// from the tool to the target passes it: `downwards` from its primary
/// (parent) side to the segment it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathHop {
    pub router: ProjectDeviceId,
    pub role: RouterRole,
    /// The segment the router serves (its secondary side).
    pub segment: SegmentRef,
    pub downwards: bool,
}

/// The segments an individual address may be in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentLookup {
    /// A project device has the address; `candidates` is its segment.
    pub found: bool,
    pub candidates: Vec<SegmentRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TopologyError {
    #[error("the project has no device `{0}`")]
    UnknownDevice(ProjectDeviceId),
    #[error("area {area} is missing from the authored topology")]
    MissingArea { area: u8 },
    #[error("area {area} is declared more than once")]
    AmbiguousArea { area: u8 },
    #[error("area {area}, line {line} is missing from the authored topology")]
    MissingLine { area: u8, line: u8 },
    #[error("area {area}, line {line} is declared more than once")]
    AmbiguousLine { area: u8, line: u8 },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum NetSecurityPolicy {
    Plain,
    #[default]
    Automatic,
    Authentication,
    AuthenticationConfidentiality,
}

/// Desired KNX Data Secure application state for one device.
///
/// Product capability is deliberately not authored here: the referenced
/// MTXML is authoritative for whether the application supports Security IO.
/// This value records whether that capability is enabled in this project.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DataSecureMode {
    #[default]
    Disabled,
    Enabled,
}

impl DataSecureMode {
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectPriority {
    System,
    High,
    Alarm,
    Low,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObjectFlagOverrides {
    pub communication: Option<bool>,
    pub read: Option<bool>,
    pub write: Option<bool>,
    pub transmit: Option<bool>,
    pub update: Option<bool>,
    pub read_on_init: Option<bool>,
    pub priority: Option<ObjectPriority>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipRole {
    Primary,
    Additional,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMembership {
    pub net: NetId,
    pub role: MembershipRole,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectObjectConfiguration {
    pub com_object: u16,
    pub memberships: Vec<ObjectMembership>,
    pub flags: ObjectFlagOverrides,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ParamValue {
    Integer(i64),
    Float(f64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParameterAssignment {
    pub id: String,
    pub value: ParamValue,
    pub span: SourceSpan,
}

const SHA256_BYTES: usize = 32;
const PACKAGE_DIGEST_PREFIX: &str = "sha256:";

/// SHA-256 identity of the exact `.knxprod` bytes in the project-local store.
///
/// Project source accepts only the canonical text form. Store directory names
/// are a persistence detail and therefore cannot leak into the authored
/// selector.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectPackageId([u8; SHA256_BYTES]);

impl ProjectPackageId {
    pub const fn from_bytes(bytes: [u8; SHA256_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; SHA256_BYTES] {
        &self.0
    }
}

impl std::fmt::Debug for ProjectPackageId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::fmt::Display for ProjectPackageId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(PACKAGE_DIGEST_PREFIX)?;
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for ProjectPackageId {
    type Err = ProjectPackageIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let hexadecimal =
            value.strip_prefix(PACKAGE_DIGEST_PREFIX).ok_or_else(|| ProjectPackageIdError(value.to_owned()))?;
        if hexadecimal.len() != SHA256_BYTES * 2
            || !hexadecimal.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err(ProjectPackageIdError(value.to_owned()));
        }

        let mut digest = [0; SHA256_BYTES];
        for (index, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hexadecimal[index * 2..index * 2 + 2], 16).expect("validated hexadecimal byte");
        }
        Ok(Self(digest))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid project package ID {0:?}; expected canonical sha256:<64 lowercase hexadecimal digits>")]
pub struct ProjectPackageIdError(String);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProductReference {
    /// One exact catalogue leaf from one immutable package revision.
    Package { package: ProjectPackageId, catalog_item: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectDevice {
    pub id: ProjectDeviceId,
    pub labels: Labels,
    /// The space of the building the device is in.
    pub location: Option<SpaceId>,
    pub(crate) attributes: AttributeSpans,
    /// Whether automatic project operations and topology derivation include
    /// this device. Explicit single-device operations may still select it.
    pub active: bool,
    pub area: u8,
    pub line: u8,
    /// The segment of the line the device is on; 0 for its main segment.
    pub segment: u8,
    /// The medium of the device's segment.
    pub medium: Medium,
    pub product: ProductReference,
    pub address: IndividualAddress,
    /// Tool-owned KNX/IP configuration. Product-aware lowering decides from
    /// `ApplicationProgram/@IPConfig` whether this standard state is used.
    pub ip: Option<IpDeviceConfiguration>,
    /// Explicit routing behavior for a line or backbone coupler. Ordinary
    /// devices leave this absent; address-zero devices must declare it.
    pub routing: Option<CouplerRoutingPolicy>,
    pub serial: Option<[u8; 6]>,
    pub(crate) address_decl_span: SourceSpan,
    /// Where each of the additional addresses in [`Self::ip`] is written.
    pub(crate) additional_address_spans: Vec<SourceSpan>,
    pub(crate) serial_decl_span: Option<SourceSpan>,
    pub(crate) serial_value_span: Option<SourceSpan>,
    pub max_apdu: Option<u16>,
    pub data_secure: DataSecureMode,
    /// What the project keeps of the device on an RF line.
    pub rf: ProjectDeviceRf,
    pub parameters: Vec<ParameterAssignment>,
    /// Values of parameters that the others hide. They are kept for the time
    /// when the parameter is shown again, and nothing is loaded of them.
    pub inactive_parameters: Vec<ParameterAssignment>,
    pub objects: BTreeMap<u16, ProjectObjectConfiguration>,
    pub span: SourceSpan,
}

/// What a project keeps of a device on an RF line besides its product.
///
/// The acknowledge slots are project state, not something to derive: a
/// tool gives a receiving RF Multi device the lowest free slot of a net
/// when it starts to receive it, so which device holds which number
/// depends on the order the project was edited in. A device that loses
/// its slot by a renumbering has to be loaded again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectDeviceRf {
    /// The device repeats RF frames (`rf_retransmitter`).
    pub retransmitter: bool,
    /// The device repeats RF Multi frames for slow receivers
    /// (`rf_slow_resender`).
    pub slow_resender: bool,
    /// The acknowledge slot of each net the device receives in RF Multi,
    /// 1 to 63; slot 0 is the media coupler's (AN186).
    pub ack_slots: BTreeMap<NetId, u8>,
    /// Where the `rf_ack_slots` block is, so a tool that allocates slots
    /// rewrites that block and nothing else of the device.
    pub ack_slots_span: Option<SourceSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Net {
    pub id: NetId,
    /// Text for the reader. The stable identifier remains the key and
    /// mutable-state namespace, so changing this does not orphan security
    /// material or rewrite memberships.
    pub labels: Labels,
    pub address: GroupAddress,
    /// Canonical main/sub DPT spelling, for example `1.001`. `None` where
    /// the project does not say: nothing on the bus needs it, it only lets
    /// a check compare the net with the objects on it.
    pub dpt: Option<String>,
    /// Whether the net is a central function, one that a whole house or floor
    /// shares. It is a note for the reader and for an editor that copies
    /// devices: a copy is linked with the same net, not with one of its own.
    pub central: bool,
    /// Whether every filtering coupler passes the address on, even where the
    /// project knows of no device beyond it. That is for traffic the project
    /// cannot see, such as that of a visualization.
    ///
    /// This is what the net itself says. It is unfiltered as well when its
    /// group is; see `AuthoredProject::is_unfiltered`.
    pub unfiltered: bool,
    pub(crate) id_span: SourceSpan,
    pub(crate) dpt_span: Option<SourceSpan>,
    pub security: NetSecurityPolicy,
    /// Exact policy token, retained so an editor can change security without
    /// normalising the declaration or discarding its comments.
    pub security_span: SourceSpan,
    pub(crate) attributes: AttributeSpans,
    /// The net's `ga` declaration.
    pub(crate) address_decl_span: SourceSpan,
    pub(crate) address_span: SourceSpan,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSender {
    pub id: String,
    pub address: IndividualAddress,
    /// For unmanaged devices this is an operator assertion: `enabled`
    /// states that the sender both supports and currently uses Data Secure.
    pub data_secure: DataSecureMode,
    pub nets: Vec<NetId>,
    pub span: SourceSpan,
}

impl ProjectDevice {
    pub fn segment_ref(&self) -> SegmentRef {
        SegmentRef { area: self.area, line: self.line, segment: self.segment }
    }

    /// Topology role implied by the standardized address-zero convention.
    pub fn coupler_role(&self) -> Option<CouplerRole> {
        if self.address.device() != 0 {
            return None;
        }

        if self.address.line() == 0 { Some(CouplerRole::Backbone) } else { Some(CouplerRole::Line) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticLevel {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub level: DiagnosticLevel,
    pub message: String,
    pub span: SourceSpan,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_ids_follow_the_grammar_identifier_rule() {
        for valid in ["button", "_spare", "ta-10-2", "Relay_2"] {
            assert_eq!(valid.parse::<ProjectDeviceId>().expect("grammar identifier").as_str(), valid);
        }
        for invalid in ["", "2nd-button", "-button", "living room", "küche"] {
            assert!(ProjectDeviceId::new(invalid).is_err(), "{invalid:?} must be rejected");
        }
    }

    #[test]
    fn package_ids_round_trip_through_the_canonical_project_spelling() {
        let bytes = std::array::from_fn(|index| index as u8);
        let id = ProjectPackageId::from_bytes(bytes);
        let rendered = id.to_string();

        assert_eq!(rendered, "sha256:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        assert_eq!(rendered.parse::<ProjectPackageId>().expect("canonical digest parses"), id);
        assert_eq!(id.as_bytes(), &bytes);
        assert_eq!(format!("{id:?}"), rendered);
    }

    #[test]
    fn package_ids_reject_noncanonical_source_spellings() {
        for value in [
            "sha256:00",
            "sha256-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "SHA256:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "sha256:000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
        ] {
            assert!(value.parse::<ProjectPackageId>().is_err(), "{value:?} must be rejected");
        }
    }

    /// A device or net name renders into a project document as written, so
    /// each must satisfy the grammar's identifier rule to parse back.
    #[test]
    fn device_and_net_names_are_grammar_identifiers() {
        for valid in ["kitchen_switch", "_spare", "line-2"] {
            assert_eq!(ProjectDeviceId::new(valid).expect("valid device name").as_str(), valid);
            assert_eq!(valid.parse::<NetId>().expect("valid net name").as_str(), valid);
        }

        for invalid in ["", "2nd_floor", "kitchen switch", "light.1", "küche"] {
            assert!(ProjectDeviceId::new(invalid).is_err(), "{invalid:?} must be rejected as a device name");
            assert!(NetId::new(invalid).is_err(), "{invalid:?} must be rejected as a net name");
        }
    }
}
