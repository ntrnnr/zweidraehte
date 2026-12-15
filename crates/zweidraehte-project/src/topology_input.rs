//! Topology values as an operator enters them, read into the values a
//! project holds.
//!
//! Every frontend that lets somebody author topology (the loader's `add`
//! flags, the terminal editor's forms) reads the same texts the same way,
//! by the rules the project grammar applies to the same values, so a value
//! that is accepted at the prompt is one the project file accepts too. The
//! texts are the project file's: an RF domain is `00:FA:12:34:56:78`, a
//! PL110 domain two hexadecimal digits, a KNX/IP domain a multicast
//! address, a project and installation `PROJECT.INSTALLATION`, a tunnelling
//! user `USER:ADDRESS_INDEX`.
//!
//! What a value means for its place (whether the line it is on takes it,
//! whether the device's product wants it) is not judged here; rendering and
//! the project's validation do that.

use std::num::NonZeroU8;

use thiserror::Error;
use zweidraehte_proto::address::IndividualAddress;

use crate::model::{
    CouplerRoutingPolicy, DomainAddress, IpAssignment, IpDeviceConfiguration, IpLineConfiguration, IpSecurityIntent,
    IpServiceSecurity, IpTunnellingUserBinding, Medium, ProjectInstallationId,
};

/// A topology value that could not be read, with what was wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct TopologyInputError(pub String);

fn invalid(message: impl Into<String>) -> TopologyInputError {
    TopologyInputError(message.into())
}

impl DomainAddress {
    /// Read the domain address of a `medium` segment as the project file
    /// writes it. TP1 has none.
    pub fn parse(medium: Medium, input: &str) -> Result<Self, &'static str> {
        match medium {
            Medium::Pl110 => {
                if input.len() != 2 || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err("PL110 domain address must be two hexadecimal digits");
                }

                Ok(Self::Pl(u8::from_str_radix(input, 16).map_err(|_| "invalid PL110 domain address")?))
            }
            Medium::Rf => {
                if !input.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b':') {
                    return Err("RF domain address may contain only hexadecimal digits and colons");
                }

                let compact = input.replace(':', "");
                if compact.len() != 12 {
                    return Err("RF domain address must contain twelve hexadecimal digits");
                }

                let mut domain = [0; 6];

                for (index, byte) in domain.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16)
                        .map_err(|_| "invalid RF domain address")?;
                }

                Ok(Self::Rf(domain))
            }
            Medium::Ip => Ok(Self::Ip(parse_ipv4(input)?)),
            Medium::Tp1 => Err("TP1 lines cannot declare a domain address"),
        }
    }
}

/// The KNXnet/IP routing multicast address, 224.0.23.12, the one IANA
/// registered for KNX, which a KNX/IP line uses unless it is given
/// another.
pub const STANDARD_ROUTING_MULTICAST: DomainAddress = DomainAddress::Ip([224, 0, 23, 12]);

#[cfg(feature = "storage")]
impl DomainAddress {
    /// A domain address for a new `medium` segment, as a KNX tool proposes
    /// one: the standard routing multicast address for KNX/IP, a random
    /// commissioned RF domain or PL110 domain number that none of `taken`
    /// uses, none for TP1. The operator may still change it.
    pub fn propose(medium: Medium, taken: &[DomainAddress]) -> Result<Option<Self>, TopologyInputError> {
        let random = |bytes: &mut [u8]| {
            getrandom::fill(bytes).map_err(|error| invalid(format!("no random source for a domain address: {error}")))
        };

        match medium {
            Medium::Tp1 => Ok(None),
            Medium::Ip => Ok(Some(STANDARD_ROUTING_MULTICAST)),
            Medium::Rf => loop {
                let mut domain = [0; 6];
                random(&mut domain)?;

                let domain = Self::Rf(domain);
                if !matches!(domain, Self::Rf([0, 0, 0, 0, 0, 0]) | Self::Rf([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
                    && !taken.contains(&domain)
                {
                    return Ok(Some(domain));
                }
            },
            Medium::Pl110 => {
                let free: Vec<u8> = (0..=u8::MAX).filter(|number| !taken.contains(&Self::Pl(*number))).collect();

                if free.is_empty() {
                    return Err(invalid("every PL110 domain number is in use"));
                }

                let mut pick = [0; 2];
                random(&mut pick)?;

                Ok(Some(Self::Pl(free[usize::from(u16::from_le_bytes(pick)) % free.len()])))
            }
        }
    }
}

/// Read a dotted IPv4 address.
pub fn parse_ipv4(input: &str) -> Result<[u8; 4], &'static str> {
    input.parse::<std::net::Ipv4Addr>().map(|address| address.octets()).map_err(|_| "invalid IPv4 address")
}

/// The domain of a `medium` segment from an optional text: required on
/// PL110, RF and KNX/IP, refused on TP1. An empty text counts as none.
pub fn parse_domain(medium: Medium, input: Option<&str>) -> Result<Option<DomainAddress>, TopologyInputError> {
    let input = input.map(str::trim).filter(|input| !input.is_empty());

    match (medium, input) {
        (Medium::Tp1, None) => Ok(None),
        (Medium::Tp1, Some(_)) => Err(invalid("TP1 has no domain address")),
        (_, Some(input)) => DomainAddress::parse(medium, input).map(Some).map_err(invalid),
        (Medium::Pl110, None) => Err(invalid("PL110 needs its domain number, two hexadecimal digits")),
        (Medium::Rf, None) => Err(invalid("RF needs its domain address, six hexadecimal octets")),
        (Medium::Ip, None) => Err(invalid("KNX/IP needs its routing multicast address as its domain")),
    }
}

/// `PROJECT.INSTALLATION`, project 0..4095 and installation 0..15: the
/// KNX/IP project and installation identifier (PID 51) of a KNX/IP line.
pub fn parse_project_installation_id(input: &str) -> Result<ProjectInstallationId, TopologyInputError> {
    const WHAT: &str = "the KNX/IP project and installation ID (PID 51): the project 0..4095 and the installation \
                        0..15, separated by a dot, like 1.0";

    let input = input.trim();
    if input.is_empty() {
        return Err(invalid(format!("a KNX/IP line needs {WHAT}")));
    }

    let not = || invalid(format!("`{input}` is not {WHAT}"));
    let (project, installation) = input.split_once('.').ok_or_else(not)?;
    let project = project.parse::<u16>().map_err(|_| not())?;
    let installation = installation.parse::<u8>().map_err(|_| not())?;
    ProjectInstallationId::new(project, installation).ok_or_else(not)
}

/// An IP user ID, 1..255; user 0 is reserved.
pub fn parse_ip_user(input: &str) -> Result<NonZeroU8, TopologyInputError> {
    let value = input.trim().parse::<u8>().map_err(|_| invalid("an IP user ID is a number 1..255"))?;
    NonZeroU8::new(value).ok_or_else(|| invalid("IP user ID zero is reserved"))
}

/// `USER:ADDRESS_INDEX`: the tunnelling user and the index of the
/// additional address it tunnels on.
pub fn parse_tunnelling_user(input: &str) -> Result<IpTunnellingUserBinding, TopologyInputError> {
    let (user, address_index) =
        input.trim().split_once(':').ok_or_else(|| invalid("a tunnelling user is written `USER:ADDRESS_INDEX`"))?;
    let user_id = parse_ip_user(user)?;
    let address_index = address_index.parse::<u8>().map_err(|_| invalid("an address index is a number 0..255"))?;

    Ok(IpTunnellingUserBinding { user_id, address_index })
}

/// `routing` belongs to a topology coupler, at device address 0, and the
/// coupler has to have it.
pub fn check_routing(
    address: IndividualAddress,
    routing: Option<CouplerRoutingPolicy>,
) -> Result<(), TopologyInputError> {
    match (address.device() == 0, routing) {
        (true, None) => Err(invalid(format!("{address} is a coupler and needs a `routing` policy"))),
        (false, Some(_)) => Err(invalid(format!("`routing` is only for a coupler at device address 0, not {address}"))),
        _ => Ok(()),
    }
}

/// The values of a line's KNX/IP side from their texts: the project and
/// installation are required, the secure timing values and the routing
/// security are optional.
pub fn ip_line(
    project_installation_id: &str,
    multicast_latency_tolerance_ms: Option<u16>,
    sync_latency_fraction: Option<u8>,
    routing: Option<IpServiceSecurity>,
) -> Result<IpLineConfiguration, TopologyInputError> {
    Ok(IpLineConfiguration {
        project_installation_id: parse_project_installation_id(project_installation_id)?,
        multicast_latency_tolerance_ms,
        sync_latency_fraction,
        routing,
    })
}

/// How a KNX/IP device gets its IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpAssignmentKind {
    Dhcp,
    Fixed,
}

/// A KNX/IP device's own values as entered, each optional until they are
/// put together into an [`IpDeviceConfiguration`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpDeviceInput {
    pub assignment: Option<IpAssignmentKind>,
    pub ip_address: Option<[u8; 4]>,
    pub subnet_mask: Option<[u8; 4]>,
    pub default_gateway: Option<[u8; 4]>,
    pub multicast_ttl: Option<u8>,
    pub friendly_name: Option<String>,
    pub additional_addresses: Vec<IndividualAddress>,
    pub device_management: Option<IpServiceSecurity>,
    pub tunnelling: Option<IpServiceSecurity>,
    pub password_users: Vec<NonZeroU8>,
    pub tunnelling_users: Vec<IpTunnellingUserBinding>,
}

impl IpDeviceInput {
    /// The values of `configuration`, to edit them.
    pub fn from_configuration(configuration: &IpDeviceConfiguration) -> Self {
        let (assignment, ip_address, subnet_mask, default_gateway) = match configuration.assignment {
            IpAssignment::AutomaticDhcp => (IpAssignmentKind::Dhcp, None, None, None),
            IpAssignment::Fixed { address, subnet_mask, default_gateway } => {
                (IpAssignmentKind::Fixed, Some(address), Some(subnet_mask), Some(default_gateway))
            }
        };

        let security = configuration.security.as_ref();

        Self {
            assignment: Some(assignment),
            ip_address,
            subnet_mask,
            default_gateway,
            multicast_ttl: Some(configuration.multicast_ttl),
            friendly_name: Some(configuration.friendly_name.clone()),
            additional_addresses: configuration.additional_individual_addresses.clone(),
            device_management: security.map(|security| security.device_management),
            tunnelling: security.map(|security| security.tunnelling),
            password_users: configuration.password_users.clone(),
            tunnelling_users: security.map(|security| security.tunnelling_users.clone()).unwrap_or_default(),
        }
    }

    /// Whether no value was entered: the device then holds no KNX/IP
    /// configuration of the tool's.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Put the values together, or `None` where none was entered.
    ///
    /// A fixed address needs its address, mask and gateway, which DHCP
    /// refuses; the multicast TTL and the friendly name are required. The
    /// device management and tunnelling securities come together or not at
    /// all, and with them the routing security and secure timing of the
    /// line the device's KNX/IP side is on (`line`), or the defaults where
    /// it declares none or the device has no KNX/IP line (`None`).
    pub fn build(
        &self,
        line: Option<&IpLineConfiguration>,
    ) -> Result<Option<IpDeviceConfiguration>, TopologyInputError> {
        if self.is_empty() {
            return Ok(None);
        }

        let assignment = match self.assignment.ok_or_else(|| invalid("KNX/IP values need an `ip_assignment`"))? {
            IpAssignmentKind::Dhcp => {
                if self.ip_address.is_some() || self.subnet_mask.is_some() || self.default_gateway.is_some() {
                    return Err(invalid("DHCP takes no IP address, subnet mask or default gateway"));
                }

                IpAssignment::AutomaticDhcp
            }
            IpAssignmentKind::Fixed => IpAssignment::Fixed {
                address: self.ip_address.ok_or_else(|| invalid("a fixed assignment needs its IP address"))?,
                subnet_mask: self.subnet_mask.ok_or_else(|| invalid("a fixed assignment needs its subnet mask"))?,
                default_gateway: self
                    .default_gateway
                    .ok_or_else(|| invalid("a fixed assignment needs its default gateway"))?,
            },
        };

        let security = match (self.device_management, self.tunnelling) {
            (None, None) if self.password_users.is_empty() && self.tunnelling_users.is_empty() => None,
            (Some(device_management), Some(tunnelling)) => {
                let multicast_latency_tolerance_ms = IpLineConfiguration::multicast_latency_tolerance_ms_of(line);
                let sync_latency_fraction = IpLineConfiguration::sync_latency_fraction_of(line);

                Some(IpSecurityIntent {
                    routing: IpLineConfiguration::routing_of(line),
                    device_management,
                    tunnelling,
                    multicast_latency_tolerance_ms,
                    sync_latency_fraction,
                    tunnelling_users: self.tunnelling_users.clone(),
                })
            }
            _ => {
                return Err(invalid("IP Secure needs the device management and tunnelling security together"));
            }
        };

        Ok(Some(IpDeviceConfiguration {
            assignment,
            multicast_ttl: self.multicast_ttl.ok_or_else(|| invalid("KNX/IP values need a multicast TTL"))?,
            friendly_name: self.friendly_name.clone().ok_or_else(|| invalid("KNX/IP values need a friendly name"))?,
            additional_individual_addresses: self.additional_addresses.clone(),
            security,
            password_users: self.password_users.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_read_as_the_project_file_writes_them() {
        assert_eq!(parse_domain(Medium::Tp1, Some("  ")), Ok(None));
        assert!(parse_domain(Medium::Tp1, Some("01")).is_err());
        assert_eq!(parse_domain(Medium::Pl110, Some("0A")), Ok(Some(DomainAddress::Pl(10))));
        assert_eq!(
            parse_domain(Medium::Rf, Some("00:FA:12:34:56:78")),
            Ok(Some(DomainAddress::Rf([0, 0xFA, 0x12, 0x34, 0x56, 0x78])))
        );
        assert_eq!(parse_domain(Medium::Ip, Some("224.0.23.12")), Ok(Some(DomainAddress::Ip([224, 0, 23, 12]))));
        assert!(parse_domain(Medium::Rf, None).is_err());
    }

    #[test]
    fn identifiers_and_users_read_with_their_ranges() {
        let id = parse_project_installation_id("42.3").expect("a valid identifier");
        assert_eq!(id, ProjectInstallationId::new(42, 3).expect("in range"));
        assert!(parse_project_installation_id("4096.0").is_err());
        assert!(parse_ip_user("0").is_err());

        let binding = parse_tunnelling_user("2:1").expect("a binding");
        assert_eq!((binding.user_id.get(), binding.address_index), (2, 1));
    }

    #[test]
    fn routing_goes_with_device_address_zero_only() {
        assert!(check_routing(IndividualAddress::new(1, 1, 0), Some(CouplerRoutingPolicy::Filter)).is_ok());
        assert!(check_routing(IndividualAddress::new(1, 1, 0), None).is_err());
        assert!(check_routing(IndividualAddress::new(1, 1, 5), Some(CouplerRoutingPolicy::Filter)).is_err());
    }

    #[test]
    fn device_values_come_together_or_not_at_all() {
        assert_eq!(IpDeviceInput::default().build(None), Ok(None));

        let dhcp = IpDeviceInput {
            assignment: Some(IpAssignmentKind::Dhcp),
            multicast_ttl: Some(16),
            friendly_name: Some("router".into()),
            ..Default::default()
        };
        let built = dhcp.build(None).expect("complete").expect("some values");
        assert_eq!(built.assignment, IpAssignment::AutomaticDhcp);
        assert_eq!(IpDeviceInput::from_configuration(&built), dhcp, "the values come back for editing");

        let fixed_without_gateway = IpDeviceInput {
            assignment: Some(IpAssignmentKind::Fixed),
            ip_address: Some([192, 0, 2, 10]),
            subnet_mask: Some([255, 255, 255, 0]),
            ..dhcp.clone()
        };

        assert!(fixed_without_gateway.build(None).is_err());

        let partly_secure = IpDeviceInput { device_management: Some(IpServiceSecurity::Secure), ..dhcp.clone() };
        assert!(partly_secure.build(None).is_err());

        let secure = IpDeviceInput { tunnelling: Some(IpServiceSecurity::Plain), ..partly_secure };

        // Without a KNX/IP line, or where it declares none, the secure
        // timing is the default.
        let built = secure.build(None).expect("complete").expect("some values");
        let line_values = |built: IpDeviceConfiguration| {
            built.security.map(|security| {
                (security.routing, security.multicast_latency_tolerance_ms, security.sync_latency_fraction)
            })
        };
        assert_eq!(line_values(built), Some((IpServiceSecurity::Plain, 2000, 26)));

        // The routing security is the line's as well.
        let line = IpLineConfiguration {
            project_installation_id: ProjectInstallationId::new(1, 0).expect("in range"),
            multicast_latency_tolerance_ms: Some(1500),
            sync_latency_fraction: Some(10),
            routing: Some(IpServiceSecurity::Secure),
        };
        let built = secure.build(Some(&line)).expect("complete").expect("some values");
        assert_eq!(line_values(built), Some((IpServiceSecurity::Secure, 1500, 10)));
    }
}
