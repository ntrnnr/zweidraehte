//! Shared clap building blocks for binaries built on this client
//! (feature `cli`).
//!
//! Every consumer — the crate's own examples, `knx-loader` — takes
//! the same bus-target flags via `#[command(flatten)] target:
//! TargetArgs`:
//!
//! ```text
//! --server, -s <ip:port>   KNX/IP interface (tunneling)
//! --routing=IA[@GROUP][%IFADDR]
//!                          KNXnet/IP routing, sending from individual
//!                          address IA on multicast GROUP (default
//!                          224.0.23.12) through the host interface with
//!                          address IFADDR (default: the multicast route's),
//!                          e.g. --routing=1.0.250 or --routing=1.0.250%127.0.0.1
//! --secure-routing=IA[@GROUP][%IFADDR]
//!                          KNX IP Secure routing, as --routing, with the
//!                          backbone key, latency tolerance and (without
//!                          @GROUP) multicast address of the ETS keyring
//! --secure-tunnel=IA@HOST[:PORT]
//!                          KNX IP Secure tunnelling on tunnelling address
//!                          IA of the interface at HOST (port 3671), with
//!                          the user, password and authentication code the
//!                          ETS keyring holds for IA, e.g.
//!                          --secure-tunnel=1.1.250@192.168.1.100
//! --device-management=[IA@]HOST[:PORT]
//!                          KNXnet/IP device management of the KNX/IP
//!                          device at HOST itself; with IA@, securely with
//!                          the device management password the ETS keyring
//!                          holds for IA
//! --usb[=VID:PID|PATH]     KNX USB interface (first known one, by hex
//!                          VID:PID, e.g. --usb=147B:5120, or exactly one
//!                          by the path that a search names)
//!
//! The `--usb` value requires the `=` spelling: with an optional
//! space-separated value, clap would swallow whatever token follows —
//! `knx-loader --usb unload` must select the subcommand, not fail
//! parsing "unload" as a VID:PID.
//! ```
//!
//! The targets that need keys take them from an ETS keyring. A binary that
//! also flattens [`ProjectKeysArgs`] takes them instead from a zweidraehte
//! project's key store, as `knx-loader` does for the project it works on:
//!
//! ```text
//! --project <FILE>         zweidraehte project (project.knx) whose keys
//!                          open the secure tunnel and the secure devices
//! ```

use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};

use crate::connector::{KeyringRoutingError, KeyringTunnelError};
use crate::security::{Keyring, KnxKeysError};
use crate::{
    BusTarget, DeviceManagementTarget, IndividualAddress, RoutingSecurity, RoutingTarget, SecureTunnelTarget,
    UsbSelector,
};

/// The default KNXnet/IP port (03/08/02 §8.6.3.3).
const KNXNETIP_PORT: u16 = 3671;

/// Bus-target flags shared by every consumer. Exactly one access path
/// must be given (clap enforces the group).
#[derive(Debug, clap::Args)]
#[group(required = true, multiple = false)]
pub struct TargetArgs {
    /// KNX/IP interface address (tunneling), e.g. 192.168.1.100:3671
    #[arg(short, long)]
    server: Option<SocketAddrV4>,

    /// KNXnet/IP routing: the individual address to send from, the multicast
    /// group (default 224.0.23.12) and the host interface's address, e.g.
    /// 1.0.250, 1.0.250@239.192.0.1 or 1.0.250%192.168.1.20
    #[arg(long, value_name = "IA[@GROUP][%IFADDR]", value_parser = parse_routing_target)]
    routing: Option<RoutingTarget>,

    /// KNX IP Secure routing: as --routing, with the backbone key, latency
    /// tolerance and (without @GROUP) multicast address from the ETS keyring
    #[arg(long, value_name = "IA[@GROUP][%IFADDR]", value_parser = parse_secure_routing)]
    secure_routing: Option<SecureRoutingArg>,

    /// KNX IP Secure tunnelling: the tunnelling address and the interface,
    /// with credentials from the ETS keyring (or, without one, a project's
    /// keys where the tool has a project), e.g. 1.1.250@192.168.1.100
    #[arg(long, value_name = "IA@HOST[:PORT]", value_parser = parse_secure_tunnel)]
    secure_tunnel: Option<SecureTunnelArg>,

    /// KNXnet/IP device management of the device itself: its server, or
    /// its address and server to connect securely with its device
    /// management password from the ETS keyring, e.g. 192.168.1.100 or
    /// 1.1.0@192.168.1.100
    #[arg(long, value_name = "[IA@]HOST[:PORT]", value_parser = parse_device_management)]
    device_management: Option<DeviceManagementArg>,

    /// KNX USB interface: first known one, a hex VID:PID (e.g. --usb=147B:5120), or the path of one
    #[arg(long, value_name = "VID:PID", num_args = 0..=1, require_equals = true,
          default_missing_value = "auto", value_parser = parse_usb_selector)]
    usb: Option<UsbSelector>,
}

impl TargetArgs {
    /// The selected bus target. A secure tunnel takes its credentials from
    /// `keyring`; see [`wants_keyring`](Self::wants_keyring).
    pub fn to_target(&self, keyring: Option<&Keyring>) -> Result<BusTarget, TargetArgsError> {
        let flags = (&self.server, &self.routing, &self.secure_routing, &self.secure_tunnel, &self.device_management);
        select_target(flags, &self.usb, keyring).map(|target| target.expect("clap group requires one target flag"))
    }

    /// Whether the selected target needs the ETS keyring.
    pub fn wants_keyring(&self) -> bool {
        self.secure_routing.is_some()
            || self.secure_tunnel.is_some()
            || self.device_management.is_some_and(|target| target.device.is_some())
    }
}

/// The same flags for binaries with an offline mode (`--dry-run`):
/// the group is optional, and `to_target` says whether one was given.
#[derive(Debug, clap::Args)]
#[group(required = false, multiple = false)]
pub struct OptionalTargetArgs {
    /// KNX/IP interface address (tunneling), e.g. 192.168.1.100:3671
    #[arg(short, long)]
    server: Option<SocketAddrV4>,

    /// KNXnet/IP routing: the individual address to send from, the multicast
    /// group (default 224.0.23.12) and the host interface's address, e.g.
    /// 1.0.250, 1.0.250@239.192.0.1 or 1.0.250%192.168.1.20
    #[arg(long, value_name = "IA[@GROUP][%IFADDR]", value_parser = parse_routing_target)]
    routing: Option<RoutingTarget>,

    /// KNX IP Secure routing: as --routing, with the backbone key, latency
    /// tolerance and (without @GROUP) multicast address from the ETS keyring
    #[arg(long, value_name = "IA[@GROUP][%IFADDR]", value_parser = parse_secure_routing)]
    secure_routing: Option<SecureRoutingArg>,

    /// KNX IP Secure tunnelling: the tunnelling address and the interface,
    /// with credentials from the ETS keyring (or, without one, a project's
    /// keys where the tool has a project), e.g. 1.1.250@192.168.1.100
    #[arg(long, value_name = "IA@HOST[:PORT]", value_parser = parse_secure_tunnel)]
    secure_tunnel: Option<SecureTunnelArg>,

    /// KNXnet/IP device management of the device itself: its server, or
    /// its address and server to connect securely with its device
    /// management password from the ETS keyring, e.g. 192.168.1.100 or
    /// 1.1.0@192.168.1.100
    #[arg(long, value_name = "[IA@]HOST[:PORT]", value_parser = parse_device_management)]
    device_management: Option<DeviceManagementArg>,

    /// KNX USB interface: first known one, a hex VID:PID (e.g. --usb=147B:5120), or the path of one
    #[arg(long, value_name = "VID:PID", num_args = 0..=1, require_equals = true,
          default_missing_value = "auto", value_parser = parse_usb_selector)]
    usb: Option<UsbSelector>,
}

impl OptionalTargetArgs {
    /// The selected bus target, if any. A secure tunnel takes its
    /// credentials from `keyring`; see [`wants_keyring`](Self::wants_keyring).
    pub fn to_target(&self, keyring: Option<&Keyring>) -> Result<Option<BusTarget>, TargetArgsError> {
        let flags = (&self.server, &self.routing, &self.secure_routing, &self.secure_tunnel, &self.device_management);
        select_target(flags, &self.usb, keyring)
    }

    /// Whether the selected target needs the ETS keyring.
    pub fn wants_keyring(&self) -> bool {
        self.secure_routing.is_some()
            || self.secure_tunnel.is_some()
            || self.device_management.is_some_and(|target| target.device.is_some())
    }
}

/// The `--secure-routing` value: as `--routing`, but the group is left to
/// the keyring when not given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureRoutingArg {
    pub target: RoutingTarget,
    pub explicit_group: bool,
}

/// The `--secure-tunnel` value: a tunnelling address and its interface.
// TODO: flags for a user ID, password and authentication code, for
// interfaces commissioned without an ETS keyring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureTunnelArg {
    pub tunnel_address: IndividualAddress,
    pub server: SocketAddrV4,
}

/// Parse a device-management server endpoint and, for secure access, the individual
/// address identifying its keyring entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceManagementArg {
    pub device: Option<IndividualAddress>,
    pub server: SocketAddrV4,
}

/// The flags of the KNXnet/IP targets, in the order they are chosen in.
type IpFlags<'a> = (
    &'a Option<SocketAddrV4>,
    &'a Option<RoutingTarget>,
    &'a Option<SecureRoutingArg>,
    &'a Option<SecureTunnelArg>,
    &'a Option<DeviceManagementArg>,
);

/// A selected bus target that cannot be opened as given.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TargetArgsError {
    #[error(
        "--secure-routing, --secure-tunnel and a secured --device-management take their keys from an ETS keyring or a project; give --keyring or --project"
    )]
    MissingKeyring,
    #[error(transparent)]
    Keyring(#[from] KeyringTunnelError),
    #[error(transparent)]
    Routing(#[from] KeyringRoutingError),
}

/// The target of whichever flag clap's group let through.
fn select_target(
    (server, routing, secure_routing, secure_tunnel, device_management): IpFlags<'_>,
    usb: &Option<UsbSelector>,
    keyring: Option<&Keyring>,
) -> Result<Option<BusTarget>, TargetArgsError> {
    if server.is_none()
        && routing.is_none()
        && secure_routing.is_none()
        && secure_tunnel.is_none()
        && let Some(target) = device_management
    {
        let target = match target.device {
            Some(device) => {
                let keyring = keyring.ok_or(TargetArgsError::MissingKeyring)?;
                DeviceManagementTarget::Secure(SecureTunnelTarget::device_management_from_keyring(
                    target.server,
                    keyring,
                    device,
                )?)
            }
            None => DeviceManagementTarget::Plain(target.server),
        };

        return Ok(Some(BusTarget::IpDeviceManagement(target)));
    }

    Ok(Some(match (server, routing, secure_routing, secure_tunnel, usb) {
        (Some(addr), ..) => BusTarget::Ip(*addr),
        (None, Some(target), ..) => BusTarget::IpRouting(*target),
        (None, None, Some(secure), ..) => {
            let keyring = keyring.ok_or(TargetArgsError::MissingKeyring)?;
            let (security, group) = RoutingSecurity::from_keyring(keyring)?;
            let mut target = secure.target;

            if !secure.explicit_group
                && let Some(group) = group
            {
                target.group = group;
            }

            target.security = Some(security);
            BusTarget::IpRouting(target)
        }
        (None, None, None, Some(secure), _) => {
            let keyring = keyring.ok_or(TargetArgsError::MissingKeyring)?;
            BusTarget::IpSecureTunnel(SecureTunnelTarget::from_keyring(secure.server, keyring, secure.tunnel_address)?)
        }
        (None, None, None, None, Some(selector)) => BusTarget::Usb(selector.clone()),
        (None, None, None, None, None) => return Ok(None),
    }))
}

/// Security inputs shared by commissioning frontends.
#[derive(clap::Args, Clone, Default)]
pub struct SecurityArgs {
    /// ETS project keyring (.knxkeys)
    #[arg(long, value_name = "FILE")]
    keyring: Option<PathBuf>,

    /// ETS keyring export password; defaults to KNX_KEYRING_PASSWORD
    #[arg(long, value_name = "PASSWORD")]
    keyring_password: Option<String>,
}

/// Missing CLI credentials or an unreadable ETS keyring.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecurityArgsError {
    #[error("--keyring needs --keyring-password or KNX_KEYRING_PASSWORD")]
    MissingPassword,
    #[error(transparent)]
    Keyring(#[from] KnxKeysError),
}

impl SecurityArgs {
    /// Load only the immutable key source. Used by dry runs, which must not
    /// create a sequence-state directory or otherwise mutate the filesystem.
    pub fn load_keyring(&self) -> Result<Option<Keyring>, SecurityArgsError> {
        let Some(path) = &self.keyring else { return Ok(None) };
        let password = self.keyring_password().ok_or(SecurityArgsError::MissingPassword)?;
        Ok(Some(Keyring::load(path, &password)?))
    }

    pub fn keyring_path(&self) -> Option<&Path> {
        self.keyring.as_deref()
    }

    /// Password supplied for keyring import or export, including the shared
    /// environment-variable fallback used by all commissioning frontends.
    pub fn keyring_password(&self) -> Option<String> {
        self.keyring_password.clone().or_else(|| std::env::var("KNX_KEYRING_PASSWORD").ok())
    }
}

/// Credentials from a zweidraehte project, for binaries that take keys
/// without an ETS keyring file.
///
/// The project's key store holds the IP Secure passwords of its interfaces
/// and the keys of its Data Secure devices. [`load_keyring`](Self::load_keyring)
/// presents them as the keyring every other part of the client reads, so
/// `TargetArgs::to_target` and `SecurityStore::import_keyring` need no
/// second path for them.
#[derive(Debug, Clone, clap::Args)]
pub struct ProjectKeysArgs {
    /// zweidraehte project (project.knx) whose keys open the secure tunnel
    /// and the secure devices
    #[arg(long, value_name = "FILE")]
    project: Option<PathBuf>,
}

/// A project whose keys cannot be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectKeysError {
    #[error("cannot open the project")]
    Open(#[from] zweidraehte_project::ProjectStoreError),
    #[error("cannot take the keys from the project")]
    Keyring(#[from] zweidraehte_project::ProjectKeyringError),
}

impl ProjectKeysArgs {
    /// The project's credentials as a keyring, or `None` without `--project`.
    ///
    /// The keyring is a snapshot: the project's store is released before
    /// this returns, so a commissioning tool may open the same project while
    /// the caller runs. Sequence numbers the caller uses are not written back;
    /// a secure device that has seen newer ones answers the first request with
    /// a synchronisation, which the client follows.
    pub fn load_keyring(&self) -> Result<Option<Keyring>, ProjectKeysError> {
        let Some(path) = &self.project else { return Ok(None) };
        let store = zweidraehte_project::ProjectStore::open(path)?;
        Ok(Some(zweidraehte_project::project_keyring(&store)?))
    }
}

/// The `--usb` value: absent value means auto-discovery, otherwise a
/// `VID:PID` pair in hex, e.g. `147B:5120`, or the path of one interface, which
/// tells it from others of its model.
fn parse_usb_selector(s: &str) -> Result<UsbSelector, String> {
    if s == "auto" {
        return Ok(UsbSelector::AutoDiscover);
    }

    // No system has a path that looks like a pair: it has separators in it, or
    // is a number.
    if s.contains(['/', '\\']) || (!s.is_empty() && s.bytes().all(|digit| digit.is_ascii_digit())) {
        return Ok(UsbSelector::Path(s.to_owned()));
    }

    let (vid, pid) = s.split_once(':').ok_or_else(|| format!("'{}': expected VID:PID in hex, or a path", s))?;
    let vendor_id = u16::from_str_radix(vid, 16).map_err(|_| format!("'{}': VID is not hex", vid))?;
    let product_id = u16::from_str_radix(pid, 16).map_err(|_| format!("'{}': PID is not hex", pid))?;

    Ok(UsbSelector::VidPid { vendor_id, product_id })
}

/// The `--routing` value: `IA[@GROUP][%IFADDR]`.
fn parse_routing_target(s: &str) -> Result<RoutingTarget, String> {
    let (s, interface) = match s.split_once('%') {
        Some((s, interface)) => (s, Some(interface)),
        None => (s, None),
    };

    let (address, group) = match s.split_once('@') {
        Some((address, group)) => (address, Some(group)),
        None => (s, None),
    };

    let mut target = RoutingTarget::new(parse_ia(address)?);

    if let Some(interface) = interface {
        target.interface =
            interface.parse().map_err(|_| format!("'{interface}': expected the interface's IPv4 address"))?;
    }

    if let Some(group) = group {
        target.group = group.parse().map_err(|_| format!("'{group}': expected an IPv4 multicast address"))?;
        if !target.group.is_multicast() {
            return Err(format!("'{group}' is not a multicast address"));
        }
    }

    Ok(target)
}

/// The `--secure-routing` value: `IA[@GROUP][%IFADDR]`, as `--routing`.
fn parse_secure_routing(s: &str) -> Result<SecureRoutingArg, String> {
    let explicit_group = s.split_once('%').map_or(s, |(s, _)| s).contains('@');
    Ok(SecureRoutingArg { target: parse_routing_target(s)?, explicit_group })
}

/// The `--secure-tunnel` value: `IA@HOST[:PORT]`.
fn parse_secure_tunnel(s: &str) -> Result<SecureTunnelArg, String> {
    let (address, server) =
        s.split_once('@').ok_or_else(|| format!("'{s}': expected the tunnelling address, '@' and the interface"))?;

    let server = match server.parse::<SocketAddrV4>() {
        Ok(server) => server,
        Err(_) => SocketAddrV4::new(
            server.parse().map_err(|_| format!("'{server}': expected an IPv4 address with an optional port"))?,
            KNXNETIP_PORT,
        ),
    };

    Ok(SecureTunnelArg { tunnel_address: parse_ia(address)?, server })
}

fn parse_device_management(s: &str) -> Result<DeviceManagementArg, String> {
    let (device, server) = match s.split_once('@') {
        Some((device, server)) => (Some(parse_ia(device)?), server),
        None => (None, s),
    };

    let server = match server.parse::<SocketAddrV4>() {
        Ok(server) => server,
        Err(_) => SocketAddrV4::new(
            server.parse().map_err(|_| format!("'{server}': expected an IPv4 address with an optional port"))?,
            KNXNETIP_PORT,
        ),
    };

    Ok(DeviceManagementArg { device, server })
}

/// Parse an individual address in `area.line.device` notation.
pub fn parse_ia(s: &str) -> Result<IndividualAddress, String> {
    s.parse().map_err(|error| format!("'{s}': {error}; expected area.line.device"))
}

/// Parse a hex string of arbitrary even length.
pub fn parse_hex_vec(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();

    // Byte-pair slicing is safe only after excluding multibyte characters.
    if !s.is_ascii() {
        return Err(format!("'{s}': not hex"));
    }
    if !s.len().is_multiple_of(2) {
        return Err("odd number of hex chars".into());
    }

    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| format!("'{s}': not hex")))
        .collect()
}

/// Parse exactly `N` hex-encoded bytes.
pub fn parse_hex_array<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let bytes = parse_hex_vec(s)?;
    let len = bytes.len();

    bytes.try_into().map_err(|_| format!("expected {} hex chars, got {}", N * 2, len * 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_input_is_checked_before_utf8_slicing() {
        assert_eq!(parse_hex_vec(" 01aBcD \n").expect("ASCII hex"), [1, 0xAB, 0xCD]);
        assert!(parse_hex_vec("").expect("empty input").is_empty());
        for invalid in ["a€", "é", "1", "GG", "00 1"] {
            assert!(parse_hex_vec(invalid).is_err(), "{invalid:?}");
        }
        assert!(parse_hex_array::<2>("01").is_err());
        assert_eq!(parse_hex_array::<2>("01AB").expect("fixed hex"), [1, 0xAB]);
    }

    #[test]
    fn hex_parsers_reject_unicode_without_panicking() {
        // Even byte lengths reach the byte-pair loop; these include pairs
        // that split a character and pairs containing a whole character.
        for input in ["0é0", "€0", "😀", "é", "  0é0  "] {
            assert!(parse_hex_vec(input).is_err(), "{input:?}");
            assert!(parse_hex_array::<2>(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn hex_parsers_preserve_ascii_and_whitespace_handling() {
        assert_eq!(parse_hex_vec(" \t00aBfF\n"), Ok(vec![0x00, 0xab, 0xff]));
        assert_eq!(parse_hex_array::<3>("00aBfF"), Ok([0x00, 0xab, 0xff]));
        assert_eq!(parse_hex_vec("  "), Ok(vec![]));
        assert_eq!(parse_hex_vec("abc"), Err("odd number of hex chars".into()));
        assert!(parse_hex_vec("0g").is_err());
        assert!(parse_hex_array::<2>("00aBfF").is_err());
    }

    #[test]
    fn a_routing_target_names_its_address_and_optionally_its_group() {
        let target = parse_routing_target("1.0.250").expect("address alone");
        assert_eq!(target, RoutingTarget::new(IndividualAddress::new(1, 0, 250)));

        let target = parse_routing_target("1.0.250@239.192.0.1").expect("address and group");
        assert_eq!(target.group, std::net::Ipv4Addr::new(239, 192, 0, 1));
        assert!(parse_routing_target("1.0.250@192.168.1.1").is_err());

        let target = parse_routing_target("1.0.250@239.192.0.1%127.0.0.1").expect("with an interface");
        assert_eq!(
            (target.group, target.interface),
            (std::net::Ipv4Addr::new(239, 192, 0, 1), std::net::Ipv4Addr::LOCALHOST)
        );
        assert!(parse_routing_target("1.0.250%eth0").is_err());
        assert!(parse_routing_target("250").is_err());
    }

    #[test]
    fn a_secure_tunnel_names_its_tunnelling_address_and_its_interface() {
        let tunnel_address = IndividualAddress::new(1, 1, 250);
        let target = parse_secure_tunnel("1.1.250@192.168.1.100").expect("default port");
        assert_eq!(target, SecureTunnelArg {
            tunnel_address,
            server: "192.168.1.100:3671".parse().expect("literal address")
        });

        let target = parse_secure_tunnel("1.1.250@192.168.1.100:3700").expect("explicit port");
        assert_eq!(target.server.port(), 3700);

        for invalid in ["192.168.1.100", "1.1.250@", "1.1.250@host.example", "250@192.168.1.100"] {
            assert!(parse_secure_tunnel(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn secure_routing_leaves_the_group_to_the_keyring_unless_given() {
        let implicit = parse_secure_routing("1.0.250%127.0.0.2").expect("no group");
        assert!(!implicit.explicit_group);
        assert_eq!(implicit.target.interface, std::net::Ipv4Addr::new(127, 0, 0, 2));

        let explicit = parse_secure_routing("1.0.250@239.192.0.1").expect("a group");
        assert!(explicit.explicit_group);
        assert!(parse_secure_routing("1.0.250@10.0.0.1").is_err());
    }

    #[test]
    fn a_secure_tunnel_needs_the_keyring() {
        let secure = Some(SecureTunnelArg {
            tunnel_address: IndividualAddress::new(1, 1, 250),
            server: "192.168.1.100:3671".parse().expect("literal address"),
        });

        assert!(matches!(
            select_target((&None, &None, &None, &secure, &None), &None, None),
            Err(TargetArgsError::MissingKeyring)
        ));
        assert!(matches!(select_target((&None, &None, &None, &None, &None), &None, None), Ok(None)));

        let routing = Some(parse_secure_routing("1.0.250%127.0.0.2").expect("secure routing"));
        assert!(matches!(
            select_target((&None, &None, &routing, &None, &None), &None, None),
            Err(TargetArgsError::MissingKeyring)
        ));
    }

    #[test]
    fn device_management_is_plain_by_server_and_secured_by_address() {
        let plain = parse_device_management("192.168.1.100").expect("a server");
        assert_eq!(plain, DeviceManagementArg { device: None, server: "192.168.1.100:3671".parse().expect("literal") });
        assert!(matches!(
            select_target((&None, &None, &None, &None, &Some(plain)), &None, None),
            Ok(Some(BusTarget::IpDeviceManagement(DeviceManagementTarget::Plain(server)))) if server == plain.server
        ));

        let secure = parse_device_management("1.1.0@192.168.1.100:3700").expect("an address and a server");
        assert_eq!(secure.device, Some(IndividualAddress::new(1, 1, 0)));
        assert_eq!(secure.server.port(), 3700);
        assert!(matches!(
            select_target((&None, &None, &None, &None, &Some(secure)), &None, None),
            Err(TargetArgsError::MissingKeyring)
        ));
        assert!(parse_device_management("1.1@192.168.1.100").is_err());
    }

    #[test]
    fn a_usb_interface_is_named_by_model_or_path() {
        assert!(matches!(parse_usb_selector("auto"), Ok(UsbSelector::AutoDiscover)));
        let model = parse_usb_selector("147B:5120");
        assert!(matches!(model, Ok(UsbSelector::VidPid { vendor_id: 0x147B, product_id: 0x5120 })));

        // Linux, Windows and macOS.
        for path in
            ["/sys/devices/usb1/1-4/1-4:1.0/hidraw/hidraw3", r"\\?\hid#vid_147b&pid_5120#7&1#{4d1e}", "4295009381"]
        {
            assert!(matches!(parse_usb_selector(path), Ok(UsbSelector::Path(chosen)) if chosen == path));
        }
        for wrong in ["", "147B", "147B:", "stick"] {
            assert!(parse_usb_selector(wrong).is_err(), "{wrong:?}");
        }
    }
}
