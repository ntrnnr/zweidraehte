//! Live integration tests against a real KNX/IP interface.
//!
//! These need hardware, so every one of them is `#[ignore]`d: a plain
//! `cargo test` stays hermetic and reports them as ignored, never as
//! passed. They run only when asked for with `--ignored`, and then every
//! input a test needs must be present; a missing environment variable
//! fails the test with its name rather than letting it pass without
//! having touched the bus. Select the tests the installation has inputs
//! for by name. The suite requires `download,keyring` for the
//! profile and secure-group tests:
//!
//! ```bash
//! # Tunnel connection and NM scan:
//! KNX_TUNNEL_ADDR=192.168.1.10:3671 cargo test -p zweidraehte-client --features download,keyring \
//!     --test live_tunnel -- --ignored tunnel_connect_disconnect programming_mode_scan_completes
//!
//! # Additionally exercise device management against one device:
//! KNX_TUNNEL_ADDR=192.168.1.10:3671 KNX_TARGET_IA=1.1.42 cargo test -p zweidraehte-client \
//!     --features download,keyring --test live_tunnel -- --ignored device_management_reads
//! ```
//!
//! The device-management test reads properties and the device descriptor
//! only — nothing is written, so it is safe against a commissioned
//! installation.
//!
//! TODO: replace the hardware dependency for the tunnel-level tests with a
//! loopback fixture running the device stack with the knxip tunneling
//! feature set (see CLIENT.md roadmap).

use std::net::SocketAddrV4;
use std::time::Duration;
use zweidraehte_client::{AddressTarget, BusDeviceManagement, PropertyAddress};

use zweidraehte_client::security::Keyring;
use zweidraehte_client::{
    BusTarget, GroupAddress, GroupValueEncoding, IndividualAddress, KnxBus, SecurityEntry, SecurityStore,
};
use zweidraehte_download::access::{DeviceManagement, MemorySpace as Space};
use zweidraehte_download::profile::ResourceName;
use zweidraehte_download::{AddressSpace, DeviceProfile};
use zweidraehte_ets_files::master_data::MasterDataLoadRequest;

/// PID_SERIAL_NUMBER on the Device Object.
const PID_SERIAL_NUMBER: u16 = 11;

/// Unwrap an input a live test needs. The tests run only when asked for,
/// so an absent input is an operator error and fails the test.
fn required<T>(input: Option<T>, missing: &str) -> T {
    input.unwrap_or_else(|| panic!("{missing}; this live test needs it"))
}

fn tunnel_addr() -> Option<SocketAddrV4> {
    let addr = std::env::var("KNX_TUNNEL_ADDR").ok()?;
    Some(addr.parse().expect("KNX_TUNNEL_ADDR is host:port"))
}

fn target_ia() -> Option<IndividualAddress> {
    let addr = std::env::var("KNX_TARGET_IA").ok()?;
    let parts: Vec<u8> = addr.split('.').map(|p| p.parse().expect("KNX_TARGET_IA is a.l.d")).collect();
    let [area, line, device] = parts[..] else {
        panic!("KNX_TARGET_IA is a.l.d");
    };
    Some(IndividualAddress::new(area, line, device))
}

fn env_hex<const N: usize>(var: &str) -> Option<[u8; N]> {
    let s = std::env::var(var).ok()?;
    assert_eq!(s.len(), N * 2, "{var} must be {} hex chars", N * 2);
    let mut out = [0u8; N];
    for (i, chunk) in out.iter_mut().enumerate() {
        *chunk = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap_or_else(|_| panic!("{var} is not hex"));
    }
    Some(out)
}

#[tokio::test]
#[ignore = "needs a live KNX/IP interface; see the module documentation"]
async fn tunnel_connect_disconnect() {
    let addr = required(tunnel_addr(), "KNX_TUNNEL_ADDR not set");

    let bus = KnxBus::connect_ip(addr).await.expect("tunnel connects");
    assert_ne!(bus.assigned_address(), IndividualAddress::new(0, 0, 0));
    assert!(bus.max_apdu() >= 15, "tunnel max APDU below the TP1 minimum");
    bus.disconnect().await.expect("tunnel disconnects");
}

#[tokio::test]
#[ignore = "needs a live KNX/IP interface; see the module documentation"]
async fn programming_mode_scan_completes() {
    let addr = required(tunnel_addr(), "KNX_TUNNEL_ADDR not set");

    let bus = KnxBus::connect_ip(addr).await.expect("tunnel connects");
    // Usually no device is in programming mode; the point is that the
    // scan window elapses cleanly and returns (not what it finds).
    let found = bus
        .network_management()
        .read_individual_addresses(AddressTarget::ProgrammingMode, Duration::from_secs(2))
        .await
        .expect("scan completes");
    eprintln!("devices in programming mode: {:?}", found);
    bus.disconnect().await.expect("tunnel disconnects");
}

#[tokio::test]
#[ignore = "needs a live KNX/IP interface; see the module documentation"]
async fn device_management_reads() {
    let addr = required(tunnel_addr(), "KNX_TUNNEL_ADDR not set");
    let target = required(target_ia(), "KNX_TARGET_IA not set");

    let bus = KnxBus::connect_ip(addr).await.expect("tunnel connects");

    // Connectionless first: the device descriptor identifies the mask.
    let descriptor = bus.network_management().device_descriptor_read(target, 0).await.expect("descriptor read (RCl)");
    assert_eq!(descriptor.len(), 2, "descriptor type 0 is the 2-byte mask version");
    eprintln!("device {} mask: {:02X}{:02X}", target, descriptor[0], descriptor[1]);

    // Connected (RCo): serial number property + clean close.
    let mut device = bus.connect_device(target).await.expect("T_Connect");
    let serial = device
        .property_read(PropertyAddress::indexed(0, PID_SERIAL_NUMBER).expect("PID fits one octet"), 1, 1)
        .await
        .expect("serial number read");
    assert_eq!(serial.len(), 6, "KNX serial numbers are 6 bytes");
    eprintln!("device {} serial: {:02X?}", target, serial);
    device.close().await.expect("T_Disconnect");

    bus.disconnect().await.expect("tunnel disconnects");
}

/// Data Secure management against a secured device. Additionally needs:
///
/// ```bash
/// KNX_TOOL_KEY=<32 hex>       # or KNX_FDSK=<32 hex> for a factory-fresh device
/// KNX_DEVICE_SERIAL=<12 hex>  # the device's KNX serial number
/// ```
///
/// Read-only: sync handshake, serial-number property, device descriptor.
#[tokio::test]
#[ignore = "needs a live KNX/IP interface; see the module documentation"]
async fn secure_connect_and_read() {
    let addr = required(tunnel_addr(), "KNX_TUNNEL_ADDR not set");
    let target = required(target_ia(), "KNX_TARGET_IA not set");

    let tool_key = env_hex::<16>("KNX_TOOL_KEY");

    let fdsk = env_hex::<16>("KNX_FDSK");
    assert!(tool_key.is_some() || fdsk.is_some(), "neither KNX_TOOL_KEY nor KNX_FDSK set");

    let serial = required(env_hex::<6>("KNX_DEVICE_SERIAL"), "KNX_DEVICE_SERIAL not set");

    let mut security = SecurityStore::new();
    security.set_device_security(
        target,
        SecurityEntry::with_credentials(zweidraehte_client::DeviceSecurityMode::Secure, tool_key, fdsk, Some(serial))
            .expect("live secure test provides a key"),
    );

    let bus = KnxBus::builder().with_security(security).connect(&BusTarget::Ip(addr)).await.expect("tunnel connects");

    let mut device = bus.connect_device(target).await.expect("secure T_Connect incl. S-A_Sync");
    let read_serial = device
        .property_read(PropertyAddress::indexed(0, PID_SERIAL_NUMBER).expect("PID fits one octet"), 1, 1)
        .await
        .expect("wrapped serial read");

    assert_eq!(read_serial, serial, "device serial matches KNX_DEVICE_SERIAL");

    let descriptor = device.device_descriptor_read(0).await.expect("wrapped descriptor read");
    eprintln!("secure device {} mask: {:02X?}", target, descriptor);
    device.close().await.expect("T_Disconnect");

    bus.disconnect().await.expect("tunnel disconnects");
}

fn keyring_security() -> Option<SecurityStore> {
    let path = std::env::var("KNX_KEYRING").ok()?;
    let password = std::env::var("KNX_KEYRING_PASSWORD").ok()?;
    let keyring = Keyring::load(&path, &password).expect("keyring loads");
    let mut security = SecurityStore::new();
    security.import_keyring(&keyring).expect("keyring sequence state imports");
    Some(security)
}

fn group_ga(var: &str) -> Option<GroupAddress> {
    let s = std::env::var(var).ok()?;
    assert_eq!(s.bytes().filter(|byte| *byte == b'/').count(), 2, "{var} is main/mid/sub");
    Some(s.parse().expect("GA components fit 31/7/255"))
}

/// Receive-only: listen on a secured group address and expect at least
/// one authenticated telegram. Additionally needs:
///
/// ```bash
/// KNX_KEYRING=<path to .knxkeys>  KNX_KEYRING_PASSWORD=<pw>
/// KNX_GROUP_GA=2/0/3              # a GA with secure traffic on it
/// ```
#[tokio::test]
#[ignore = "needs a live KNX/IP interface; see the module documentation"]
async fn secure_group_monitor() {
    let addr = required(tunnel_addr(), "KNX_TUNNEL_ADDR not set");
    let security = required(keyring_security(), "KNX_KEYRING / KNX_KEYRING_PASSWORD not set");
    let ga = required(group_ga("KNX_GROUP_GA"), "KNX_GROUP_GA not set");

    let bus = KnxBus::builder().with_security(security).connect(&BusTarget::Ip(addr)).await.expect("tunnel connects");
    let mut events = bus.group_events();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let telegram = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("a secured telegram arrives on KNX_GROUP_GA within 15 s")
            .expect("broadcast channel open");
        eprintln!(
            "{} -> {} [{}{:?}] {:02X?}",
            telegram.source,
            telegram.group,
            if telegram.secured { "secure " } else { "" },
            telegram.service,
            telegram.data
        );
        if telegram.group == ga && telegram.secured {
            break;
        }
    }

    bus.disconnect().await.expect("tunnel disconnects");
}

/// Sends ONE secured group write. Only runs with an explicit target so
/// nobody flips a light by accident. Additionally needs:
///
/// ```bash
/// KNX_KEYRING=... KNX_KEYRING_PASSWORD=...
/// KNX_GROUP_WRITE_GA=2/0/3
/// KNX_GROUP_WRITE_VALUE=1         # single 6-bit value, short encoding
/// ```
#[tokio::test]
#[ignore = "needs a live KNX/IP interface; see the module documentation"]
async fn secure_group_write_live() {
    let addr = required(tunnel_addr(), "KNX_TUNNEL_ADDR not set");
    let security = required(keyring_security(), "KNX_KEYRING / KNX_KEYRING_PASSWORD not set");
    let ga = required(group_ga("KNX_GROUP_WRITE_GA"), "KNX_GROUP_WRITE_GA not set");
    let value = required(
        std::env::var("KNX_GROUP_WRITE_VALUE").ok().map(|v| v.parse::<u8>().expect("0..=63")),
        "KNX_GROUP_WRITE_VALUE not set",
    );

    let bus = KnxBus::builder().with_security(security).connect(&BusTarget::Ip(addr)).await.expect("tunnel connects");
    bus.group_write(ga, &[value], GroupValueEncoding::Short)
        .await
        .expect("secured group write accepted by the interface");
    bus.disconnect().await.expect("tunnel disconnects");
}

// ============================================================================
// Configuration download
// ============================================================================

/// Reads back a live System 7 device's load states and address-table head
/// through the download engine's profile and the interpreter's device
/// management on the bus — the read-only half of the download path, safe
/// against a commissioned installation.
///
/// ```bash
/// KNX_TUNNEL_ADDR=... KNX_TARGET_IA=1.1.42 cargo test -p zweidraehte-client --features download,keyring \
///     --test live_tunnel -- --ignored system7_load_states_readable
/// ```
#[tokio::test]
#[ignore = "needs a live KNX/IP interface; see the module documentation"]
async fn system7_load_states_readable() {
    let addr = required(tunnel_addr(), "KNX_TUNNEL_ADDR not set");
    let target = required(target_ia(), "KNX_TARGET_IA not set");

    // This protocol-only test has no product; select its catalog explicitly.
    let master_data = MasterDataLoadRequest::Version(23)
        .load()
        .expect("project-23 Master Data loads (enable master-data-download if it is not cached)");

    let profile = DeviceProfile::from_master_data(&master_data, "MV-0705", 0, Vec::new())
        .expect("the exact MV-0705 profile resolves");

    let status_addresses = [
        ResourceName::GroupAddressTableLoadStatus,
        ResourceName::GroupAssociationTableLoadStatus,
        ResourceName::ApplicationLoadStatus,
        ResourceName::PeiprogLoadStatus,
    ]
    .map(|name| standard_memory_resource(&profile, name));

    assert_eq!(
        status_addresses,
        [status_addresses[0], status_addresses[0] + 1, status_addresses[0] + 2, status_addresses[0] + 3,],
        "MV-0705 load-state resources form one contiguous block",
    );

    let address_table = standard_memory_resource(&profile, ResourceName::GroupAddressTable);

    let bus = KnxBus::connect_ip(addr).await.expect("tunnel connects");
    let mut device = BusDeviceManagement::new(&bus, target);

    let facts =
        device.connect(false, &zweidraehte_download::access::Credential::Plain).await.expect("device connection opens");
    assert_eq!(facts.descriptor, 0x0705, "KNX_TARGET_IA {target} is a System 7 (0705) device");

    // The four load-state bytes at B6EAh (ADT, AST, APP, PEI) — a
    // commissioned device answers Loaded (01) on the first three.
    let states = device.read_memory(Space::Standard, status_addresses[0], 4, false).await.expect("load states read");
    eprintln!("load states ADT/AST/APP/PEI: {states:02X?}");

    assert_eq!(states.len(), 4);

    // The RT8 table head: IA-inclusive length, then the IA —
    // which must be the address we are talking to.
    let adt_head = device.read_memory(Space::Standard, address_table, 3, false).await.expect("address table read");
    eprintln!("address table: length {}, IA {:02X?}", adt_head[0], &adt_head[1..3]);

    assert_eq!(&adt_head[1..3], target.as_bytes(), "the address table holds the device's own IA");

    device.disconnect().await.expect("connection closes");
    drop(device);
    bus.disconnect().await.expect("tunnel disconnects");
}

fn standard_memory_resource(profile: &DeviceProfile, name: ResourceName) -> u32 {
    let location = profile
        .remote_resource(name)
        .and_then(|resource| resource.location)
        .unwrap_or_else(|| panic!("MV-0705 has a {name:?} resource"));

    assert_eq!(location.space(), AddressSpace::StandardMemory, "MV-0705 {name:?} is standard memory");

    location.start()
}
