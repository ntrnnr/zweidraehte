//! The zweidraehte client's KNX IP Secure connectors against the DUT: the
//! cases above drive the server with hand-built frames; these check that
//! the real client completes the handshake, opens a tunnel on the address
//! its user may use, carries frames, and reports each refusal the
//! specification defines (03/08/09 §2.4.1, 03/08/04 §5.4.3.3); and that
//! its secure routing acquires the group's timer and exchanges wrapped
//! frames with the DUT (§2.2.2).

use std::time::Duration;

use zweidraehte_client::{
    BusError, IndividualAddress, IpRoutingConnector, IpSecureTunnelConnector, KnxConnector, RoutingSecurity,
    RoutingTarget, SecureCredentials, SecureError, SecureTunnelTarget,
};
use zweidraehte_proto::messages::knxip::ConnectionStatus;

use super::multicast::{McastNet, advance_dut_clock, make_authentic};
use super::{DutMode, IpSecureHarness, IpSecureTest};
use crate::ipc::ip_secure::{
    DUT_BACKBONE_KEY, DUT_DEVICE_AUTH_CODE, DUT_USER1_PASSWORD_HASH, DUT_USER2_PASSWORD_HASH, DUT_USER3_PASSWORD_HASH,
    IP_SECURE_SERIAL_NUMBER,
};

pub fn tests() -> Vec<IpSecureTest> {
    use DutMode::{DataSecure, SecureRouting, SecureUnicast};
    vec![
        IpSecureTest {
            name: "ip_secure_client_routing_carries_frames",
            run: routing_carries_frames,
            mode: SecureRouting,
        },
        IpSecureTest {
            name: "ip_secure_client_tunnel_carries_frames",
            run: tunnel_carries_frames,
            mode: SecureUnicast,
        },
        IpSecureTest { name: "ip_secure_client_wrong_password_fails", run: wrong_password_fails, mode: SecureUnicast },
        IpSecureTest {
            name: "ip_secure_client_device_management_reaches_the_device",
            run: device_management_reaches_the_device,
            mode: SecureUnicast,
        },
        IpSecureTest {
            name: "ip_secure_client_data_secure_over_device_management",
            run: data_secure_over_device_management,
            mode: DataSecure,
        },
        IpSecureTest {
            name: "ip_secure_client_wrong_device_code_fails",
            run: wrong_device_code_fails,
            mode: SecureUnicast,
        },
        IpSecureTest {
            name: "ip_secure_client_unlinked_user_refused",
            run: unlinked_user_refused,
            mode: SecureUnicast,
        },
    ]
}

/// The management user opens a device management connection to the DUT,
/// and the client's bus runs over it as over a bus with the DUT alone on
/// it (03/08/03 §2.6): the connection reports the DUT's own address, and a
/// transport connection to that address carries a device descriptor read
/// to the DUT's application layer and its answer back.
fn device_management_reaches_the_device(harness: &IpSecureHarness) -> Result<(), String> {
    use zweidraehte_client::{BusTarget, DeviceManagementTarget, KnxBus};

    let target = DeviceManagementTarget::Secure(SecureTunnelTarget::device_management(
        harness.addr(),
        DUT_USER1_PASSWORD_HASH,
        Some(DUT_DEVICE_AUTH_CODE),
    ));

    run(async move {
        let bus = tokio::time::timeout(Duration::from_secs(5), KnxBus::connect(&BusTarget::IpDeviceManagement(target)))
            .await
            .map_err(|_| "the connection did not open".to_string())?
            .map_err(|error| format!("connect: {error}"))?;
        let device = bus.interface_address().ok_or("the connection names no device address")?;

        let local = bus.local_interface().ok_or("the connection offers no local management")?;
        if local.direct != Some(device) {
            return Err(format!("expected a direct connection to {device}, got {local:?}"));
        }

        let mut connection = tokio::time::timeout(Duration::from_secs(5), bus.connect_device(device))
            .await
            .map_err(|_| "the transport connection did not open".to_string())?
            .map_err(|error| format!("connect to {device}: {error}"))?;

        let descriptor = tokio::time::timeout(Duration::from_secs(5), connection.device_descriptor_read(0))
            .await
            .map_err(|_| "no device descriptor".to_string())?
            .map_err(|error| format!("device descriptor: {error}"))?;

        // The DUT's stack is a System B one behind its KNX IP side.
        if descriptor != [0x07, 0xB0] {
            return Err(format!("expected the DUT's mask version 07B0, got {descriptor:02X?}"));
        }

        connection.close().await.map_err(|error| format!("close: {error}"))?;
        bus.disconnect().await.map_err(|error| format!("disconnect: {error}"))
    })
}

/// The device's application layer answers a Secure APDU over a device
/// management connection, whose MAC counts all addressing as zero (03/03/07
/// §5.1.3): the client synchronises under the FDSK and reads a property.
fn data_secure_over_device_management(harness: &IpSecureHarness) -> Result<(), String> {
    use zweidraehte_client::{
        BusTarget, DeviceManagementTarget, KnxBus, PropertyAddress, SecurityEntry, SecurityStore,
    };

    /// PID_SERIAL_NUMBER of the Device Object.
    const SERIAL_NUMBER: u16 = 11;

    let target = DeviceManagementTarget::Secure(SecureTunnelTarget::device_management(
        harness.addr(),
        DUT_USER1_PASSWORD_HASH,
        Some(DUT_DEVICE_AUTH_CODE),
    ));

    run(async move {
        let exchange = async {
            // The connection says which address the device has, by which its
            // key is filed.
            let bus = KnxBus::connect(&BusTarget::IpDeviceManagement(target.clone())).await?;
            let device = bus.interface_address().expect("the connection names the device's address");
            bus.disconnect().await?;

            let mut security = SecurityStore::new();
            let entry = SecurityEntry::secure_with_fdsk(DUT_DEVICE_AUTH_CODE, IP_SECURE_SERIAL_NUMBER);
            security.set_device_security(device, entry);

            let target = BusTarget::IpDeviceManagement(target);
            let bus = KnxBus::builder().with_security(security).connect(&target).await?;
            let mut connection = bus.connect_device(device).await?;
            let is_secure = connection.is_secure_management();
            let property = PropertyAddress::indexed(0, SERIAL_NUMBER).expect("PID fits one octet");
            let serial = connection.property_read(property, 1, 1).await?;
            connection.close().await?;
            bus.disconnect().await?;

            Ok::<_, BusError>((is_secure, serial))
        };
        let (is_secure, serial) = tokio::time::timeout(Duration::from_secs(20), exchange)
            .await
            .map_err(|_| "the exchange did not end".to_string())?
            .map_err(|error| error.to_string())?;

        if !is_secure || serial != IP_SECURE_SERIAL_NUMBER {
            return Err(format!("expected the serial number over a secured connection, got {serial:02X?}"));
        }

        Ok(())
    })
}

/// User 2, linked to tunnelling address 15.15.1.
fn user2(harness: &IpSecureHarness) -> SecureTunnelTarget {
    SecureTunnelTarget::new(harness.addr(), SecureCredentials {
        user_id: 2,
        password_hash: DUT_USER2_PASSWORD_HASH,
        device_authentication_code: Some(DUT_DEVICE_AUTH_CODE),
    })
}

/// Run `future` on a runtime of its own: the runner already drives one on
/// this thread, and a runtime cannot block inside another.
fn run<T: Send + 'static>(future: impl Future<Output = T> + Send + 'static) -> T {
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime builds")
            .block_on(future)
    })
    .join()
    .expect("the client case does not panic")
}

async fn connect(target: SecureTunnelTarget) -> Result<IpSecureTunnelConnector, BusError> {
    tokio::time::timeout(Duration::from_secs(5), IpSecureTunnelConnector::connect(target))
        .await
        .map_err(|_| BusError::Timeout)?
        .map(|(connector, _)| connector)
}

/// The session authenticates and the extended CRI opens the tunnel on the
/// requested address. The tunnel is then one device on the DUT's KNX line,
/// whose medium is the (plain) routing group (03/08/04 §2.4, §2.5):
///
/// - what it sends is routed with its address as source, and confirmed to
///   it with L_Data.con;
/// - routed frames for a group, or for its own address, reach it, and
///   frames for the other tunnelling address do not (§2.2.2);
/// - the DUT's own stack answers a request the tunnel addresses to it, and
///   the answer, addressed to the tunnel, comes back through it.
///
/// The connector then closes tunnel, session and stream in order.
fn tunnel_carries_frames(harness: &IpSecureHarness) -> Result<(), String> {
    let peer = McastNet::open(harness.mcast_group)?;
    let mut target = user2(harness);
    target.tunnel_address = Some(IndividualAddress::new(15, 15, 1));
    run(async move {
        let (mut connector, info) =
            tokio::time::timeout(Duration::from_secs(5), IpSecureTunnelConnector::connect(target))
                .await
                .map_err(|_| "the connection did not open".to_string())?
                .map_err(|error| format!("connect: {error}"))?;
        if info.assigned_address != IndividualAddress::new(15, 15, 1) {
            return Err(format!("tunnel opened on {}, expected 15.15.1", info.assigned_address));
        }

        // A_GroupValue_Write 0/0/1 = 1; the server stamps the tunnel's
        // address over the empty source.
        let request = [0x11, 0, 0xBC, 0xE0, 0x00, 0x00, 0x00, 0x01, 1, 0x00, 0x81];
        connector.send_cemi(&request).await.map_err(|error| format!("send: {error}"))?;

        let confirmation = recv(&mut connector).await?.ok_or("no L_Data.con")?;
        if confirmation.first() != Some(&0x2E) || confirmation[2] & 0x01 != 0 || confirmation[4..6] != [0xFF, 0x01] {
            return Err(format!("expected a positive L_Data.con from 15.15.1, got {confirmation:02X?}"));
        }

        let routed = peer.recv_from_dut(Duration::from_millis(500)).ok_or("the frame was not routed")?;
        if routed.get(2..4) != Some(&[0x05, 0x30]) || routed.get(10..12) != Some(&[0xFF, 0x01]) {
            return Err(format!("expected a routing indication from 15.15.1, got {routed:02X?}"));
        }

        // The peer, 1.1.9, writes 0/0/2, then sends to 15.15.2 and to
        // 15.15.1 (A_DeviceDescriptor_Read). Only the first and the last
        // are the tunnel's.
        for destination in [[0x00, 0x02], [0xFF, 0x02], [0xFF, 0x01]] {
            let group = destination == [0x00, 0x02];

            let (ctrl2, apdu) = if group { (0xE0, [0x00, 0x81]) } else { (0x60, [0x03, 0x00]) };

            let routing = [
                0x06,
                0x10,
                0x05,
                0x30,
                0x00,
                0x11,
                0x29,
                0x00,
                0xBC,
                ctrl2,
                0x11,
                0x09,
                destination[0],
                destination[1],
                0x01,
                apdu[0],
                apdu[1],
            ];
            peer.send_frame(&routing)?;
        }

        for expected in [[0x00, 0x02], [0xFF, 0x01]] {
            let indication = recv(&mut connector).await?.ok_or("a routed frame did not reach the tunnel")?;
            if indication.first() != Some(&0x29) || indication[4..8] != [0x11, 0x09, expected[0], expected[1]] {
                return Err(format!("expected L_Data.ind 1.1.9 -> {expected:02X?}, got {indication:02X?}"));
            }
        }

        // A_DeviceDescriptor_Read to the DUT itself, 15.15.0: confirmed,
        // then answered to 15.15.1 with mask version 07B0. A group write
        // goes just before it, so the DUT's routing rate limit holds the
        // read back for a few milliseconds. The DUT's stack is a member of
        // the line and gets the read only when it is sent, so its answer
        // still follows the read's L_Data.con.
        connector.send_cemi(&request).await.map_err(|error| format!("send: {error}"))?;
        let read = [0x11, 0, 0xB0, 0x60, 0x00, 0x00, 0xFF, 0x00, 1, 0x03, 0x00];
        connector.send_cemi(&read).await.map_err(|error| format!("send: {error}"))?;

        for expected in [[0x00, 0x01], [0xFF, 0x00]] {
            let confirmation = recv(&mut connector).await?.ok_or("no L_Data.con")?;
            if confirmation.first() != Some(&0x2E) || confirmation.get(6..8) != Some(&expected) {
                return Err(format!("expected L_Data.con for {expected:02X?}, got {confirmation:02X?}"));
            }
        }

        let response = recv(&mut connector).await?.ok_or("the DUT did not answer through the tunnel")?;
        if response.first() != Some(&0x29)
            || response[4..8] != [0xFF, 0x00, 0xFF, 0x01]
            || response.get(9..13) != Some(&[0x03, 0x40, 0x07, 0xB0])
        {
            return Err(format!("expected A_DeviceDescriptor_Response 15.15.0 -> 15.15.1, got {response:02X?}"));
        }

        if let Some(stray) = recv(&mut connector).await? {
            return Err(format!("unexpected frame through the tunnel: {stray:02X?}"));
        }

        connector.close().await.map_err(|error| format!("close: {error}"))
    })
}

/// The client joins the DUT's secured routing group. Its timer starts at 0,
/// which the DUT, ahead by more than the latency tolerance, answers with
/// the group's time, repeating the client's serial number and tag
/// (§2.2.2.3.2.8): the connection opens without waiting out the
/// acquisition window. The DUT then answers a wrapped
/// A_DeviceDescriptor_Read from the client, which it would not do for a
/// plain one, and the wrapped answer reaches the client.
///
/// The client sends from 127.0.0.2: the DUT drops everything from its own
/// 127.0.0.1 as a multicast echo.
fn routing_carries_frames(harness: &IpSecureHarness) -> Result<(), String> {
    let net = McastNet::open(harness.mcast_group)?;
    let clock = make_authentic(&net)?;
    advance_dut_clock(&net, &clock, 100_000)?;

    let mut target = RoutingTarget::new(IndividualAddress::new(15, 15, 249));
    target.group = harness.mcast_group;
    target.interface = std::net::Ipv4Addr::new(127, 0, 0, 2);
    target.security = Some(RoutingSecurity::with_latency_tolerance(DUT_BACKBONE_KEY, Duration::from_millis(2000), [
        0x00, 0xFA, 0x00, 0x00, 0x00, 0x0C,
    ]));
    run(async move {
        let (mut connector, _) = tokio::time::timeout(Duration::from_secs(3), IpRoutingConnector::connect(target))
            .await
            .map_err(|_| "the group did not answer the client's timer announcement".to_string())?
            .map_err(|error| format!("connect: {error}"))?;

        // A_DeviceDescriptor_Read 15.15.249 -> 15.15.0, connectionless.
        let read = [0x11, 0, 0xB0, 0x60, 0xFF, 0xF9, 0xFF, 0x00, 1, 0x03, 0x00];
        connector.send_cemi(&read).await.map_err(|error| format!("send: {error}"))?;

        let confirmation = recv_routed(&mut connector).await?.ok_or("no L_Data.con")?;
        if confirmation.first() != Some(&0x2E) || confirmation[2] & 0x01 != 0 {
            return Err(format!("expected a positive L_Data.con, got {confirmation:02X?}"));
        }

        let response = recv_routed(&mut connector).await?.ok_or("the DUT did not answer the wrapped request")?;
        if response.first() != Some(&0x29)
            || response[4..8] != [0xFF, 0x00, 0xFF, 0xF9]
            || response.get(9..13) != Some(&[0x03, 0x40, 0x07, 0xB0])
        {
            return Err(format!("expected A_DeviceDescriptor_Response 15.15.0 -> 15.15.249, got {response:02X?}"));
        }

        connector.close().await.map_err(|error| format!("close: {error}"))
    })
}

/// The next cEMI frame from the routing group, or `None` after 500 ms.
async fn recv_routed(connector: &mut IpRoutingConnector) -> Result<Option<Vec<u8>>, String> {
    match tokio::time::timeout(Duration::from_millis(500), connector.recv_cemi()).await {
        Err(_) => Ok(None),
        Ok(result) => result.map(Some).map_err(|error| format!("receive: {error}")),
    }
}

/// The next cEMI frame through the tunnel, or `None` after 500 ms.
async fn recv(connector: &mut IpSecureTunnelConnector) -> Result<Option<Vec<u8>>, String> {
    match tokio::time::timeout(Duration::from_millis(500), connector.recv_cemi()).await {
        Err(_) => Ok(None),
        Ok(frame) => frame.map(Some).map_err(|error| format!("receive: {error}")),
    }
}

fn wrong_password_fails(harness: &IpSecureHarness) -> Result<(), String> {
    let mut target = user2(harness);
    target.credentials.password_hash = [0x99; 16];

    match run(connect(target)) {
        Err(BusError::SecureSession { error: SecureError::AuthenticationFailed, .. }) => Ok(()),
        other => Err(format!("expected AuthenticationFailed, got {:?}", other.map(|_| ()))),
    }
}

/// A server that does not prove the expected device authentication code
/// is not trusted with the password.
fn wrong_device_code_fails(harness: &IpSecureHarness) -> Result<(), String> {
    let mut target = user2(harness);
    target.credentials.device_authentication_code = Some([0x11; 16]);

    match run(connect(target)) {
        Err(BusError::SecureSession { error: SecureError::DeviceNotAuthenticated, .. }) => Ok(()),
        other => Err(format!("expected DeviceNotAuthenticated, got {:?}", other.map(|_| ()))),
    }
}

/// User 3 authenticates but is linked to no tunnelling address: the
/// server refuses the tunnel (E_CONNECTION_TYPE, 03/08/04 §5.4.3.3.2).
fn unlinked_user_refused(harness: &IpSecureHarness) -> Result<(), String> {
    let mut target = user2(harness);
    target.credentials.user_id = 3;
    target.credentials.password_hash = DUT_USER3_PASSWORD_HASH;

    match run(connect(target)) {
        Err(BusError::ConnectionRefused { status: ConnectionStatus::ConnectionTypeNotSupported, .. }) => Ok(()),
        other => Err(format!("expected a refused tunnel, got {:?}", other.map(|_| ()))),
    }
}
