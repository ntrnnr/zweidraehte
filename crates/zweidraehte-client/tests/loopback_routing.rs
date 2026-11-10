//! KNXnet/IP routing over this host's loopback interface: the connector
//! and a plain UDP socket, playing another KNX IP device, exchange frames
//! on a test group routed on `lo`, so no KNX installation on the network
//! sees them.
//!
//! Multicast needs a route on the host, which sandboxes and some CI
//! runners lack, so the test is gated and silently skips otherwise:
//!
//! ```bash
//! KNX_ROUTING_LOOPBACK=1 cargo test -p zweidraehte-client --test loopback_routing
//! ```

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use zweidraehte_client::{IndividualAddress, IpRoutingConnector, KnxConnector, RoutingTarget};

const TEST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 71, 1);

#[tokio::test]
async fn frames_cross_the_routing_group_both_ways() {
    if std::env::var_os("KNX_ROUTING_LOOPBACK").is_none() {
        eprintln!("KNX_ROUTING_LOOPBACK not set; skipping");

        return;
    }

    let mut target = RoutingTarget::new(IndividualAddress::new(1, 0, 250));
    target.group = TEST_GROUP;
    target.interface = Ipv4Addr::LOCALHOST;

    let (mut connector, info) = IpRoutingConnector::connect(target).await.expect("the connector joins the group");

    assert!(info.routing);

    // The peer: another socket on the KNXnet/IP port, in the same group.
    let peer = {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).expect("socket");
        socket.set_reuse_address(true).expect("shared port");
        socket.set_nonblocking(true).expect("non-blocking");
        socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3671).into()).expect("bind");
        socket.set_multicast_if_v4(&Ipv4Addr::LOCALHOST).expect("send on lo");
        socket.join_multicast_v4(&TEST_GROUP, &Ipv4Addr::LOCALHOST).expect("join on lo");
        UdpSocket::from_std(socket.into()).expect("tokio socket")
    };

    // The client sends A_GroupValue_Write 0/0/1 = 1 as L_Data.req; the peer
    // hears a ROUTING_INDICATION with L_Data.ind, and the driver gets the
    // local confirmation.
    let request = [0x11, 0, 0xBC, 0xE0, 0x10, 0xFA, 0x00, 0x01, 1, 0x00, 0x81];
    connector.send_cemi(&request).await.expect("the frame is sent");

    let mut buf = [0u8; 64];
    let len = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let (len, _) = peer.recv_from(&mut buf).await.expect("receive");

            if buf[2..4] == [0x05, 0x30] {
                return len;
            }
        }
    })
    .await
    .expect("the peer hears the indication");

    assert_eq!(buf[6], 0x29);
    assert_eq!(buf[7..len], request[1..]);

    let confirmation = connector.recv_cemi().await.expect("the confirmation");
    assert_eq!(confirmation[0], 0x2E);

    // The peer, 1.1.1, answers; its own frame does not come back to the
    // client as an indication.
    let answer = [0x06, 0x10, 0x05, 0x30, 0, 17, 0x29, 0, 0xBC, 0xE0, 0x11, 0x01, 0x00, 0x01, 1, 0x00, 0x80];
    peer.send_to(&answer, SocketAddrV4::new(TEST_GROUP, 3671)).await.expect("the peer sends");

    let received = tokio::time::timeout(Duration::from_secs(2), connector.recv_cemi())
        .await
        .expect("the client hears the peer")
        .expect("receive");

    assert_eq!(received, answer[6..]);

    connector.close().await.expect("close");
}
