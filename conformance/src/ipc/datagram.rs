//! The UDP datagrams a KNX/IP DUT exchanges with the runner.
//!
//! A KNX/IP DUT runs its own KNXnet/IP link layer over UDP sockets that
//! the IPC channel stands in for. Each injected or captured frame carries
//! one datagram with its destination and source endpoints, so the DUT can
//! deliver it to the socket that would receive it, and the runner can tell
//! a routing multicast from a unicast reply.
//!
//! Layout: destination address (4) and port (2), source address (4) and
//! port (2), all big-endian, then the UDP payload.

use std::net::{Ipv4Addr, SocketAddrV4};

/// Octets before the payload.
const HEADER_LEN: usize = 12;

/// One UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub destination: SocketAddrV4,
    pub source: SocketAddrV4,
    pub payload: Vec<u8>,
}

impl Datagram {
    /// The datagram as a frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut frame = Vec::with_capacity(HEADER_LEN + self.payload.len());

        for endpoint in [self.destination, self.source] {
            frame.extend_from_slice(&endpoint.ip().octets());
            frame.extend_from_slice(&endpoint.port().to_be_bytes());
        }

        frame.extend_from_slice(&self.payload);

        frame
    }

    /// The datagram a frame carries, or `None` for a frame too short to
    /// carry one.
    pub fn decode(frame: &[u8]) -> Option<Self> {
        if frame.len() < HEADER_LEN {
            return None;
        }

        let endpoint = |at: usize| {
            let ip = Ipv4Addr::new(frame[at], frame[at + 1], frame[at + 2], frame[at + 3]);
            SocketAddrV4::new(ip, u16::from_be_bytes([frame[at + 4], frame[at + 5]]))
        };

        Some(Self { destination: endpoint(0), source: endpoint(6), payload: frame[HEADER_LEN..].to_vec() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_round_trips() {
        let datagram = Datagram {
            destination: SocketAddrV4::new(Ipv4Addr::new(224, 0, 23, 12), 3671),
            source: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 3671),
            payload: vec![0x06, 0x10, 0x05, 0x30],
        };

        assert_eq!(Datagram::decode(&datagram.encode()), Some(datagram));
        assert_eq!(Datagram::decode(&[0; 11]), None);
    }
}
