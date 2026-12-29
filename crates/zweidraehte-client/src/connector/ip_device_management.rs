//! Direct management of a KNXnet/IP device through the ordinary bus API.
//!
//! A device management connection (03/08/03) reaches a KNXnet/IP device
//! itself, not the bus behind it. It carries the device's cEMI local
//! management (`M_PropRead`/`M_PropWrite`) and, from version 2 on, its cEMI
//! transport layer (§2.6): application frames to and from the device's
//! application layer, without addresses and without the transport layer's
//! connection protocol.
//!
//! The bus task speaks the link layer. Rather than a second task for this
//! connection, this connector translates between the two, so that the bus
//! task, the device management built on it and every load run unchanged
//! over a direct connection:
//!
//! ```text
//! bus task                          connector                    device
//! L_Data.req  T_Connect          -> (swallowed)
//!             <- L_Data.con
//! L_Data.req  T_Data_Connected n -> T_Data_Connected.req      -> AL
//!             <- L_Data.con, <- L_Data.ind T_ACK n
//! L_Data.ind  T_Data_Connected m <- T_Data_Connected.ind      <- AL
//! L_Data.req  T_ACK m            -> (swallowed)
//! L_Data.req  T_Disconnect       -> (swallowed)
//! M_PropRead.req / .con          <-> (as they are)
//! ```
//!
//! The device-management connection acknowledges delivery (§2.6.1.4). The connector
//! therefore synthesizes the transport acknowledgement expected by the bus task when
//! it sends a frame. Group and broadcast frames receive local confirmation and are
//! discarded.
//!
//! A restart drops the device-management connection. On the next operation the
//! connector retries the connection while the device comes back online.

use std::collections::VecDeque;
use std::net::SocketAddrV4;
use std::time::Duration;

use tokio::time::Instant;
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::encoding::cemi::CemiTransportBuilder;
use zweidraehte_proto::encoding::cemi::{CemiLocalMgmt, CemiLocalMgmtBuilder, CemiMessageCode, CemiTransport};
use zweidraehte_proto::messages::apdu::limits::MAX_APDU_LENGTH_EXTENDED;
use zweidraehte_proto::pid::cemi_server;
use zweidraehte_proto::util::packets::{ParseBuffer as _, SerializablePacket as _, SerializeBuffer as _};

use crate::bus::{BusError as Error, BusResult as Result};
use crate::connector::capture::time_base_from;
use crate::connector::{
    ConnectorInfo, IpSecureTunnelConnector, IpTunnelConnector, KnxConnector, LocalAccess, SecureTunnelTarget,
};

/// How long a device has to come back after it dropped the connection,
/// as an IP device restarting on a new configuration may take.
const RECONNECT_WITHIN: Duration = Duration::from_secs(60);
/// The pause between two attempts to open the connection again.
const RECONNECT_PAUSE: Duration = Duration::from_secs(1);
/// How long the device has to confirm a local property read at opening.
const LOCAL_READ_TIMEOUT: Duration = Duration::from_secs(3);

/// The stand-in for the tool's address on the frames the bus task builds;
/// no frame on this connection carries an address.
const TOOL: IndividualAddress = IndividualAddress::new(0, 0, 0);

/// How long a server has to give a connection for a question that a capture can
/// do without.
const TIME_BASE_OPEN_TIMEOUT: Duration = Duration::from_secs(2);

/// Object types of cEMI local management.
const DEVICE_OBJECT: u16 = 0;
const CEMI_SERVER_OBJECT: u16 = 8;

/// Device object properties read when the connection opens.
mod device_object {
    pub const SERIAL_NUMBER: u8 = 11;
    pub const PROGRAMMING_MODE: u8 = 54;
    pub const MAX_APDU_LENGTH: u8 = 56;
    pub const SUBNET_ADDRESS: u8 = 57;
    pub const DEVICE_ADDRESS: u8 = 58;
}

/// The KNXnet/IP device to manage, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceManagementTarget {
    /// A plain connection over UDP.
    Plain(SocketAddrV4),
    /// A KNX IP Secure connection over TCP, as the management user
    /// ([`SecureTunnelTarget::device_management`]).
    Secure(SecureTunnelTarget),
}

impl DeviceManagementTarget {
    /// Device-management server endpoint.
    pub fn server(&self) -> SocketAddrV4 {
        match self {
            Self::Plain(server) => *server,
            Self::Secure(target) => target.server,
        }
    }

    async fn open(&self) -> Result<Inner> {
        match self {
            Self::Plain(server) => Ok(Inner::Plain(IpTunnelConnector::connect_device_management(*server).await?.0)),
            Self::Secure(target) => {
                let mut target = target.clone();
                target.device_management = true;

                Ok(Inner::Secure(IpSecureTunnelConnector::connect(target).await?.0))
            }
        }
    }
}

// One per connection: the size of either variant does not matter.
#[allow(clippy::large_enum_variant)]
enum Inner {
    Plain(IpTunnelConnector),
    Secure(IpSecureTunnelConnector),
}

impl Inner {
    async fn send(&mut self, cemi: &[u8]) -> Result<()> {
        match self {
            Self::Plain(connector) => connector.send_cemi(cemi).await,
            Self::Secure(connector) => connector.send_cemi(cemi).await,
        }
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Plain(connector) => connector.recv_cemi().await,
            Self::Secure(connector) => connector.recv_cemi().await,
        }
    }

    async fn close(&mut self) -> Result<()> {
        match self {
            Self::Plain(connector) => connector.close().await,
            Self::Secure(connector) => connector.close().await,
        }
    }

    /// One element at index 1 of a property of the device's first object of
    /// `object_type`, by its local management.
    async fn read_property(&mut self, object_type: u16, property_id: u8) -> Result<Vec<u8>> {
        let builder = CemiLocalMgmtBuilder {
            message_code: CemiMessageCode::MPropReadReq,
            object_type,
            object_instance: 1,
            property_id,
            count: 1,
            start_index: 1,
            data: &[],
        };
        let mut request = vec![0; builder.bytes_len()];
        let mut cursor = request.as_mut_slice();
        cursor.serialize(&builder);

        self.send(&request).await?;

        let deadline = Instant::now() + LOCAL_READ_TIMEOUT;

        loop {
            let frame = tokio::time::timeout_at(deadline, self.recv()).await.map_err(|_| Error::Timeout)??;
            let mut bytes = frame.as_slice();

            let Ok(confirmation) = bytes.parse::<CemiLocalMgmt<_>>() else { continue };

            if confirmation.message_code != CemiMessageCode::MPropReadCon
                || (confirmation.object_type, confirmation.property_id) != (object_type, property_id)
            {
                continue;
            }

            if confirmation.count == 0 {
                return Err(Error::LocalPropertyRefused {
                    object_type,
                    property_id,
                    code: confirmation.data.first().copied(),
                });
            }

            return Ok(confirmation.data.to_vec());
        }
    }
}

/// How long a tick of the extended timestamps of the server `target` is, in
/// nanoseconds. `None` if it sends none.
///
/// This opens a connection for that one question.
///
/// # Errors
///
/// The server gives no connection, or does not answer.
pub(super) async fn ask_time_base(target: &DeviceManagementTarget) -> Result<Option<u32>> {
    let mut connection =
        tokio::time::timeout(TIME_BASE_OPEN_TIMEOUT, target.open()).await.map_err(|_| Error::Timeout)??;
    let answer = connection.read_property(CEMI_SERVER_OBJECT, cemi_server::TIME_BASE as u8).await;

    // Whatever the answer: a server can have a single connection for device
    // management, and keeps one that is not closed for two minutes.
    if let Err(error) = connection.close().await {
        log::debug!("The connection to {} was not closed: {error}", target.server());
    }

    match answer {
        Ok(value) => Ok(time_base_from(&value)),
        // Optional: a server without such timestamps has no time base
        // (03/06/03 §4.1.4.3.3).
        Err(Error::LocalPropertyRefused { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Tool address, device address and next incoming transport sequence number inferred
/// from the current conversation.
#[derive(Debug, Clone, Copy)]
struct Conversation {
    tool: IndividualAddress,
    device: IndividualAddress,
    received: u8,
}

/// A KNXnet/IP device management connection the bus task can run over.
/// See the module docs.
pub struct DeviceManagementConnector {
    target: DeviceManagementTarget,
    /// The open connection; `None` after the device dropped it, until it
    /// is opened again.
    inner: Option<Inner>,
    /// Frames for the bus task that the connector made up, before anything
    /// the device sends.
    inbox: VecDeque<Vec<u8>>,
    /// The connected conversation the bus task opened, if any.
    connected: Option<Conversation>,
    /// The last connectionless exchange: answers to it come from there.
    individual: Option<Conversation>,
}

impl DeviceManagementConnector {
    /// Open a direct management connection to `target` and read its individual
    /// address, serial number and maximum APDU size.
    ///
    /// # Errors
    ///
    /// The connection cannot be opened, or the device does not tell its
    /// address.
    pub async fn connect(target: DeviceManagementTarget) -> Result<(Self, ConnectorInfo)> {
        let inner = target.open().await?;
        let mut connector =
            Self { target, inner: Some(inner), inbox: VecDeque::new(), connected: None, individual: None };

        let subnet = connector.read_device_property(device_object::SUBNET_ADDRESS).await?;
        let device = connector.read_device_property(device_object::DEVICE_ADDRESS).await?;

        let (Some(&subnet), Some(&device)) = (subnet.first(), device.first()) else {
            return Err(Error::Parse("empty device address property"));
        };

        let address = IndividualAddress([subnet, device]);
        let serial = connector
            .read_device_property(device_object::SERIAL_NUMBER)
            .await
            .ok()
            .and_then(|serial| <[u8; 6]>::try_from(serial.as_slice()).ok());
        let programming_mode_readable = connector.read_device_property(device_object::PROGRAMMING_MODE).await.is_ok();

        let max_apdu = match connector.read_device_property(device_object::MAX_APDU_LENGTH).await.as_deref() {
            Ok([high, low]) => u16::from_be_bytes([*high, *low]),
            _ => MAX_APDU_LENGTH_EXTENDED,
        };

        log::info!("Device management connected to {address} at {}", connector.target.server());

        let local = LocalAccess::new(serial, programming_mode_readable).direct(address);

        Ok((connector, ConnectorInfo::new(TOOL, max_apdu).with_local(Some(local))))
    }

    /// A device object property, read locally before the bus task owns the
    /// connection.
    async fn read_device_property(&mut self, property_id: u8) -> Result<Vec<u8>> {
        let inner = self.inner.as_mut().expect("the connection is open while it is set up");

        inner.read_property(DEVICE_OBJECT, property_id).await
    }

    /// The open connection, opened again where the device dropped it.
    async fn open(&mut self) -> Result<&mut Inner> {
        if self.inner.is_none() {
            let deadline = Instant::now() + RECONNECT_WITHIN;

            loop {
                match self.target.open().await {
                    Ok(inner) => {
                        log::info!("Device management connection to {} is back", self.target.server());
                        self.inner = Some(inner);

                        break;
                    }
                    Err(error) if Instant::now() + RECONNECT_PAUSE < deadline => {
                        log::debug!("Device management connection still down: {error}");
                        tokio::time::sleep(RECONNECT_PAUSE).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        Ok(self.inner.as_mut().expect("the connection was just opened"))
    }

    /// Send `cemi` to the device; a failure drops the connection, to be
    /// opened again when it is next used.
    async fn send_to_device(&mut self, cemi: &[u8]) -> Result<()> {
        let result = self.open().await?.send(cemi).await;

        if result.is_err() {
            self.inner = None;
        }

        result
    }

    /// Convert an incoming frame to a bus indication. Return `None` for messages the
    /// bus task does not consume.
    fn translate_received(&mut self, cemi: Vec<u8>) -> Option<Vec<u8>> {
        let code = CemiMessageCode::from(*cemi.first()?);

        match code {
            CemiMessageCode::TDataConnectedInd | CemiMessageCode::TDataIndividualInd => {
                let mut bytes = cemi.as_slice();
                let frame = bytes.parse::<CemiTransport<_>>().ok()?;
                let (&first, rest) = frame.tpdu.split_first()?;
                let apci_high = first & 0x03;

                if code == CemiMessageCode::TDataConnectedInd {
                    let conversation = self.connected.as_mut()?;
                    let tpci = 0x40 | (conversation.received << 2) | apci_high;

                    conversation.received = (conversation.received + 1) & 0x0F;

                    Some(indication(conversation.device, conversation.tool, tpci, rest))
                } else {
                    let conversation = self.individual?;
                    Some(indication(conversation.device, conversation.tool, apci_high, rest))
                }
            }
            // The device's local management answers go up as they are.
            _ if code_is_local_confirmation(code) => Some(cemi),
            _ => None,
        }
    }
}

/// Whether `code` is a confirmation of local device management.
fn code_is_local_confirmation(code: CemiMessageCode) -> bool {
    matches!(
        code,
        CemiMessageCode::MPropReadCon | CemiMessageCode::MPropWriteCon | CemiMessageCode::MFuncPropCommandCon
    )
}

/// An `L_Data.ind` from `source` to `destination` with the transport
/// control octet `tpci` (whose low two bits are the APCI's high ones) and
/// the rest of the TPDU after it.
fn indication(source: IndividualAddress, destination: IndividualAddress, tpci: u8, rest: &[u8]) -> Vec<u8> {
    // A standard frame carries up to 15 octets after the TPCI octet.
    let control = if rest.len() <= 15 { 0xB0 } else { 0x30 };

    let mut frame = vec![CemiMessageCode::LDataInd.into(), 0x00, control, 0x60];
    frame.extend_from_slice(&source.0);
    frame.extend_from_slice(&destination.0);
    frame.push(u8::try_from(rest.len()).expect("a TPDU fits its length octet"));
    frame.push(tpci);
    frame.extend_from_slice(rest);

    frame
}

/// The cEMI transport layer request `code` carrying the TPDU of an
/// `L_Data.req`, whose transport control bits it has no room for.
fn transport_request(code: CemiMessageCode, tpdu: &[u8]) -> Vec<u8> {
    let mut stripped = tpdu.to_vec();
    stripped[0] &= 0x03;

    let builder = CemiTransportBuilder { message_code: code, tpdu: &stripped };
    let mut frame = vec![0; builder.bytes_len()];
    let mut cursor = frame.as_mut_slice();
    cursor.serialize(&builder);

    frame
}

impl KnxConnector for DeviceManagementConnector {
    async fn send_cemi(&mut self, cemi: &[u8]) -> Result<()> {
        let Some(&code) = cemi.first() else { return Ok(()) };

        if CemiMessageCode::from(code) != CemiMessageCode::LDataReq {
            // Local device management goes to the device as it is.
            return self.send_to_device(cemi).await;
        }

        // An L_Data.req: MC, AddIL, additional information, control 1 and
        // 2, source, destination, length, TPDU.
        let offset = 2 + usize::from(*cemi.get(1).ok_or(Error::Parse("cEMI frame without its header"))?);
        let header = cemi.get(offset..offset + 7).ok_or(Error::Parse("cEMI frame without its addresses"))?;
        let tpdu =
            cemi.get(offset + 7..).filter(|tpdu| !tpdu.is_empty()).ok_or(Error::Parse("cEMI frame without TPDU"))?;
        let individual = header[1] & 0x80 == 0;
        let tool = IndividualAddress([header[2], header[3]]);
        let device = IndividualAddress([header[4], header[5]]);
        let tpci = tpdu[0];

        // Every frame is taken by the device's side as soon as it is sent;
        // the confirmation is the request with its message code changed.
        let mut confirmation = cemi.to_vec();
        confirmation[0] = CemiMessageCode::LDataCon.into();

        if !individual {
            // A group or broadcast frame reaches nobody over a connection
            // to one device.
            self.inbox.push_back(confirmation);

            return Ok(());
        }

        match tpci {
            // T_Connect: the device's transport layer is the cEMI one for
            // as long as the connection lasts (§2.6.1.2).
            0x80 => self.connected = Some(Conversation { tool, device, received: 0 }),
            // T_Disconnect.
            0x81 => self.connected = None,
            // T_ACK and T_NAK of what the connector handed up.
            tpci if tpci & 0xC2 == 0xC2 => {}
            // Numbered data: T_Data_Connected, acknowledged at once.
            tpci if tpci & 0xC0 == 0x40 => {
                self.send_to_device(&transport_request(CemiMessageCode::TDataConnectedReq, tpdu)).await?;

                let sequence = (tpci >> 2) & 0x0F;
                self.inbox.push_back(confirmation);
                self.inbox.push_back(indication(device, tool, 0xC2 | (sequence << 2), &[]));

                return Ok(());
            }
            // Unnumbered data: T_Data_Individual.
            tpci if tpci & 0xC0 == 0x00 => {
                self.individual = Some(Conversation { tool, device, received: 0 });
                self.send_to_device(&transport_request(CemiMessageCode::TDataIndividualReq, tpdu)).await?;
            }
            _ => {}
        }

        self.inbox.push_back(confirmation);

        Ok(())
    }

    async fn recv_cemi(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(frame) = self.inbox.pop_front() {
                return Ok(frame);
            }

            // A connection the device dropped is opened again here too: the
            // bus task waits here whenever it is idle.
            let received = self.open().await?.recv().await;

            match received {
                Ok(cemi) => {
                    if let Some(frame) = self.translate_received(cemi) {
                        return Ok(frame);
                    }
                }
                Err(error) => {
                    log::info!("Device management connection to {} dropped: {error}", self.target.server());
                    self.inner = None;
                }
            }
        }
    }

    async fn close(&mut self) -> Result<()> {
        match self.inner.as_mut() {
            Some(inner) => inner.close().await,
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connected_frame_loses_its_transport_bits_and_an_answer_gains_them() {
        // A_PropertyValue_Read (03D5) in connected data number 3.
        let tpdu = [0x40 | (3 << 2) | 0x03, 0xD5, 0x00, 0x0B, 0x10, 0x01];
        let request = transport_request(CemiMessageCode::TDataConnectedReq, &tpdu);
        assert_eq!(request, [0x41, 0x00, 0, 0, 0, 0, 0, 0, 0x05, 0x03, 0xD5, 0x00, 0x0B, 0x10, 0x01]);

        // The answer arrives without them, and is handed up as the next
        // number of the device's side of the conversation.
        let device = IndividualAddress::new(1, 1, 5);
        let mut connector = DeviceManagementConnector {
            target: DeviceManagementTarget::Plain(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 3671)),
            inner: None,
            inbox: VecDeque::new(),
            connected: Some(Conversation { tool: TOOL, device, received: 2 }),
            individual: None,
        };

        let answer = [0x89, 0x00, 0, 0, 0, 0, 0, 0, 0x02, 0x03, 0xD6, 0x42];
        let frame = connector.translate_received(answer.to_vec()).expect("an indication");
        assert_eq!(frame, [0x29, 0x00, 0xB0, 0x60, 0x11, 0x05, 0x00, 0x00, 0x02, 0x40 | (2 << 2) | 0x03, 0xD6, 0x42]);
        assert_eq!(connector.connected.expect("still connected").received, 3);

        // Without a conversation, a connected answer has nowhere to go.
        connector.connected = None;

        assert!(connector.translate_received(answer.to_vec()).is_none());
    }
}
