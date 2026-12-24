//! Tunneling connection handler (ConnectionType 0x04).
//!
//! Manages KNX/IP Tunneling connections per KNX spec 03/08/04. Each tunneling
//! connection gets assigned one of the device's additional individual addresses
//! (from PID_ADDITIONAL_INDIVIDUAL_ADDRESSES) and provides transparent access
//! to the KNX bus via cEMI L_Data frames.
//!
//! ## Connection acceptance (spec §4.3, Figure 6)
//!
//! The server supports both Basic CRI (auto-assign an available IA) and
//! Extended CRI (client requests a specific IA). Only the Data Link Layer
//! tunneling layer (0x02) is supported; Raw and BusMonitor are rejected.
//!
//! ## Frame flow
//!
//! Client → server: `TunnelingRequest` with cEMI `L_Data.req` → ACK'd (UDP
//! only, 03/08/04 §2.6) and handed to the KNX/IP runtime via
//! `DataFrameAction::Inject`, which sends it on the KNX subnetwork and
//! answers with `L_Data.con`. Source address 0x0000 in the cEMI is replaced
//! with the connection's IA.
//!
//! Server → client: frames on the KNX subnetwork are forwarded by the
//! connection manager, to the channels [`channels_for_bus_indication`]
//! selects; this handler provides the slot state.
//!
//! [`channels_for_bus_indication`]: TunnelConnectionHandler::channels_for_bus_indication
//!
//! ## Feature services (spec §4.6)
//!
//! Eight interface features are supported via `TunnelingFeatureGet` /
//! `TunnelingFeatureSet` / `TunnelingFeatureResponse`:
//!
//! | ID | Feature | Get | Set |
//! |----|---------|-----|-----|
//! | 0x01 | Supported EMI type | yes | no |
//! | 0x02 | Host Device Descriptor Type 0 | yes | no |
//! | 0x03 | Bus connection status | yes | no |
//! | 0x04 | KNX manufacturer code | yes | no |
//! | 0x05 | Active EMI type | yes | no |
//! | 0x06 | Individual address | yes | no |
//! | 0x07 | Max APDU length | yes | no |
//! | 0x08 | Feature info enable | yes | yes |

use embassy_time::Instant;

use crate::buffers::DynBufferManager;
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::encoding::cemi::CemiMessageCode;
use zweidraehte_proto::messages::knxip::substructs::{CRD, CRI, TunnelingCRD, TunnelingLayer, TunnelingSlotInfo};
use zweidraehte_proto::messages::knxip::{
    ConnectionStatus, KNXnetIPServiceType, TunnelingAck, TunnelingAckBuilder, TunnelingFeatureGet,
    TunnelingFeatureResponseBuilder, TunnelingFeatureSet, TunnelingRequest, TunnelingRequestBuilder,
};
use zweidraehte_proto::util::packets::{ParseBuffer, SerializeBuffer};

use super::super::context::{IpAdditionalIndividualAddressContext, RemoteRestartContext, request_cemi_reset};
use super::super::types::{PendingResponse, ResponseTarget, ServerError};
use super::{
    AcceptedConnection, ConnectAccess, ConnectionContext, ConnectionTransport, ConnectionTypeHandler, DataFrameAction,
};

use zweidraehte_proto::messages::knxip::tunneling_feature_id as feature_id;

// ============================================================================
// Handler
// ============================================================================

/// Handler for Tunneling connections (ConnectionType 0x04).
///
/// Manages a fixed set of tunneling slots, one per additional individual
/// address configured on the device. Each slot can be bound to at most one
/// active connection. Only Data Link Layer tunneling (0x02) is supported.
///
/// Slot `i` is element `i` of PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, read live
/// from `A` whenever an address is needed, never copied: ETS changes a
/// tunnelling address with a property write and expects it in use once the
/// write is confirmed, without a restart (03/08/04 §4.2.3.5.2), even on the
/// connection that performs the write.
///
/// The const generic `N` is the maximum number of tunneling slots
/// (additional individual addresses).
pub struct TunnelConnectionHandler<'a, A: IpAdditionalIndividualAddressContext + Copy, const N: usize> {
    /// Live source of the slot addresses (a reference to the context).
    addresses: A,

    /// The channel ID using each slot, if any.
    active_channels: [Option<u8>; N],

    /// Device Descriptor Type 0 for feature responses.
    device_descriptor_type_0: u16,

    /// KNX manufacturer code (big-endian, 2 bytes).
    manufacturer_code: u16,

    /// Maximum APDU length supported by the device.
    max_apdu_length: u16,

    /// Per-connection feature info enable bitmask.
    /// Bit M = feature M is enabled for unsolicited notifications.
    /// Indexed by slot index, parallel to `active_channels`.
    feature_info_enable: [u8; N],

    /// Bus connection status: true = bus is connected.
    /// This would be updated by the composite link layer when the bus
    /// link goes up/down.
    bus_connected: bool,

    /// Live count of currently-open tunnel connections, kept in sync
    /// with `active_channels`. Read by the composite IP-Interface
    /// address checker to decide whether to over-ACK group frames.
    tunnel_occupancy: &'a super::TunnelOccupancy,

    /// Where an `M_Reset.req` restarts the device.
    restart: &'a dyn RemoteRestartContext,
}

impl<'a, A: IpAdditionalIndividualAddressContext + Copy, const N: usize> TunnelConnectionHandler<'a, A, N> {
    /// Create a new tunneling handler whose slots follow the
    /// `PID_ADDITIONAL_INDIVIDUAL_ADDRESSES` that `addresses` provides: one
    /// connection per assigned address, at most `N`.
    pub fn new(
        addresses: A,
        restart: &'a dyn RemoteRestartContext,
        device_descriptor_type_0: u16,
        manufacturer_code: u16,
        max_apdu_length: u16,
        tunnel_occupancy: &'a super::TunnelOccupancy,
    ) -> Self {
        Self {
            addresses,
            restart,
            active_channels: [None; N],
            device_descriptor_type_0,
            manufacturer_code,
            max_apdu_length,
            feature_info_enable: [0u8; N],
            bus_connected: true,
            tunnel_occupancy,
        }
    }

    /// The current PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, at most `N` of them.
    ///
    /// Read afresh by every operation that needs a slot address; the list can
    /// change between any two frames.
    fn current_addresses(&self) -> ([IndividualAddress; N], usize) {
        let mut addresses = [IndividualAddress::default(); N];
        let count = self.addresses.write_additional_individual_addresses(&mut addresses);
        (addresses, count)
    }

    /// The current address of slot `slot_idx`, if its element is assigned.
    fn slot_address(&self, slot_idx: usize) -> Option<IndividualAddress> {
        let (addresses, count) = self.current_addresses();
        addresses[..count].get(slot_idx).copied()
    }

    /// Set the bus connection status. When the bus goes down, tunnel
    /// clients that enabled feature info for bus status should be notified.
    pub fn set_bus_connected(&mut self, connected: bool) {
        self.bus_connected = connected;
    }

    /// Return a snapshot of the current tunneling slot status for use in
    /// the TunnelingInfo DIB (SearchResponseExtended).
    ///
    /// Each slot produces a `TunnelingSlotInfo` with:
    /// - The slot's individual address
    /// - A 16-bit status word where bit 0 = 1 means "slot is not free"
    ///   (i.e., currently occupied by an active connection)
    ///
    /// Also returns the device's max APDU length (needed by the DIB header).
    pub fn slot_info(&self) -> (u16, heapless::Vec<TunnelingSlotInfo, N>) {
        let (addresses, count) = self.current_addresses();
        let mut infos = heapless::Vec::new();
        for (slot_idx, &individual_address) in addresses[..count].iter().enumerate() {
            let occupied = self.active_channels[slot_idx].is_some();
            // Bit 0: 1 = not free (occupied), 0 = free
            let status_word: u16 = if occupied { 0x0001 } else { 0x0000 };
            let _ = infos.push(TunnelingSlotInfo { individual_address, status: status_word.into() });
        }
        (self.max_apdu_length, infos)
    }

    /// Determine which active tunnel channels should receive a forwarded
    /// bus indication, based on the cEMI destination address.
    ///
    /// Returns channel IDs for all matching connections:
    /// - Group-addressed / broadcast frames → all active connections
    /// - Individually-addressed frames → only the connection whose
    ///   assigned IA matches the destination
    ///
    /// The `cemi_data` must be a raw cEMI L_Data.ind frame. The destination
    /// address is extracted from the cEMI header:
    ///   `[mc(1) + add_info_len(1) + add_info(N) + ctrl1(1) + ctrl2(1) + src(2) + dst(2)]`
    /// where `ctrl2` bit 7 is the address type flag (1 = group).
    /// EFF is intentionally opaque here: this is external cEMI delivery
    /// (03/02/02 §2.11), not local S-mode interpretation. In particular,
    /// LTE multicast must reach the clients despite the local EFF=0 policy.
    pub fn channels_for_bus_indication(&self, cemi_data: &[u8]) -> heapless::Vec<u8, N> {
        let mut channels = heapless::Vec::new();

        // Parse cEMI to extract destination address type and address.
        // We need at least: mc(1) + add_info_len(1) + ctrl1(1) + ctrl2(1) + src(2) + dst(2) = 8 bytes
        // (with add_info_len = 0).
        if cemi_data.len() < 2 {
            return channels;
        }

        let add_info_len = cemi_data[1] as usize;
        let ctrl2_offset = 2 + add_info_len + 1; // skip mc + add_info_len + add_info + ctrl1

        let dst_offset = ctrl2_offset + 1 + 2; // skip ctrl2 + src(2)

        if cemi_data.len() < dst_offset + 2 {
            return channels;
        }

        let ctrl2 = cemi_data[ctrl2_offset];
        let is_group_addressed = (ctrl2 & 0x80) != 0;
        let dst_hi = cemi_data[dst_offset];
        let dst_lo = cemi_data[dst_offset + 1];

        // Tunnelling §2.2.2 limits individual delivery to the assigned IA;
        // destination zero is broadcast only when group-addressed.
        if is_group_addressed {
            // Group address or broadcast: forward to all active connections.
            for channel_id in self.active_channels.iter().flatten() {
                let _ = channels.push(*channel_id);
            }
        } else {
            // Individual address: forward only to the connection whose IA matches.
            let dst_addr = IndividualAddress::from_bytes(&[dst_hi, dst_lo]);
            let (addresses, count) = self.current_addresses();

            if let Some(channel_id) = self.active_channel_for_address(&addresses[..count], dst_addr) {
                let _ = channels.push(channel_id);
            }
        }

        channels
    }

    /// Find a slot by channel ID.
    fn slot_index_for_channel(&self, channel_id: u8) -> Option<usize> {
        self.active_channels.iter().position(|&channel| channel == Some(channel_id))
    }

    /// Configured addresses may repeat, but only one matching slot may be active.
    fn active_channel_for_address(&self, addresses: &[IndividualAddress], addr: IndividualAddress) -> Option<u8> {
        addresses
            .iter()
            .zip(&self.active_channels)
            .find_map(|(&slot_addr, &channel)| channel.filter(|_| slot_addr == addr))
    }

    /// The TUNNELLING_ACK (E_NO_ERROR) for a received request, if the
    /// connection's transport has one: TCP has none (03/08/04 §2.6.2).
    fn ack(
        sequence_counter: u8,
        conn: &ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Result<Option<PendingResponse>, ServerError> {
        if matches!(conn.transport, ConnectionTransport::Tcp { .. }) {
            return Ok(None);
        }

        let builder = TunnelingAckBuilder::new(conn.channel_id, sequence_counter, ConnectionStatus::NoError);

        let Some(mut buffer) = buffer_manager.try_alloc() else {
            warn!("Tunnel: no buffer for ACK (channel {})", conn.channel_id);

            return Err(ServerError::InternalError);
        };

        buffer.serialize(&builder);

        Ok(Some(PendingResponse { buffer, target: conn.response_target() }))
    }

    /// Take in a request of the client by its sequence number, which counts
    /// for the feature services as for TUNNELLING_REQUEST (03/08/04 §3.1).
    fn accept(
        sequence_counter: u8,
        conn: &mut ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Result<Accepted, ServerError> {
        let expected_seq = conn.recv_sequence_counter;

        // Sequence counter validation, UDP only: over TCP the receiver does
        // not evaluate it (03/08/04 §2.6.2).
        let is_tcp = matches!(conn.transport, ConnectionTransport::Tcp { .. });

        if is_tcp || sequence_counter == expected_seq {
            conn.recv_sequence_counter = expected_seq.wrapping_add(1);
            conn.last_activity = Instant::now();

            Ok(Accepted::New(Self::ack(sequence_counter, conn, buffer_manager)?))
        } else if sequence_counter == expected_seq.wrapping_sub(1) {
            // One less than expected: acknowledge again, discard (§2.6.1).
            Ok(Accepted::Discarded(Self::ack(sequence_counter, conn, buffer_manager)?))
        } else {
            // Neither expected nor one less: no reply, discard (§2.6.1).
            debug!(
                "Tunnel sequence counter mismatch: got {}, expected {} (channel {}), discarded",
                sequence_counter, expected_seq, conn.channel_id
            );

            Ok(Accepted::Discarded(None))
        }
    }

    /// Handle a tunneling feature GET request.
    ///
    /// Returns the feature value bytes for the requested feature, or `None`
    /// if the feature is unknown.
    fn get_feature_value(&self, feature_id: u8, slot_idx: usize) -> Option<heapless::Vec<u8, 4>> {
        let mut value = heapless::Vec::new();

        match feature_id {
            feature_id::SUPPORTED_EMI_TYPE => {
                // 0x01 = cEMI only
                let _ = value.push(0x01);
            }
            feature_id::HOST_DEVICE_DESCRIPTOR_TYPE_0 => {
                let _ = value.extend_from_slice(&self.device_descriptor_type_0.to_be_bytes());
            }
            feature_id::BUS_CONNECTION_STATUS => {
                let _ = value.push(if self.bus_connected { 0x01 } else { 0x00 });
            }
            feature_id::KNX_MANUFACTURER_CODE => {
                let _ = value.extend_from_slice(&self.manufacturer_code.to_be_bytes());
            }
            feature_id::ACTIVE_EMI_TYPE => {
                // 0x01 = cEMI (always)
                let _ = value.push(0x01);
            }
            feature_id::INDIVIDUAL_ADDRESS => {
                // A slot whose element was removed has no address to report.
                let addr = self.slot_address(slot_idx)?;
                let _ = value.extend_from_slice(addr.as_bytes());
            }
            feature_id::MAX_APDU_LENGTH => {
                let _ = value.extend_from_slice(&self.max_apdu_length.to_be_bytes());
            }
            feature_id::FEATURE_INFO_ENABLE => {
                let _ = value.push(self.feature_info_enable[slot_idx]);
            }
            _ => return None,
        }

        Some(value)
    }

    /// Handle a tunneling feature SET request.
    ///
    /// Returns `true` if the feature was set successfully, `false` if the
    /// feature is read-only or unknown.
    fn set_feature_value(&mut self, feature_id: u8, slot_idx: usize, data: &[u8]) -> bool {
        match feature_id {
            feature_id::FEATURE_INFO_ENABLE => {
                // Only feature info enable is writable. Single byte value.
                if let Some(&val) = data.first() {
                    self.feature_info_enable[slot_idx] = val;
                    true
                } else {
                    false
                }
            }
            // All other features are read-only.
            _ => false,
        }
    }

    /// Acknowledge a feature request, and answer it with the frame that
    /// `serialize` writes.
    ///
    /// The answer is a frame of the server like any other: it takes the
    /// connection's next sequence number, and waits for its acknowledgement
    /// (03/08/04 §3.1).
    fn answer_feature_request(
        ack: Option<PendingResponse>,
        response: &TunnelingFeatureResponseBuilder,
        conn: &mut ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> DataFrameAction {
        let mut responses: heapless::Vec<_, 4> = ack.into_iter().collect();

        if let Some(mut buffer) = buffer_manager.try_alloc() {
            buffer.serialize(response);

            if let Some(response) = conn.send_data_frame(buffer, buffer_manager) {
                let _ = responses.push(response);
            }
        } else {
            warn!("Tunnel: no buffer for feature response (channel {})", conn.channel_id);
        }

        DataFrameAction::Responses(responses)
    }
}

/// The return code of a feature that is unknown or cannot be written.
// TODO: the standard has a code for each case (03/08/04 §3.3 and §3.5), such as
// E_ADDRESS_VOID for an unknown feature and E_ACCESS_READ_ONLY for a write.
const FEATURE_REFUSED: u8 = 0x01;

/// What becomes of a request, by its sequence number.
enum Accepted {
    /// It is the next one, to be processed and acknowledged with this. `None`
    /// on TCP, which has no acknowledgements.
    New(Option<PendingResponse>),
    /// It is not to be processed. A repetition is acknowledged with this; a
    /// request out of sequence gets no reply at all.
    Discarded(Option<PendingResponse>),
}

impl<A: IpAdditionalIndividualAddressContext + Copy, const N: usize> ConnectionTypeHandler
    for TunnelConnectionHandler<'_, A, N>
{
    fn accept_connection(
        &mut self,
        channel_id: u8,
        cri: &CRI,
        access: &ConnectAccess,
    ) -> Result<AcceptedConnection, ConnectionStatus> {
        let CRI::Tunnel(tunnel_cri) = cri else {
            return Err(ConnectionStatus::ConnectionTypeNotSupported);
        };

        // A secured tunnelling family admits a user other than the
        // management user only to the addresses PID_TUNNELLING_USERS links
        // it to. One linked to none is not configured for tunnelling at
        // all: E_CONNECTION_TYPE (03/08/04 §5.4.3.3.2 step 3).
        if access.tunnel_restricted && access.tunnel_slots == 0 {
            debug!("Rejecting tunnel connection: user not authorised for tunnelling");
            return Err(ConnectionStatus::ConnectionTypeNotSupported);
        }

        // Only Data Link Layer tunneling is supported.
        if tunnel_cri.knx_layer != TunnelingLayer::LinkLayer {
            debug!("Rejecting tunnel connection: unsupported layer {:?}", tunnel_cri.knx_layer);
            return Err(ConnectionStatus::LayerNotSupported);
        }

        // Determine which slot to assign based on CRI type:
        // - Extended CRI: client requests a specific IA
        // - Basic CRI: auto-assign the first available slot
        let (addresses, count) = self.current_addresses();
        let addresses = &addresses[..count];
        let slot_idx = if let Some(requested_addr) = tunnel_cri.individual_address {
            // Extended CRI: client wants a specific address.
            // Not one of our tunnelling addresses: E_NO_TUNNELLING_ADDRESS
            // (03/08/04 §5.4.3.3.2 step 6).
            if !addresses.contains(&requested_addr) {
                debug!("Rejecting tunnel connection: requested IA {} not configured", requested_addr);
                return Err(ConnectionStatus::NoTunnellingAddress);
            }

            // The pool may list the IA in more than one slot; the user must
            // be linked to one of them (03/08/04 §5.4.3.3.2 step 7).
            let idx = (0..addresses.len())
                .find(|&idx| addresses[idx] == requested_addr && access.tunnel_slot_allowed(idx))
                .ok_or_else(|| {
                    debug!("Rejecting tunnel connection: user not authorised for IA {}", requested_addr);
                    ConnectionStatus::AuthorisationError
                })?;

            // Authorised, but in use for another tunnel, possibly through a
            // duplicate in a later slot: E_CONNECTION_IN_USE (step 8).
            if self.active_channel_for_address(addresses, requested_addr).is_some() {
                debug!("Rejecting tunnel connection: IA {} already in use", requested_addr);
                return Err(ConnectionStatus::ConnectionInUse);
            }

            idx
        } else {
            // Tunnelling §2.2.2 permits duplicate pool entries, but never
            // duplicate active IAs. Skip occupied addresses as well as slots,
            // and slots the user is not linked to (03/08/04 §5.4.3.3.2
            // step 9: none left is E_NO_MORE_CONNECTIONS).
            (0..addresses.len())
                .find(|&idx| {
                    access.tunnel_slot_allowed(idx)
                        && self.active_channels[idx].is_none()
                        && self.active_channel_for_address(addresses, addresses[idx]).is_none()
                })
                .ok_or_else(|| {
                    let usable = (0..addresses.len()).filter(|&idx| access.tunnel_slot_allowed(idx));
                    if usable.into_iter().any(|idx| self.active_channels[idx].is_none()) {
                        ConnectionStatus::NoMoreUniqueConnections
                    } else {
                        ConnectionStatus::NoMoreConnections
                    }
                })?
        };

        // Assign the slot to this channel.
        let assigned_addr = addresses[slot_idx];
        self.active_channels[slot_idx] = Some(channel_id);
        self.feature_info_enable[slot_idx] = 0;
        self.tunnel_occupancy.on_connect();

        info!("Accepted tunneling connection: channel={}, IA={}, slot={}", channel_id, assigned_addr, slot_idx);

        Ok(AcceptedConnection { crd: CRD::Tunnel(TunnelingCRD::new(assigned_addr)) })
    }

    fn close_connection(&mut self, channel_id: u8) {
        if let Some(slot_idx) = self.slot_index_for_channel(channel_id) {
            // Only decrement on an occupied→free transition. `close_connection`
            // can race against itself (DISCONNECT_REQUEST + TCP-close +
            // heartbeat timeout); `TunnelOccupancy::on_disconnect` is
            // saturating but we still want to avoid double-counting.
            let was_occupied = self.active_channels[slot_idx].is_some();
            self.active_channels[slot_idx] = None;
            self.feature_info_enable[slot_idx] = 0;
            if was_occupied {
                self.tunnel_occupancy.on_disconnect();
            }
            info!("Closed tunneling connection: channel={}, slot={}", channel_id, slot_idx);
        }
    }

    async fn on_data_frame(
        &mut self,
        _channel_id: u8,
        data: &[u8],
        conn: &mut ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Result<DataFrameAction, ServerError> {
        // Peek at the service type to determine what kind of frame this is.
        // The service type is at offset 2-3 in the KNXnet/IP header.
        if data.len() < 6 + 4 {
            return Err(ServerError::InvalidMessage);
        }

        let service_type_raw = u16::from_be_bytes([data[2], data[3]]);
        let service_type = KNXnetIPServiceType::from(service_type_raw);

        match service_type {
            KNXnetIPServiceType::TunnelingRequest => self.handle_tunneling_request(data, conn, buffer_manager).await,
            KNXnetIPServiceType::TunnelingFeatureGet => self.handle_feature_get_request(data, conn, buffer_manager),
            KNXnetIPServiceType::TunnelingFeatureSet => self.handle_feature_set_request(data, conn, buffer_manager),
            _ => {
                debug!("Unexpected service type in tunnel handler: {:?}", service_type);
                Err(ServerError::InvalidMessage)
            }
        }
    }

    fn on_data_ack(&mut self, _channel_id: u8, data: &[u8], conn: &mut ConnectionContext) -> Result<(), ServerError> {
        let mut buf = data;

        let ack = match buf.parse::<TunnelingAck>() {
            Ok(a) => a,
            Err(_) => return Err(ServerError::ParseError),
        };

        conn.last_activity = Instant::now();

        if ack.status != ConnectionStatus::NoError {
            warn!(
                "TunnelingAck: channel={}, seq={}, error status {:?}",
                ack.communication_channel_id, ack.sequence_counter, ack.status
            );
        }

        conn.acknowledge(ack.sequence_counter, ack.status == ConnectionStatus::NoError);

        Ok(())
    }

    fn handled_service_types(&self) -> &[KNXnetIPServiceType] {
        &[
            KNXnetIPServiceType::TunnelingRequest,
            KNXnetIPServiceType::TunnelingAck,
            KNXnetIPServiceType::TunnelingFeatureGet,
            KNXnetIPServiceType::TunnelingFeatureSet,
        ]
    }
}

/// Build a `TunnelingRequest` wrapping a cEMI frame for a specific
/// channel. The caller must supply and increment the send sequence
/// counter from the `ConnectionContext`.
pub(super) fn build_tunneling_request(
    channel_id: u8,
    sequence_counter: u8,
    cemi_data: &[u8],
    target: ResponseTarget,
    buffer_manager: &DynBufferManager<'static>,
) -> Option<PendingResponse> {
    let builder = TunnelingRequestBuilder::with_payload(channel_id, sequence_counter, cemi_data);
    let mut buffer = buffer_manager.try_alloc()?;
    buffer.serialize(&builder);
    Some(PendingResponse { buffer, target })
}

// ============================================================================
// Private: Frame Handling
// ============================================================================

impl<A: IpAdditionalIndividualAddressContext + Copy, const N: usize> TunnelConnectionHandler<'_, A, N> {
    /// Handle a `TunnelingRequest` containing a cEMI L_Data frame.
    ///
    /// The cEMI frame is extracted, source address substitution is applied
    /// (src 0x0000 → connection IA), and the frame is returned as a
    /// `TunnelFrame` for the runtime to deliver.
    async fn handle_tunneling_request(
        &mut self,
        data: &[u8],
        conn: &mut ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Result<DataFrameAction, ServerError> {
        let mut buf = data;

        let request = match buf.parse::<TunnelingRequest>() {
            Ok(req) => req,
            Err(_) => return Err(ServerError::ParseError),
        };

        let ack = match Self::accept(request.sequence_counter, conn, buffer_manager)? {
            Accepted::New(ack) => ack,
            Accepted::Discarded(ack) => return Ok(DataFrameAction::ack_only(ack)),
        };

        // Extract cEMI payload: everything after KNXnet/IP header (6) + tunneling header (4).
        let cemi_offset = 6 + 4;

        let cemi_payload = if data.len() > cemi_offset { &data[cemi_offset..] } else { &[] };

        // Data Link Layer tunnelling carries L_Data.req and M_Reset.req from
        // the client, both mandatory (§2.2.1, §7.2). M_Reset.req restarts
        // the device once the acknowledgement is out; anything else is
        // acknowledged, not sent.
        if cemi_payload.first().copied() == Some(u8::from(CemiMessageCode::MResetReq)) {
            request_cemi_reset(self.restart);

            return Ok(DataFrameAction::ack_only(ack));
        }

        if cemi_payload.first().copied() != Some(u8::from(CemiMessageCode::LDataReq)) {
            debug!("Tunnel: ignoring cEMI message code {:?} (channel {})", cemi_payload.first(), conn.channel_id);

            return Ok(DataFrameAction::ack_only(ack));
        }

        // Source address substitution: if the cEMI source address is
        // 0x0000, replace it with the connection's individual address.
        let slot_idx = self.slot_index_for_channel(conn.channel_id);

        let connection_ia = slot_idx.and_then(|i| self.slot_address(i));

        // The connection's element of PID_ADDITIONAL_INDIVIDUAL_ADDRESSES
        // was removed while it was open. It has no address to send with,
        // so acknowledge the request (it arrived in sequence) and drop it.
        // TODO: the spec does not say what happens to such a connection;
        // disconnecting it would let the client reconnect to a free slot.
        if slot_idx.is_some() && connection_ia.is_none() {
            warn!("Tunnel: slot address removed - ACK but dropping frame (channel {})", conn.channel_id);

            return Ok(DataFrameAction::ack_only(ack));
        }

        let mut cemi_buffer = buffer_manager.alloc_zeroed(cemi_payload.len()).await;
        cemi_buffer[..cemi_payload.len()].copy_from_slice(cemi_payload);

        // Apply source address substitution if needed.
        if let Some(ia) = connection_ia {
            self.apply_source_address_substitution(&mut cemi_buffer, ia);
        }

        // Reject frames whose APDU exceeds the device's maximum.
        // cEMI: msg_code(1) + add_info_len(1) + [add_info] + ctrl1(1) + ctrl2(1) + src(2) + dst(2) + npdu_len(1)
        let add_info_len = if cemi_buffer.len() > 1 { cemi_buffer[1] as usize } else { 0 };

        let npdu_len_offset = 2 + add_info_len + 6;
        if cemi_buffer.len() > npdu_len_offset && (cemi_buffer[npdu_len_offset] as u16) > self.max_apdu_length {
            warn!(
                "Tunnel: NPDU length {} exceeds max {} - ACK but dropping frame (channel {})",
                cemi_buffer[npdu_len_offset], self.max_apdu_length, conn.channel_id
            );

            return Ok(DataFrameAction::ack_only(ack));
        }

        Ok(DataFrameAction::Inject { ack, cemi_buffer })
    }

    /// Apply source address substitution on a cEMI L_Data frame buffer.
    ///
    /// Per KNX spec 03/08/04 §4.4.6: if the client sends a frame with
    /// source address 0x0000, the server replaces it with the connection's IA.
    fn apply_source_address_substitution(&self, cemi_buf: &mut [u8], connection_ia: IndividualAddress) {
        // cEMI L_Data.req layout:
        //   [0]: message code (0x11)
        //   [1]: additional info length (N)
        //   [2..2+N]: additional info
        //   [2+N]: ctrl1
        //   [2+N+1]: ctrl2
        //   [2+N+2..2+N+4]: source address (2 bytes)
        if cemi_buf.len() < 2 {
            return;
        }

        let add_info_len = cemi_buf[1] as usize;

        let src_offset = 2 + add_info_len + 2; // skip mc + add_info_len + add_info + ctrl1 + ctrl2

        if cemi_buf.len() < src_offset + 2 {
            return;
        }

        let src = [cemi_buf[src_offset], cemi_buf[src_offset + 1]];

        if src == [0x00, 0x00] {
            let ia_bytes = connection_ia.as_bytes();
            cemi_buf[src_offset] = ia_bytes[0];
            cemi_buf[src_offset + 1] = ia_bytes[1];
            trace!("Source address substitution: 0.0.0 → {}", connection_ia);
        }
    }

    /// Handle a `TunnelingFeatureGet` service type.
    fn handle_feature_get_request(
        &self,
        data: &[u8],
        conn: &mut ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Result<DataFrameAction, ServerError> {
        let mut buf = data;
        let request = match buf.parse::<TunnelingFeatureGet>() {
            Ok(r) => r,
            Err(_) => return Err(ServerError::ParseError),
        };

        let slot_idx = self.slot_index_for_channel(conn.channel_id).ok_or(ServerError::InvalidMessage)?;

        let ack = match Self::accept(request.sequence_counter, conn, buffer_manager)? {
            Accepted::New(ack) => ack,
            Accepted::Discarded(ack) => return Ok(DataFrameAction::ack_only(ack)),
        };

        let feature_id = request.feature_identifier;
        // The connection sets the sequence counter when it sends the answer.
        let (return_code, value) = match self.get_feature_value(feature_id, slot_idx) {
            Some(value) => (0x00, value),
            None => (FEATURE_REFUSED, heapless::Vec::new()),
        };
        let response = TunnelingFeatureResponseBuilder::with_value(conn.channel_id, 0, feature_id, return_code, &value);

        Ok(Self::answer_feature_request(ack, &response, conn, buffer_manager))
    }

    /// Handle a `TunnelingFeatureSet` service type.
    fn handle_feature_set_request(
        &mut self,
        data: &[u8],
        conn: &mut ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Result<DataFrameAction, ServerError> {
        let mut buf = data;
        let request = match buf.parse::<TunnelingFeatureSet>() {
            Ok(r) => r,
            Err(_) => return Err(ServerError::ParseError),
        };

        let slot_idx = self.slot_index_for_channel(conn.channel_id).ok_or(ServerError::InvalidMessage)?;

        let ack = match Self::accept(request.sequence_counter, conn, buffer_manager)? {
            Accepted::New(ack) => ack,
            Accepted::Discarded(ack) => return Ok(DataFrameAction::ack_only(ack)),
        };

        // Feature value: everything after KNXnet/IP header (6) + feature header (4).
        let value_offset = 6 + 4;
        let feature_data = if data.len() > value_offset { &data[value_offset..] } else { &[] };
        let feature_id = request.feature_identifier;

        let return_code =
            if self.set_feature_value(feature_id, slot_idx, feature_data) { 0x00 } else { FEATURE_REFUSED };
        let response = TunnelingFeatureResponseBuilder::new(conn.channel_id, 0, feature_id, return_code);

        Ok(Self::answer_feature_request(ack, &response, conn, buffer_manager))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::linklayers::knxip::connections::TunnelOccupancy;
    use core::cell::RefCell;
    use zweidraehte_proto::encoding::cemi::{CemiLDataBuilder, CemiMessageCode};
    use zweidraehte_proto::messages::knxip::TunnelingFeatureGetBuilder;
    use zweidraehte_proto::messages::knxip::substructs::TunnelingCRI;

    /// Counts the restarts the handler asks for.
    #[derive(Default)]
    struct Restarts(core::cell::Cell<u32>);

    impl RemoteRestartContext for Restarts {
        fn request_restart(&self, request: crate::restart::RestartRequest) -> bool {
            assert!(matches!(request.restart, crate::restart::RestartType::Basic));
            assert!(!request.needs_response);

            self.0.set(self.0.get() + 1);
            true
        }
    }

    /// A restart sink for tests that send no M_Reset.req.
    struct NoRestart;

    impl RemoteRestartContext for NoRestart {
        fn request_restart(&self, _request: crate::restart::RestartRequest) -> bool {
            panic!("no restart is expected");
        }
    }

    static NO_RESTART: NoRestart = NoRestart;

    /// PID_ADDITIONAL_INDIVIDUAL_ADDRESSES as the stack state holds it: a
    /// list that a property write can change between any two frames.
    struct Addresses(RefCell<Vec<IndividualAddress>>);

    impl Addresses {
        fn new(addresses: &[IndividualAddress]) -> Self {
            Self(RefCell::new(addresses.to_vec()))
        }

        fn set(&self, addresses: &[IndividualAddress]) {
            *self.0.borrow_mut() = addresses.to_vec();
        }
    }

    impl IpAdditionalIndividualAddressContext for Addresses {
        fn write_additional_individual_addresses(&self, buf: &mut [IndividualAddress]) -> usize {
            let stored = self.0.borrow();
            let count = stored.len().min(buf.len());
            buf[..count].copy_from_slice(&stored[..count]);
            count
        }

        fn contains_additional_individual_address(&self, addr: IndividualAddress) -> bool {
            self.0.borrow().contains(&addr)
        }
    }

    #[test]
    fn basic_connections_skip_duplicate_addresses_and_reuse_released_addresses() {
        let first = IndividualAddress::new(1, 2, 4);
        let second = IndividualAddress::new(1, 2, 5);
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[first, first, second]);
        let mut handler = TunnelConnectionHandler::<_, 3>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);
        let cri = CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer));

        for (channel, address) in [(7, first), (9, second)] {
            let accepted = handler.accept_connection(channel, &cri, &ConnectAccess::OPEN).expect("unique IA available");
            assert!(matches!(accepted.crd, CRD::Tunnel(crd) if crd.individual_address() == address));
        }

        assert_eq!(
            handler.accept_connection(11, &cri, &ConnectAccess::OPEN).err(),
            Some(ConnectionStatus::NoMoreUniqueConnections)
        );
        assert_eq!(handler.active_channels[1], None);

        handler.close_connection(7);
        let accepted = handler.accept_connection(11, &cri, &ConnectAccess::OPEN).expect("released IA available");

        assert!(matches!(accepted.crd, CRD::Tunnel(crd) if crd.individual_address() == first));

        handler.close_connection(9);

        assert!(occupancy.any_open());

        handler.close_connection(11);

        assert!(!occupancy.any_open());
    }

    #[test]
    fn basic_connections_report_capacity_exhaustion_without_duplicates() {
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[IndividualAddress::new(1, 2, 4)]);
        let mut handler = TunnelConnectionHandler::<_, 1>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);
        let cri = CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer));

        handler.accept_connection(7, &cri, &ConnectAccess::OPEN).expect("slot available");

        assert_eq!(
            handler.accept_connection(9, &cri, &ConnectAccess::OPEN).err(),
            Some(ConnectionStatus::NoMoreConnections)
        );

        handler.close_connection(7);

        assert!(!occupancy.any_open());
    }

    /// A user restricted to tunnel slot 0 of two (03/08/04 §5.4.3.3.2).
    const SLOT_0_ONLY: ConnectAccess =
        ConnectAccess { device_management: false, tunnel_restricted: true, tunnel_slots: 0b01 };

    #[test]
    fn a_user_linked_to_no_tunnelling_address_may_not_tunnel() {
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[IndividualAddress::new(15, 15, 1), IndividualAddress::new(15, 15, 2)]);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);
        let cri = CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer));

        let unlinked = ConnectAccess { tunnel_slots: 0, ..SLOT_0_ONLY };

        assert_eq!(
            handler.accept_connection(7, &cri, &unlinked).err(),
            Some(ConnectionStatus::ConnectionTypeNotSupported)
        );
        assert!(!occupancy.any_open());
    }

    #[test]
    fn a_basic_connect_searches_only_the_linked_addresses() {
        let linked = IndividualAddress::new(15, 15, 1);
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[linked, IndividualAddress::new(15, 15, 2)]);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);

        let cri = CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer));

        let accepted = handler.accept_connection(7, &cri, &SLOT_0_ONLY).expect("the linked address is free");

        assert_eq!(accepted.crd, CRD::Tunnel(TunnelingCRD::new(linked)));

        // Slot 1 is free, but not this user's.
        assert_eq!(handler.accept_connection(9, &cri, &SLOT_0_ONLY).err(), Some(ConnectionStatus::NoMoreConnections));

        // Anyone unrestricted still gets it.
        handler.accept_connection(9, &cri, &ConnectAccess::OPEN).expect("slot 1 is free");
    }

    #[test]
    fn an_extended_connect_to_an_unlinked_address_is_not_authorised() {
        let unlinked = IndividualAddress::new(15, 15, 2);
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[IndividualAddress::new(15, 15, 1), unlinked]);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);

        let requested = CRI::Tunnel(TunnelingCRI::new_extended(TunnelingLayer::LinkLayer, unlinked));
        assert_eq!(
            handler.accept_connection(7, &requested, &SLOT_0_ONLY).err(),
            Some(ConnectionStatus::AuthorisationError)
        );

        // An address outside the pool is not a tunnelling address (step 6),
        // which is checked before authorisation.
        let unknown =
            CRI::Tunnel(TunnelingCRI::new_extended(TunnelingLayer::LinkLayer, IndividualAddress::new(15, 15, 9)));

        assert_eq!(
            handler.accept_connection(7, &unknown, &SLOT_0_ONLY).err(),
            Some(ConnectionStatus::NoTunnellingAddress)
        );
        assert!(!occupancy.any_open());
    }

    #[test]
    fn inactive_duplicate_does_not_hide_an_active_address() {
        let address = IndividualAddress::new(1, 2, 4);
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[address, address]);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);
        let cri = CRI::Tunnel(TunnelingCRI::new_extended(TunnelingLayer::LinkLayer, address));
        handler.accept_connection(7, &cri, &ConnectAccess::OPEN).expect("requested IA available");

        // Lookup must depend on the active connection, not duplicate pool order.
        handler.active_channels.swap(0, 1);

        assert_eq!(
            handler.accept_connection(9, &cri, &ConnectAccess::OPEN).err(),
            Some(ConnectionStatus::ConnectionInUse)
        );

        let unknown =
            CRI::Tunnel(TunnelingCRI::new_extended(TunnelingLayer::LinkLayer, IndividualAddress::new(1, 2, 6)));

        assert_eq!(
            handler.accept_connection(9, &unknown, &ConnectAccess::OPEN).err(),
            Some(ConnectionStatus::NoTunnellingAddress)
        );

        let data = [0x3c, 0x60, 0x11, 0x01, address.0[0], address.0[1], 0x01, 0x00, 0x80];
        let builder = CemiLDataBuilder::with_additional_info(CemiMessageCode::LDataInd, &[], &data);

        let mut buffer = [0u8; 32];
        let mut cursor = buffer.as_mut_slice();
        let (cemi, _) = cursor.serialize(&builder);

        assert_eq!(handler.channels_for_bus_indication(cemi).as_slice(), &[7]);

        handler.close_connection(7);

        assert!(!occupancy.any_open());

        handler.accept_connection(9, &cri, &ConnectAccess::OPEN).expect("released requested IA available");
        handler.close_connection(9);

        assert!(!occupancy.any_open());
    }

    /// Channels a bus indication individually addressed to `destination`
    /// would be forwarded to.
    fn channels_for_individual(
        handler: &TunnelConnectionHandler<'_, &Addresses, 2>,
        destination: IndividualAddress,
    ) -> Vec<u8> {
        let data = [0x3c, 0x60, 0x11, 0x01, destination.0[0], destination.0[1], 0x01, 0x00, 0x80];
        let builder = CemiLDataBuilder::with_additional_info(CemiMessageCode::LDataInd, &[], &data);
        let mut buffer = [0u8; 32];
        let mut cursor = buffer.as_mut_slice();
        let (cemi, _) = cursor.serialize(&builder);
        handler.channels_for_bus_indication(cemi).to_vec()
    }

    #[test]
    fn addresses_assigned_after_start_open_tunnel_slots() {
        // A fresh device starts with an empty address list; ETS assigns it
        // later, and the slots must follow without a restart.
        let address = IndividualAddress::new(1, 2, 4);
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[]);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);

        let cri = CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer));

        assert_eq!(
            handler.accept_connection(7, &cri, &ConnectAccess::OPEN).err(),
            Some(ConnectionStatus::NoMoreConnections)
        );
        assert!(handler.slot_info().1.is_empty());

        source.set(&[address]);

        let accepted = handler.accept_connection(7, &cri, &ConnectAccess::OPEN).expect("assigned address available");
        assert!(matches!(accepted.crd, CRD::Tunnel(crd) if crd.individual_address() == address));
        assert_eq!(handler.slot_info().1.len(), 1);

        handler.close_connection(7);
    }

    #[test]
    fn an_open_connection_uses_its_changed_address() {
        // 03/08/04 §4.2.3.5.2: ETS rewrites the address of the tunnel it is
        // using, and the new address is in use once the write is confirmed.
        let old = IndividualAddress::new(1, 2, 4);
        let new = IndividualAddress::new(1, 2, 9);
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[old]);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);
        let cri = CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer));
        handler.accept_connection(7, &cri, &ConnectAccess::OPEN).expect("slot available");

        source.set(&[new]);

        let (_, slots) = handler.slot_info();

        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].individual_address, new);
        assert_eq!(u16::from(slots[0].status), 0x0001, "the connection stays open");
        assert_eq!(handler.get_feature_value(feature_id::INDIVIDUAL_ADDRESS, 0).as_deref(), Some(&new.0[..]));
        assert_eq!(channels_for_individual(&handler, new), [7]);
        assert!(channels_for_individual(&handler, old).is_empty());

        // The old address can no longer be requested; the new one is taken.
        let requested_old = CRI::Tunnel(TunnelingCRI::new_extended(TunnelingLayer::LinkLayer, old));
        assert_eq!(
            handler.accept_connection(9, &requested_old, &ConnectAccess::OPEN).err(),
            Some(ConnectionStatus::NoTunnellingAddress)
        );

        let requested_new = CRI::Tunnel(TunnelingCRI::new_extended(TunnelingLayer::LinkLayer, new));
        assert_eq!(
            handler.accept_connection(9, &requested_new, &ConnectAccess::OPEN).err(),
            Some(ConnectionStatus::ConnectionInUse)
        );

        handler.close_connection(7);
    }

    #[test]
    fn an_open_connection_loses_its_removed_address() {
        let kept = IndividualAddress::new(1, 2, 4);
        let removed = IndividualAddress::new(1, 2, 5);
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[kept, removed]);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);
        let requested = CRI::Tunnel(TunnelingCRI::new_extended(TunnelingLayer::LinkLayer, removed));
        handler.accept_connection(9, &requested, &ConnectAccess::OPEN).expect("requested address available");

        source.set(&[kept]);

        assert!(channels_for_individual(&handler, removed).is_empty());
        assert_eq!(handler.slot_info().1.len(), 1);
        assert_eq!(handler.get_feature_value(feature_id::INDIVIDUAL_ADDRESS, 1), None);
        assert_eq!(
            handler.accept_connection(11, &requested, &ConnectAccess::OPEN).err(),
            Some(ConnectionStatus::NoTunnellingAddress)
        );

        handler.close_connection(9);

        assert!(!occupancy.any_open());
    }

    /// What the handler makes of a TUNNELLING_REQUEST carrying `cemi`.
    fn on_request(
        handler: &mut TunnelConnectionHandler<'_, &Addresses, 2>,
        conn: &mut ConnectionContext,
        sequence_counter: u8,
        cemi: &[u8],
    ) -> DataFrameAction {
        let pool = Box::leak(Box::new([[0u8; 64]; 4]));

        // SAFETY: the leaked pool outlives the manager and nothing else uses it.
        let buffers = Box::leak(Box::new(unsafe { crate::buffers::BufferManager::new(pool) }));
        let buffers = Box::leak(Box::new(buffers.dyn_buffer_manager()));

        let mut frame = [0u8; 64];
        let mut cursor = frame.as_mut_slice();
        let (frame, _) =
            cursor.serialize(&TunnelingRequestBuilder::with_payload(conn.channel_id, sequence_counter, cemi));

        embassy_futures::block_on(handler.on_data_frame(conn.channel_id, frame, conn, buffers))
            .expect("the request parses")
    }

    /// Tunnel channel 7 as it is right after the connect.
    fn udp_connection(endpoint: core::net::SocketAddrV4) -> ConnectionContext {
        ConnectionContext {
            channel_id: 7,
            connection_type: zweidraehte_proto::messages::knxip::substructs::ConnectionType::Tunnel,
            control_endpoint: endpoint,
            data_endpoint: endpoint,
            recv_sequence_counter: 0,
            send_sequence_counter: 0,
            last_activity: Instant::now(),
            socket_idx: 0,
            transport: ConnectionTransport::Udp,
            pending_ack: None,
            send_queue: heapless::Deque::new(),
            secure_session_id: None,
        }
    }

    #[test]
    fn requests_are_acknowledged_on_udp_in_sequence_only_and_never_on_tcp() {
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[IndividualAddress::new(15, 15, 1)]);
        let restarts = Restarts::default();
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &restarts, 0x57b0, 0x0083, 254, &occupancy);
        let cri = CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer));
        handler.accept_connection(7, &cri, &ConnectAccess::OPEN).expect("slot available");

        let group_write = [0x11, 0, 0xBC, 0xE0, 0x00, 0x00, 0x00, 0x01, 1, 0x00, 0x81];
        let reset = [0xF1];

        for transport in [ConnectionTransport::Udp, ConnectionTransport::Tcp { tcp_idx: 0 }] {
            let udp = matches!(transport, ConnectionTransport::Udp);
            let endpoint = core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 3671);
            let mut conn = ConnectionContext { transport, ..udp_connection(endpoint) };

            // In sequence: sent on, with the source stamped, and
            // acknowledged on UDP only (03/08/04 §2.6).
            let DataFrameAction::Inject { ack, cemi_buffer } = on_request(&mut handler, &mut conn, 0, &group_write)
            else {
                panic!("an L_Data.req in sequence is sent on");
            };

            assert_eq!(ack.is_some(), udp);
            assert_eq!(&cemi_buffer[4..6], &[0xFF, 0x01]);

            // The same counter again: on UDP a repetition, acknowledged and
            // discarded; on TCP the counter is not evaluated (§2.6.2).
            match on_request(&mut handler, &mut conn, 0, &group_write) {
                DataFrameAction::Responses(responses) => assert!(udp && responses.len() == 1),
                DataFrameAction::Inject { ack, .. } => assert!(!udp && ack.is_none()),
            }

            // Out of sequence: on UDP no reply at all (§2.6.1).
            match on_request(&mut handler, &mut conn, 5, &group_write) {
                DataFrameAction::Responses(responses) => assert!(udp && responses.is_empty()),
                DataFrameAction::Inject { ack, .. } => assert!(!udp && ack.is_none()),
            }

            // M_Reset.req: acknowledged where ACKs exist, not sent on the
            // bus, and the device restarts (03/06/03 §4.1.7.5.1).
            let next = conn.recv_sequence_counter;
            let restarted = restarts.0.get();

            let DataFrameAction::Responses(responses) = on_request(&mut handler, &mut conn, next, &reset) else {
                panic!("M_Reset.req is not sent on the bus");
            };

            assert_eq!(responses.len(), usize::from(udp));
            assert_eq!(restarts.0.get(), restarted + 1, "M_Reset.req restarts the device");
        }

        handler.close_connection(7);
    }

    /// The feature services count and are acknowledged as TUNNELLING_REQUEST
    /// is, in both directions (03/08/04 §3.1).
    #[test]
    fn a_feature_request_is_acknowledged_and_answered_as_a_frame_of_the_server() {
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&[IndividualAddress::new(15, 15, 1)]);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);
        let cri = CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer));
        handler.accept_connection(7, &cri, &ConnectAccess::OPEN).expect("slot available");

        let endpoint = core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 3671);
        let mut conn = udp_connection(endpoint);
        // The server sent three frames already, so its counter is not that of
        // the request.
        conn.send_sequence_counter = 3;
        let buffers = crate::layers::linklayers::knxip::test_support::leaked_buffer_manager::<8, 64>();

        let mut get = |conn: &mut ConnectionContext, sequence_counter| {
            let mut frame = [0u8; 32];
            let mut cursor = frame.as_mut_slice();
            let request = TunnelingFeatureGetBuilder::new(7, sequence_counter, feature_id::MAX_APDU_LENGTH);
            let (frame, _) = cursor.serialize(&request);

            match embassy_futures::block_on(handler.on_data_frame(7, frame, conn, buffers)) {
                Ok(DataFrameAction::Responses(responses)) => {
                    responses.iter().map(|response| response.buffer.to_vec()).collect::<Vec<_>>()
                }
                _ => panic!("a feature request is answered"),
            }
        };

        const ACK: [u8; 10] = [0x06, 0x10, 0x04, 0x21, 0x00, 0x0A, 4, 7, 0, 0];
        let answer = vec![0x06, 0x10, 0x04, 0x23, 0x00, 0x0E, 4, 7, 3, 0, feature_id::MAX_APDU_LENGTH, 0, 0, 254];
        assert_eq!(get(&mut conn, 0), [ACK.to_vec(), answer]);
        assert_eq!(conn.pending_ack.as_ref().map(|pending| pending.sequence_counter), Some(3));

        // A repetition is acknowledged, and not answered twice.
        assert_eq!(get(&mut conn, 0), [ACK.to_vec()]);

        // The next answer waits until the client has acknowledged this one.
        assert_eq!(get(&mut conn, 1).len(), 1);
        conn.acknowledge(3, true);
        let queued = conn.send_queued(buffers).expect("the second answer waits");
        assert_eq!(queued.buffer[8], 4);
    }

    #[test]
    fn external_formats_reach_only_the_addressed_tunnel_clients() {
        let addresses = [IndividualAddress::new(1, 2, 4), IndividualAddress::new(1, 2, 5)];
        let occupancy = TunnelOccupancy::new();
        let source = Addresses::new(&addresses);
        let mut handler = TunnelConnectionHandler::<_, 2>::new(&source, &NO_RESTART, 0x57b0, 0x0083, 254, &occupancy);
        handler.active_channels = [Some(7), Some(9)];

        // LTE and reserved formats remain opaque to the external interface.
        // They must still obey the tunnel's ordinary destination selection.
        for eff in 0..16 {
            for (dst, group, expected) in [
                ([0x09, 0x03], true, &[7, 9][..]),
                ([0, 0], true, &[7, 9][..]),
                ([0, 0], false, &[][..]),
                (addresses[0].0, false, &[7][..]),
                (addresses[1].0, false, &[9][..]),
                ([0x12, 0x06], false, &[][..]),
            ] {
                for additional_info in [&[][..], &[0x03, 0x01, 0x02][..]] {
                    let ctrl2 = if group { 0xe0 | eff } else { 0x60 | eff };

                    let data = [0x3c, ctrl2, 0x11, 0x01, dst[0], dst[1], 0x01, 0x00, 0x80];
                    let builder =
                        CemiLDataBuilder::with_additional_info(CemiMessageCode::LDataInd, additional_info, &data);

                    let mut buffer = [0u8; 32];
                    let mut cursor = buffer.as_mut_slice();
                    let (cemi, _) = cursor.serialize(&builder);

                    assert_eq!(handler.channels_for_bus_indication(cemi).as_slice(), expected);
                }
            }
        }
    }
}
