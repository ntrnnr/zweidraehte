//! Device Management connection handler (ConnectionType 0x03).
//!
//! Processes the cEMI local management services a KNXnet/IP server offers
//! on this connection, all mandatory from device management version 1 on
//! (03/08/03 §4.2.5): M_PropRead/M_PropWrite and
//! M_FuncPropCommand/M_FuncPropStateRead, delegated to the device's concrete
//! [`PropertyServiceHandler`], and M_Reset, which restarts the device. The
//! provider type must survive connection dispatch so local management is
//! monomorphized.

use embassy_time::Instant;

use embassy_sync::channel::DynamicSender;

use super::super::context::{RemoteRestartContext, request_cemi_reset};
use crate::layers::transport::cemi::CemiEvent;
use crate::objects::interface::{
    FullPropertyReadRequest, FullPropertyWriteRequest, FunctionPropertyRequest, PropertyServiceHandler,
};
use zweidraehte_proto::AccessContext;
use zweidraehte_proto::dpt::{PDT_Function, PropertyDataDefinition};

/// The access context of a cEMI M_Prop request. These services cannot be
/// protected with KNX Data Security, so the access is "anonymous (without
/// Data Security and role unlisted)" (03/08/09 §2.2.1.4.3): plain and
/// Unlisted, which the Access Policies then govern. The legacy level is
/// the full local-management grant; there is no A_Authorize on this path.
const CEMI_M_PROP_ACCESS: AccessContext = AccessContext::MAX_ACCESS;
use crate::buffers::{Buffer, DynBufferManager};
use zweidraehte_proto::encoding::cemi::{CemiFuncProp, CemiFuncPropBuilder, CemiLocalMgmt, CemiMessageCode};
use zweidraehte_proto::messages::buffers::MessageBuffer;
use zweidraehte_proto::messages::knxip::substructs::{CRD, CRI, DeviceManagementCRD};
use zweidraehte_proto::messages::knxip::{
    ConnectionStatus, DeviceConfigurationAck, DeviceConfigurationAckBuilder, DeviceConfigurationRequest,
    DeviceConfigurationRequestBuilder, KNXnetIPServiceType,
};
use zweidraehte_proto::util::packets::{ParseBuffer, SerializeBuffer};

use super::super::types::{PendingResponse, ServerError};
use super::{
    AcceptedConnection, ConnectAccess, ConnectionContext, ConnectionTransport, ConnectionTypeHandler, DataFrameAction,
};

// ============================================================================
// Handler
// ============================================================================

/// Handler for Device Management connections (ConnectionType 0x03).
///
/// Processes cEMI Local Management frames (M_PropRead/M_PropWrite,
/// M_FuncPropCommand/M_FuncPropStateRead) by delegating to a
/// [`PropertyServiceHandler`], and restarts the device for M_Reset.
///
/// cEMI Transport Layer frames (T_Data_Connected/T_Data_Individual) are
/// forwarded to the [`CemiTransportLayer`](crate::layers::transport::cemi::CemiTransportLayer)
/// via the `cemi_event_sender` channel. The CemiTL patches the message code
/// from `.req` to `.ind` and routes the frame to the Application Layer.
/// AL responses flow back through the `cemi_response` channel and are
/// picked up by the KNX/IP runtime.
pub struct DeviceMgmtConnectionHandler<'a, P: PropertyServiceHandler> {
    property_handler: &'a P,
    /// Where an M_Reset.req restarts the device.
    restart: &'a dyn RemoteRestartContext,
    /// Buffer manager for allocating internal message buffers.
    buffer_manager: &'a DynBufferManager<'static>,
    /// Channel ID of the active Device Management connection, if any.
    /// Only one Device Management connection is allowed at a time.
    active_channel: Option<u8>,
    /// Sender for cEMI events to the CemiTransportLayer.
    cemi_event_sender: DynamicSender<'a, CemiEvent>,
}

impl<'a, P: PropertyServiceHandler> DeviceMgmtConnectionHandler<'a, P> {
    /// Create a new Device Management connection handler.
    pub fn new(
        property_handler: &'a P,
        restart: &'a dyn RemoteRestartContext,
        buffer_manager: &'a DynBufferManager<'static>,
        cemi_event_sender: DynamicSender<'a, CemiEvent>,
    ) -> Self {
        Self { property_handler, restart, buffer_manager, active_channel: None, cemi_event_sender }
    }

    /// Parse and process a cEMI frame from a DeviceConfigurationRequest.
    ///
    /// Returns `Ok(Some(bytes))` when a cEMI response should be sent back,
    /// `Ok(None)` when the frame is recognized but no response is needed
    /// (the DeviceConfigurationRequest is still ACKed), or `Err` on failure.
    async fn process_cemi_frame(&self, payload: &[u8]) -> Result<Option<Buffer<'static>>, ConnectionStatus> {
        // Peek at the message code to determine the frame type before parsing,
        // since Local Management and Transport Layer frames have different
        // wire formats.
        let mc_byte = *payload.first().ok_or_else(|| {
            debug!("Empty cEMI payload");
            ConnectionStatus::DataConnectionError
        })?;

        let message_code = CemiMessageCode::from(mc_byte);

        // Transport Layer frames (T_Data_Individual.req, T_Data_Connected.req):
        // Convert to internal format and route through the application layer.
        if message_code.is_transport_layer() {
            debug!("cEMI: TL frame {:?} ({} bytes)", message_code, payload.len());

            return self.handle_cemi_transport(payload, message_code).await;
        }

        debug!("cEMI: Local Management frame {:?} ({} bytes)", message_code, payload.len());

        // M_Reset.req has no confirmation (03/06/03 §4.1.7.5.1, NOTE 1); the
        // request is acknowledged, then the device restarts and the
        // connection ends with it.
        if message_code == CemiMessageCode::MResetReq {
            request_cemi_reset(self.restart);

            return Ok(None);
        }

        if matches!(message_code, CemiMessageCode::MFuncPropCommandReq | CemiMessageCode::MFuncPropStateReadReq) {
            return Ok(Some(self.handle_function_property(payload, message_code).await?));
        }

        // Local Management frames (M_PropRead/M_PropWrite)
        let mut buf = payload;
        let frame = buf.parse::<CemiLocalMgmt<_>>().map_err(|_| {
            debug!("Failed to parse cEMI Local Management frame ({} bytes)", payload.len());
            ConnectionStatus::DataConnectionError
        })?;

        let object_idx = self
            .property_handler
            .resolve_object_index(frame.object_type, frame.object_instance.into())
            .ok_or_else(|| {
                debug!(
                    "Unknown interface object: type=0x{:04x}, instance={}",
                    frame.object_type, frame.object_instance
                );

                ConnectionStatus::DataConnectionError
            })?;

        let mut out = self.buffer_manager.alloc_no_headroom().await;

        match frame.message_code {
            CemiMessageCode::MPropReadReq => self.handle_prop_read(&frame, object_idx, &mut out)?,
            CemiMessageCode::MPropWriteReq => self.handle_prop_write(&frame, object_idx, &mut out)?,
            _ => {
                debug!("Unsupported cEMI message code: {:?}", frame.message_code);

                return Err(ConnectionStatus::DataConnectionError);
            }
        }

        Ok(Some(out))
    }

    /// Handle a cEMI Transport Layer frame (T_Data_Connected.req / T_Data_Individual.req).
    ///
    /// Patches the message code from `.req` to `.ind` and forwards the full
    /// cEMI TL frame to the [`CemiTransportLayer`](crate::layers::transport::cemi::CemiTransportLayer)
    /// via the event channel. The CemiTL converts it to internal format and
    /// delivers it to AL.
    ///
    /// Returns `Ok(None)` — no immediate cEMI response. The AL's response
    /// will arrive asynchronously via the cemi_response channel and be
    /// sent by the KNX/IP runtime as a separate DeviceConfigurationRequest.
    async fn handle_cemi_transport(
        &self,
        payload: &[u8],
        message_code: CemiMessageCode,
    ) -> Result<Option<Buffer<'static>>, ConnectionStatus> {
        // Patch .req → .ind in the message code byte.
        let ind_code = message_code.to_indication().ok_or_else(|| {
            debug!("cEMI TL: not a .req code: {:?}", message_code);
            ConnectionStatus::DataConnectionError
        })?;

        // Allocate a buffer and copy the frame with the patched message code.
        let mut buf = self.buffer_manager.alloc_no_headroom().await;
        buf.fill_from_slice(payload);
        // Overwrite message code byte with .ind variant
        buf[0] = ind_code.into();

        // Send to CemiTransportLayer. Use try_send — if the channel is
        // full, the previous frame hasn't been consumed yet. Drop this
        // frame and let the cEMI client retransmit.
        if self.cemi_event_sender.try_send(CemiEvent::Frame(buf)).is_err() {
            warn!("cEMI TL: event channel full, dropping frame");
            return Err(ConnectionStatus::DataConnectionError);
        }

        // No immediate cEMI response — ACK only.
        Ok(None)
    }

    /// Build a DeviceConfigurationAck as a `PendingResponse`.
    async fn build_ack(
        &self,
        channel_id: u8,
        sequence_counter: u8,
        status: ConnectionStatus,
        conn: &ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Option<PendingResponse> {
        // TCP carries no DEVICE_CONFIGURATION_ACK (03/08/03 §2.3.2).
        if matches!(conn.transport, ConnectionTransport::Tcp { .. }) {
            return None;
        }

        let builder = DeviceConfigurationAckBuilder::new(channel_id, sequence_counter, status);
        let mut buffer = buffer_manager.alloc().await;
        buffer.serialize(&builder);

        Some(PendingResponse { buffer, target: conn.response_target() })
    }

    /// Call or read the state of a function property, as the Application
    /// Layer does for A_FunctionPropertyCommand/A_FunctionPropertyState_Read,
    /// and confirm with M_FuncPropCommand.con, which serves both
    /// (03/06/03 §4.1.7.4).
    ///
    /// Every request is confirmed (§4.1.7.1). A property that is not there,
    /// on an object that is not there, or that is not of PDT_Function gets
    /// the confirmation without return code and data (§4.1.7.4.5); unlike
    /// M_Prop, an unknown object is no connection error here.
    async fn handle_function_property(
        &self,
        payload: &[u8],
        message_code: CemiMessageCode,
    ) -> Result<Buffer<'static>, ConnectionStatus> {
        let mut bytes = payload;
        let frame = bytes.parse::<CemiFuncProp<_>>().map_err(|_| {
            debug!("Failed to parse cEMI function property frame ({} bytes)", payload.len());
            ConnectionStatus::DataConnectionError
        })?;
        let property_id = u16::from(frame.property_id);
        let function = self
            .property_handler
            .resolve_object_index(frame.object_type, frame.object_instance.into())
            .filter(|&object_idx| {
                matches!(
                    self.property_handler.property_description_read(object_idx, property_id, 0),
                    Ok(description) if description.pdt == PDT_Function::ID
                )
            });

        // The confirmation carries the return code, then the function's data.
        let mut confirmation =
            heapless::Vec::<u8, { 1 + crate::objects::interface::MAX_FUNCTION_PROPERTY_RESPONSE }>::new();

        if let Some(object_idx) = function {
            let request = FunctionPropertyRequest {
                object_idx,
                prop_id: property_id,
                service_data: frame.data,
                ctx: CEMI_M_PROP_ACCESS,
            };

            let result = if message_code == CemiMessageCode::MFuncPropCommandReq {
                self.property_handler.function_property_command(&request)
            } else {
                self.property_handler.function_property_state_read(&request)
            };

            confirmation.push(result.return_code).expect("the return code fits first");
            confirmation
                .extend_from_slice(result.data.as_slice())
                .expect("a function's data fits behind its return code");
        } else {
            debug!(
                "cEMI function property: object 0x{:04x}/{} property {} is no function property",
                frame.object_type, frame.object_instance, frame.property_id
            );
        }

        let mut out = self.buffer_manager.alloc_no_headroom().await;
        out.serialize(&CemiFuncPropBuilder {
            message_code: CemiMessageCode::MFuncPropCommandCon,
            object_type: frame.object_type,
            object_instance: frame.object_instance,
            property_id: frame.property_id,
            data: &confirmation,
        });

        Ok(out)
    }

    fn handle_prop_read(
        &self,
        frame: &CemiLocalMgmt<&[u8]>,
        object_idx: u16,
        out: &mut Buffer<'_>,
    ) -> Result<(), ConnectionStatus> {
        // Read the property value into a temp buffer
        let mut data_buf = [0u8; 52]; // Leave room for the 7-byte header
        let req = FullPropertyReadRequest {
            object_idx,
            pid: frame.property_id as u16,
            start_idx: frame.start_index,
            count: frame.count,
            ctx: CEMI_M_PROP_ACCESS,
        };
        let response_builder = match self.property_handler.property_value_read(&req, &mut data_buf) {
            Ok(bytes_read) => {
                // Success: echo count + start_index from request, append read data
                frame.response_builder(frame.count, frame.start_index, &data_buf[..bytes_read])
            }
            Err(_e) => {
                // Error: count=0 signals error, keep start index
                debug!(
                    "Property read error: obj={} pid={} start={}: {:?}",
                    object_idx, frame.property_id, frame.start_index, _e
                );
                frame.response_builder(0, frame.start_index, &[])
            }
        };

        out.serialize(&response_builder);
        Ok(())
    }

    fn handle_prop_write(
        &self,
        frame: &CemiLocalMgmt<&[u8]>,
        object_idx: u16,
        out: &mut Buffer<'_>,
    ) -> Result<(), ConnectionStatus> {
        let req = FullPropertyWriteRequest {
            object_idx,
            pid: frame.property_id as u16,
            count: frame.count,
            start_idx: frame.start_index,
            data: frame.data,
            ctx: CEMI_M_PROP_ACCESS,
        };
        let response_builder = match self.property_handler.property_value_write(&req) {
            Ok(_write_response) => {
                // Success: echo back the count + start index and the written data
                frame.response_builder(frame.count, frame.start_index, frame.data)
            }
            Err(_e) => {
                // Error: count=0 signals error
                debug!(
                    "Property write error: obj={} pid={} start={}: {:?}",
                    object_idx, frame.property_id, frame.start_index, _e
                );
                frame.response_builder(0, frame.start_index, &[])
            }
        };

        out.serialize(&response_builder);
        Ok(())
    }
}

impl<P: PropertyServiceHandler> ConnectionTypeHandler for DeviceMgmtConnectionHandler<'_, P> {
    fn accept_connection(
        &mut self,
        channel_id: u8,
        _cri: &CRI,
        access: &ConnectAccess,
    ) -> Result<AcceptedConnection, ConnectionStatus> {
        // A secured Device Management family admits only the management
        // user (03/08/09 §2.2.1.4.2). The table does not name a status;
        // E_CONNECTION_TYPE is what 03/08/04 §5.4.3.3.2 step 3 answers a
        // client not configured for the connection type it requests.
        if !access.device_management {
            debug!("Rejecting Device Management connection: user not authorised");
            return Err(ConnectionStatus::ConnectionTypeNotSupported);
        }

        // Only one Device Management connection at a time.
        if let Some(existing) = self.active_channel {
            debug!("Rejecting Device Management connection: already active on channel {}", existing);
            return Err(ConnectionStatus::NoMoreConnections);
        }

        self.active_channel = Some(channel_id);
        debug!("Accepted Device Management connection on channel {}", channel_id);

        // Activate cEMI TL mode — force-close bus connections and route
        // connection-oriented traffic through the cEMI path.
        if self.cemi_event_sender.try_send(CemiEvent::Activate).is_err() {
            warn!("cEMI TL: failed to send Activate (channel full)");
        }

        Ok(AcceptedConnection { crd: CRD::DeviceManagement(DeviceManagementCRD) })
    }

    fn close_connection(&mut self, channel_id: u8) {
        if self.active_channel == Some(channel_id) {
            debug!("Closed Device Management connection on channel {}", channel_id);
            self.active_channel = None;

            // Deactivate cEMI TL mode — unlock bus connections.
            if self.cemi_event_sender.try_send(CemiEvent::Deactivate).is_err() {
                warn!("cEMI TL: failed to send Deactivate (channel full)");
            }
        }
    }

    async fn on_data_frame(
        &mut self,
        _channel_id: u8,
        data: &[u8],
        conn: &mut ConnectionContext,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Result<DataFrameAction, ServerError> {
        debug!("DevMgmt raw data ({} bytes): {:?}", data.len(), zweidraehte_util::fmt::Bytes(data));

        // Parse the DeviceConfigurationRequest header (consumes KNXnet/IP + connection headers)
        let mut buf = data;

        let request = match buf.parse::<DeviceConfigurationRequest>() {
            Ok(req) => req,
            Err(_) => return Err(ServerError::ParseError),
        };

        let sequence_counter = request.sequence_counter;
        let expected_seq = conn.recv_sequence_counter;

        // Per KNX spec 3/8/2 §8.4.3.4: TCP provides reliable ordered delivery,
        // so sequence counter validation is skipped for TCP connections.
        let is_tcp = matches!(conn.transport, ConnectionTransport::Tcp { .. });
        let is_retransmission = !is_tcp && sequence_counter == expected_seq.wrapping_sub(1);

        let is_expected = is_tcp || sequence_counter == expected_seq;

        // An unexpected sequence number gets no ACK; the frame is discarded
        // (03/08/03 §2.3.2).
        if !is_expected && !is_retransmission {
            debug!(
                "Sequence counter mismatch: got {}, expected {} (channel {}), discarded",
                sequence_counter, expected_seq, conn.channel_id
            );

            return Ok(DataFrameAction::Responses(heapless::Vec::new()));
        }

        // Extract cEMI payload: everything after KNXnet/IP header (6) + connection header (4)
        let cemi_offset = 6 + 4;

        let cemi_payload = if data.len() > cemi_offset { &data[cemi_offset..] } else { &[] };

        // Process the frame (only if not a retransmission)
        let response_cemi = if is_expected {
            conn.recv_sequence_counter = expected_seq.wrapping_add(1);
            conn.last_activity = Instant::now();

            match self.process_cemi_frame(cemi_payload).await {
                Ok(response) => response,
                Err(status) => {
                    let ack = self.build_ack(conn.channel_id, sequence_counter, status, conn, buffer_manager).await;

                    return Ok(DataFrameAction::ack_only(ack));
                }
            }
        } else {
            // Retransmission: just re-ACK, don't re-process
            None
        };

        // Build responses. Use try_alloc for ACK and data response buffers
        // to avoid blocking — if no buffer is available, the remote side will
        // retransmit and we'll try again.
        let mut responses = heapless::Vec::<_, 4>::new();

        // 1. ACK (UDP only, 03/08/03 §2.3.2)
        let ack_builder =
            DeviceConfigurationAckBuilder::new(conn.channel_id, sequence_counter, ConnectionStatus::NoError);

        if is_tcp {
            // No ACK over TCP.
        } else if let Some(mut ack_buffer) = buffer_manager.try_alloc() {
            ack_buffer.serialize(&ack_builder);

            let _ = responses.push(PendingResponse { buffer: ack_buffer, target: conn.response_target() });
        } else {
            warn!("DevMgmt: skipping ACK for channel {} (no free buffers)", conn.channel_id);
        }

        // 2. If handler returned a response, send it as a DeviceConfigurationRequest
        //    (server → client direction) with the cEMI payload embedded.
        if let Some(cemi_response) = response_cemi {
            // The connection sets the sequence counter when it sends it.
            let req_builder = DeviceConfigurationRequestBuilder::with_payload(conn.channel_id, 0, &cemi_response);

            if let Some(mut resp_buffer) = buffer_manager.try_alloc() {
                resp_buffer.serialize(&req_builder);

                if let Some(response) = conn.send_data_frame(resp_buffer, buffer_manager) {
                    let _ = responses.push(response);
                }
            } else {
                warn!("DevMgmt: skipping data response for channel {} (no free buffers)", conn.channel_id);
            }
        }

        debug!("DevMgmt on_data_frame: returning {} response(s)", responses.len());

        Ok(DataFrameAction::Responses(responses))
    }

    fn on_data_ack(&mut self, _channel_id: u8, data: &[u8], conn: &mut ConnectionContext) -> Result<(), ServerError> {
        let mut buf = data;

        let ack = match buf.parse::<DeviceConfigurationAck>() {
            Ok(a) => a,
            Err(_) => return Err(ServerError::ParseError),
        };

        conn.last_activity = Instant::now();

        if ack.status != ConnectionStatus::NoError {
            warn!(
                "DeviceConfigurationAck: channel={}, seq={}, error status {:?}",
                ack.communication_channel_id, ack.sequence_counter, ack.status
            );
        }

        conn.acknowledge(ack.sequence_counter, ack.status == ConnectionStatus::NoError);

        Ok(())
    }

    fn handled_service_types(&self) -> &[KNXnetIPServiceType] {
        &[KNXnetIPServiceType::DeviceConfigurationRequest, KNXnetIPServiceType::DeviceConfigurationAck]
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use embassy_futures::block_on;
    use embassy_sync::{blocking_mutex::raw::NoopRawMutex, channel::Channel};
    use zweidraehte_proto::access::{ClientRole, SecurityMode};
    use zweidraehte_proto::dpt::InterfaceObjectType;
    use zweidraehte_proto::encoding::cemi::CemiLocalMgmtBuilder;
    use zweidraehte_proto::messages::knxip::substructs::DeviceManagementCRI;
    use zweidraehte_proto::util::packets::SerializeBuffer;

    use super::super::super::test_support::leaked_buffer_manager;
    use super::*;
    use crate::objects::interface::{
        FunctionPropertyResult, PropertyDescriptionResponse, PropertyError, WriteResponse,
    };
    use zweidraehte_proto::messages::apdu::property_ext::PropertyReturnCode;

    /// The Device Object's one function property in [`RecordingObjects`].
    const FUNCTION_PROPERTY: u16 = 200;

    /// Counts the restarts the handler asks for.
    #[derive(Default)]
    struct Restarts(Cell<u32>);

    impl RemoteRestartContext for Restarts {
        fn request_restart(&self, request: crate::restart::RestartRequest) -> bool {
            assert!(matches!(request.restart, crate::restart::RestartType::Basic));
            assert!(!request.needs_response, "M_Reset has no confirmation");

            self.0.set(self.0.get() + 1);
            true
        }
    }

    /// A handler over `objects` whose restarts `restarts` counts.
    fn handler<'a>(
        objects: &'a RecordingObjects,
        restarts: &'a Restarts,
    ) -> DeviceMgmtConnectionHandler<'a, RecordingObjects> {
        let events: &'static Channel<NoopRawMutex, CemiEvent, 1> = Box::leak(Box::new(Channel::new()));
        DeviceMgmtConnectionHandler::new(objects, restarts, leaked_buffer_manager::<2, 128>(), events.dyn_sender())
    }

    /// Run one function property request and return its confirmation.
    fn function_property(
        handler: &DeviceMgmtConnectionHandler<'_, RecordingObjects>,
        message_code: CemiMessageCode,
        object_type: u16,
        property_id: u8,
        input: &[u8],
    ) -> Vec<u8> {
        let request = CemiFuncPropBuilder { message_code, object_type, object_instance: 1, property_id, data: input };
        let mut frame = [0u8; 32];
        let mut cursor = &mut frame[..];
        let (written, _) = cursor.serialize(&request);
        let response = block_on(handler.process_cemi_frame(written)).expect("the frame is handled");
        response.expect("every function property request is confirmed").to_vec()
    }

    /// One Device Object that records the caller of each value service
    /// and admits it; what the caller may do is the dispatcher's business,
    /// which the `access_control` test checks for the Unlisted caller.
    #[derive(Default)]
    struct RecordingObjects {
        caller: Cell<Option<AccessContext>>,
    }

    impl PropertyServiceHandler for RecordingObjects {
        fn object_count(&self) -> u16 {
            1
        }

        fn object_type_at(&self, object_idx: u16) -> Option<InterfaceObjectType> {
            (object_idx == 0).then_some(InterfaceObjectType::Device)
        }

        /// Property 200 of the Device Object is a function property; no
        /// other property has a description.
        fn property_description_read(
            &self,
            object_idx: u16,
            prop_id: u16,
            prop_idx: u16,
        ) -> Result<PropertyDescriptionResponse, PropertyError> {
            if (object_idx, prop_id) != (0, FUNCTION_PROPERTY) {
                return Err(PropertyError::InvalidPropertyId);
            }

            Ok(PropertyDescriptionResponse {
                object_idx,
                prop_id,
                prop_idx,
                writeable: true,
                pdt: PDT_Function::ID,
                max_elements: 1,
                read_level: 3,
                write_level: 3,
            })
        }

        /// The function answers return code 0 and its input reversed, and
        /// its state 0x01 followed by the input.
        fn function_property_command(&self, req: &FunctionPropertyRequest<'_>) -> FunctionPropertyResult {
            self.caller.set(Some(req.ctx));

            let reversed: Vec<u8> = req.service_data.iter().rev().copied().collect();
            FunctionPropertyResult::with_code(PropertyReturnCode::Success, &reversed)
        }

        fn function_property_state_read(&self, req: &FunctionPropertyRequest<'_>) -> FunctionPropertyResult {
            self.caller.set(Some(req.ctx));

            let state: Vec<u8> = [0x01].iter().chain(req.service_data).copied().collect();
            FunctionPropertyResult::with_code(PropertyReturnCode::Success, &state)
        }

        fn property_value_read(&self, req: &FullPropertyReadRequest, buf: &mut [u8]) -> Result<usize, PropertyError> {
            self.caller.set(Some(req.ctx));
            buf[0] = 0x42;
            Ok(1)
        }

        fn property_value_write(&self, req: &FullPropertyWriteRequest<'_>) -> Result<WriteResponse, PropertyError> {
            self.caller.set(Some(req.ctx));
            Ok(WriteResponse::Echo)
        }
    }

    /// Run one M_Prop request through the handler and return the caller the
    /// property service saw.
    fn caller_of(message_code: CemiMessageCode, data: &[u8]) -> AccessContext {
        let objects = RecordingObjects::default();
        let restarts = Restarts::default();
        let handler = handler(&objects, &restarts);

        let request = CemiLocalMgmtBuilder {
            message_code,
            object_type: 0x0000,
            object_instance: 1,
            property_id: 11,
            count: 1,
            start_index: 1,
            data,
        };
        let mut frame = [0u8; 32];
        let mut cursor = &mut frame[..];
        let (written, _) = cursor.serialize(&request);

        let response = block_on(handler.process_cemi_frame(written)).expect("the frame is handled");

        assert!(response.is_some(), "an M_Prop request is answered");

        objects.caller.get().expect("the property service ran")
    }

    /// A secured Device Management family admits only the management user
    /// (03/08/09 §2.2.1.4.2).
    #[test]
    fn a_restricted_user_may_not_open_device_management() {
        let objects = RecordingObjects::default();
        let restarts = Restarts::default();
        let mut handler = handler(&objects, &restarts);
        let cri = CRI::DeviceManagement(DeviceManagementCRI);

        let restricted = ConnectAccess { device_management: false, tunnel_restricted: false, tunnel_slots: u32::MAX };

        assert_eq!(
            handler.accept_connection(1, &cri, &restricted).err(),
            Some(ConnectionStatus::ConnectionTypeNotSupported)
        );
        assert!(handler.accept_connection(1, &cri, &ConnectAccess::OPEN).is_ok());
    }

    /// cEMI M_Prop cannot be protected with KNX Data Security, so its
    /// access is "anonymous (without Data Security and role unlisted)"
    /// (03/08/09 §2.2.1.4.3): whatever Access Policy the property has, the
    /// request is judged as a plain Unlisted one.
    #[test]
    fn m_prop_requests_are_anonymous() {
        for (message_code, data) in
            [(CemiMessageCode::MPropReadReq, &[][..]), (CemiMessageCode::MPropWriteReq, &[0x00])]
        {
            let caller = caller_of(message_code, data);
            assert_eq!(caller.security, SecurityMode::Plain, "{message_code:?}");
            assert_eq!(caller.role, ClientRole::Unlisted, "{message_code:?}");
        }
    }

    /// M_FuncPropCommand and M_FuncPropStateRead reach the function
    /// property as the Application Layer's services do, anonymously, and
    /// are confirmed with M_FuncPropCommand.con: return code, then data
    /// (03/06/03 §4.1.7.4, mandatory per 03/08/03 §4.2.5).
    #[test]
    fn function_properties_are_called_and_confirmed() {
        let objects = RecordingObjects::default();
        let restarts = Restarts::default();
        let handler = handler(&objects, &restarts);

        let command = function_property(&handler, CemiMessageCode::MFuncPropCommandReq, 0, 200, &[0x01, 0x02]);
        assert_eq!(command, [0xFA, 0x00, 0x00, 0x01, 200, 0x00, 0x02, 0x01]);

        let caller = objects.caller.take().expect("the function ran");
        assert_eq!((caller.security, caller.role), (SecurityMode::Plain, ClientRole::Unlisted));

        let state = function_property(&handler, CemiMessageCode::MFuncPropStateReadReq, 0, 200, &[0x07]);
        assert_eq!(state, [0xFA, 0x00, 0x00, 0x01, 200, 0x00, 0x01, 0x07]);
    }

    /// A property that is not a function property, or an object that is
    /// not there, is confirmed without return code and data
    /// (03/06/03 §4.1.7.4.5), and nothing runs.
    #[test]
    fn a_request_for_no_function_property_is_confirmed_empty() {
        let objects = RecordingObjects::default();
        let restarts = Restarts::default();
        let handler = handler(&objects, &restarts);

        let plain = function_property(&handler, CemiMessageCode::MFuncPropCommandReq, 0, 11, &[0x01]);
        assert_eq!(plain, [0xFA, 0x00, 0x00, 0x01, 11]);

        let absent = function_property(&handler, CemiMessageCode::MFuncPropStateReadReq, 0x000B, 200, &[]);
        assert_eq!(absent, [0xFA, 0x00, 0x0B, 0x01, 200]);
        assert!(objects.caller.get().is_none(), "no function ran");
    }

    /// M_Reset.req restarts the device and is not confirmed
    /// (03/06/03 §4.1.7.5.1).
    #[test]
    fn m_reset_restarts_the_device_unconfirmed() {
        let objects = RecordingObjects::default();
        let restarts = Restarts::default();
        let handler = handler(&objects, &restarts);

        let response = block_on(handler.process_cemi_frame(&[0xF1])).expect("the frame is handled");

        assert!(response.is_none(), "M_Reset.req has no confirmation");
        assert_eq!(restarts.0.get(), 1);
    }
}
