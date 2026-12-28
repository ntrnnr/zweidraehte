//! Data Secure devices behind a fake bus interface, for tests that run
//! project management through the real bus task.
//!
//! The project layer reaches the bus only through the client's public API,
//! so its tests do too: [`PeerBus`] is a [`KnxConnector`] that a
//! [`KnxBus`](zweidraehte_client::KnxBus) is attached to, and every frame the bus task
//! sends arrives here as cEMI. The bus answers each request with a
//! positive `L_Data.con`, as an interface does; the device the frame is
//! addressed to then answers as a secure device would:
//!
//! - `T_Connect` opens its transport connection, `T_Disconnect` closes it.
//! - Each numbered data frame is acknowledged with `T_ACK`.
//! - An `S-A_Sync_Req` under the device's key gets an `S-A_Sync_Res`
//!   advertising the device's sending counter.
//! - An `S-A_Data` under its key is decrypted, and an
//!   `A_PropertyExtValue_Read` of the security object is answered, encrypted
//!   under the next value of the device's sending counter. A master reset is
//!   confirmed the same way, and the device is back at once.
//! - Its mask is told in plain, and a property read in plain finds nothing:
//!   what a task asks before it secures the connection.
//!
//! The device side is built from the protocol crate's primitives only, the
//! mirror image of what the bus task does. Anything else a test did not
//! expect the device to be asked fails the test.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::crypto::ccm;
use zweidraehte_proto::crypto::scf::{SecureServiceType, SecurityControlField};
use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::encoding::cemi::{CemiMessageCode, cemi_to_knx_message, knx_to_cemi_message};
use zweidraehte_proto::messages::apdu::property_ext::{PropertyExtValueHeader, PropertyExtValueResponse};
use zweidraehte_proto::messages::apdu::restart::RestartResponse;
use zweidraehte_proto::messages::apdu::secure::{self, SecureApduMut, SecureApduRef, SyncReqRef};
use zweidraehte_proto::messages::knx::{
    AckType, ApciCode, Confirm, DestinationAddress, FrameType, KnxMessageBuffer, Priority, Repetition, ServiceType,
    Tpci, offsets,
};

use zweidraehte_client::BusError;
use zweidraehte_client::connector::KnxConnector;

/// A secure device on the fake bus.
pub(crate) struct PeerDevice {
    pub address: IndividualAddress,
    pub serial: [u8; 6],
    /// The key the tool reaches the device under (tool key or FDSK).
    pub key: [u8; 16],
    /// The device's next secure sending sequence number.
    pub outgoing_next: u64,
    /// Values of the security object's properties by (PID, start index).
    /// `PID_SEQUENCE_NUMBER_SENDING` is the device's own counter unless a
    /// test puts a value here.
    pub properties: BTreeMap<(u16, u16), Vec<u8>>,
    /// Whether the device answers at all. A silent device still has its
    /// frames confirmed by the interface, as a device that is busy or gone
    /// from a line behind a coupler would.
    pub answers: bool,
}

/// Simulated interface behavior for outgoing frames.
#[derive(Default)]
pub(crate) struct PeerFaults {
    /// Refuse to take each `T_Disconnect`, as an interface whose link
    /// stopped answering. (A negative `L_Data.con` would not do: the tool
    /// has closed its side of the connection all the same.)
    pub refuse_disconnect: bool,
    /// Fail closing the connector.
    pub fail_close: bool,
}

/// The test's view of the traffic.
#[derive(Clone, Default)]
pub(crate) struct PeerLog {
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    heard: Arc<Mutex<Vec<Vec<u8>>>>,
    restarts: Arc<AtomicUsize>,
}

impl PeerLog {
    /// How many frames the bus task sent.
    pub fn sent(&self) -> usize {
        self.frames.lock().expect("log mutex is not poisoned").len()
    }

    /// The cEMI messages that the interface delivered, in order: the frames of
    /// the bus task as it confirmed them, and what the devices answered.
    pub fn heard(&self) -> Vec<Vec<u8>> {
        self.heard.lock().expect("log mutex is not poisoned").clone()
    }

    /// How many secured restarts the devices took.
    pub fn restarts(&self) -> usize {
        self.restarts.load(Ordering::Relaxed)
    }
}

/// A device's side of the conversation.
struct DeviceState {
    device: PeerDevice,
    /// Sequence number of the device's next numbered transport frame.
    transport_next: u8,
    /// The lowest secure sequence number the device still accepts from
    /// the tool.
    tool_floor: u64,
}

/// The fake interface with the devices behind it.
pub(crate) struct PeerBus {
    client: IndividualAddress,
    devices: Vec<DeviceState>,
    faults: PeerFaults,
    log: PeerLog,
    indications: mpsc::UnboundedSender<Vec<u8>>,
    received: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl PeerBus {
    pub fn new(client: IndividualAddress, devices: Vec<PeerDevice>, faults: PeerFaults) -> (Self, PeerLog) {
        let (indications, received) = mpsc::unbounded_channel();
        let log = PeerLog::default();
        let devices =
            devices.into_iter().map(|device| DeviceState { device, transport_next: 0, tool_floor: 0 }).collect();
        (Self { client, devices, faults, log: log.clone(), indications, received }, log)
    }

    fn indicate(&self, internal: &[u8], code: CemiMessageCode) {
        let message = indication(internal, code);
        self.log.heard.lock().expect("log mutex is not poisoned").push(message.clone());

        // The bus task may already be gone when a test ends early; the
        // frame then has nobody to reach.
        let _ = self.indications.send(message);
    }

    /// Everything that follows one frame the bus task sent.
    fn handle(&mut self, internal: Vec<u8>) {
        let message = KnxMessageBuffer::from_buffer(internal.as_slice());
        let tpci = message.get_tpci();
        let destination = message.get_dest_addr();

        // The interface confirms the request first, as a TP interface does
        // once the frame was acknowledged on the line.
        self.indicate(&internal, CemiMessageCode::LDataCon);

        // A system broadcast reaches a device by the serial number in it;
        // anything else by its address.
        let index = match destination {
            DestinationAddress::Individual(address) => {
                self.devices.iter().position(|state| state.device.address == address)
            }
            DestinationAddress::SystemBroadcast => SyncReqRef::parse(&internal).ok().and_then(|request| {
                let serial = request.knx_serial_number();
                self.devices.iter().position(|state| state.device.serial == serial)
            }),
            _ => None,
        };

        let Some(index) = index else { return };

        if !self.devices[index].device.answers {
            return;
        }

        match tpci {
            Some(Tpci::Connect) => self.devices[index].transport_next = 0,
            Some(Tpci::Disconnect | Tpci::Ack(_) | Tpci::Nack(_)) => {}
            Some(Tpci::DataConnected(sequence)) => {
                let device = self.devices[index].device.address;
                self.indicate(&transport_frame(device, self.client, Tpci::Ack(sequence)), CemiMessageCode::LDataInd);
                self.secure_request(index, &internal, true);
            }
            Some(Tpci::DataSystemBroadcast | Tpci::DataIndividual) => self.secure_request(index, &internal, false),
            other => panic!("the fake device was not expecting {other:?}"),
        }
    }

    /// A secure APDU to device `index`: a synchronisation or a request.
    fn secure_request(&mut self, index: usize, frame: &[u8], connected: bool) {
        let message = KnxMessageBuffer::from_buffer(frame);

        if message.get_apci_code() != ApciCode::SecureService {
            return self.plain_request(index, frame, connected);
        }

        let envelope = SecureApduRef::parse(frame).expect("secure APDU");
        let scf = envelope.scf().expect("valid security control field");

        match scf.service {
            SecureServiceType::SyncRequest => self.synchronize(index, frame, connected),
            SecureServiceType::Data => self.data(index, frame),
            SecureServiceType::SyncResponse => panic!("the tool sent a synchronisation response"),
        }
    }

    /// What a device answers before the connection to it is secured.
    fn plain_request(&mut self, index: usize, frame: &[u8], connected: bool) {
        let client = self.client;
        let state = &mut self.devices[index];
        let tpci = if connected { Tpci::DataConnected(state.transport_next) } else { Tpci::DataIndividual };
        let device = state.device.address;
        let body = offsets::MSG_APCI + 2;

        let answer = match KnxMessageBuffer::from_buffer(frame).get_apci_code() {
            ApciCode::DeviceDescriptorRead => {
                application_frame(device, client, tpci, ApciCode::DeviceDescriptorResponse, body + 2, |buffer| {
                    buffer[body..].copy_from_slice(&[7, 5]);
                })
            }
            // No elements: the device has none of the properties.
            ApciCode::PropertyValueRead => {
                let asked: [u8; 4] = frame[body..body + 4].try_into().expect("four octets");

                application_frame(device, client, tpci, ApciCode::PropertyValueResponse, body + 4, |buffer| {
                    buffer[body..].copy_from_slice(&[asked[0], asked[1], asked[2] & 0x0F, asked[3]]);
                })
            }
            other => panic!("a secure device is asked in plain: {other:?}"),
        };

        if connected {
            state.transport_next = (state.transport_next + 1) & 0x0F;
        }

        self.indicate(&answer, CemiMessageCode::LDataInd);
    }

    /// Answer an `S-A_Sync_Req` under the device's key.
    fn synchronize(&mut self, index: usize, frame: &[u8], connected: bool) {
        let client = self.client;
        let state = &mut self.devices[index];

        let request = SyncReqRef::parse(frame).expect("synchronisation request");

        assert_eq!(request.knx_serial_number(), state.device.serial, "the request names the device");

        let mut challenge = [0; 6];
        challenge.copy_from_slice(request.challenge());
        ccm::verify_and_decrypt_sync_req(
            &state.device.key,
            &request.ccm_context(),
            request.scf_byte(),
            &state.device.serial,
            &mut challenge,
            &request.mac(),
        )
        .expect("the request verifies under the device's key");

        let system_broadcast = request.scf().expect("valid security control field").system_broadcast;

        // The device takes the tool's counter as the floor it accepts from
        // now on, and tells the tool both counters.
        let tool_next = seq_from_bytes(&request.seq_nr_local()) + 1;
        state.tool_floor = tool_next;

        let transport = connected.then(|| {
            let sequence = state.transport_next;
            state.transport_next = (sequence + 1) & 0x0F;

            sequence
        });

        let random = [0xA5; 6];
        let challenge_xor_random: [u8; 6] = core::array::from_fn(|i| challenge[i] ^ random[i]);

        // SCF 93h answers point to point, 9Bh additionally by system
        // broadcast.
        let scf_byte = if system_broadcast { 0x9B } else { 0x93 };

        let source = u16::from_be_bytes(state.device.address.0);

        let destination = if system_broadcast { 0 } else { u16::from_be_bytes(client.0) };
        let address_type = if system_broadcast { 0x80 } else { 0x00 };

        let tpci_high = transport.map_or(0, |sequence| 0x40 | ((sequence & 0x0F) << 2));

        let mut counters = [0; 12];
        counters[..6].copy_from_slice(&seq_to_bytes(state.device.outgoing_next));
        counters[6..].copy_from_slice(&seq_to_bytes(tool_next));

        let mac = ccm::encrypt_and_mac_sync_res(
            &state.device.key,
            &random,
            source,
            destination,
            address_type,
            u16::from_be_bytes([tpci_high | 0x03, 0xF1]),
            scf_byte,
            &mut counters,
        );
        let mut response = vec![0; secure::sync::FRAME_LEN];
        let mac_offset = secure::build_sync_response(
            &mut response,
            if system_broadcast { 0xA0 } else { 0xB0 },
            source,
            destination,
            if system_broadcast { 0xE0 } else { 0x60 },
            tpci_high,
            scf_byte,
            &challenge_xor_random,
            &counters[..6].try_into().expect("six octets"),
            &counters[6..].try_into().expect("six octets"),
        );
        response[mac_offset..mac_offset + secure::MAC_LEN].copy_from_slice(&mac);
        self.indicate(&response, CemiMessageCode::LDataInd);
    }

    /// Decrypt an `S-A_Data` request and answer it.
    fn data(&mut self, index: usize, frame: &[u8]) {
        let client = self.client;
        let state = &mut self.devices[index];
        let (plain, received) = unwrap(&state.device.key, frame);

        assert!(received >= state.tool_floor, "the tool repeated sequence number {received}");

        state.tool_floor = received + 1;

        let request = KnxMessageBuffer::from_buffer(plain.as_slice());

        if request.get_apci_code() == ApciCode::Restart {
            let mut response = application_frame(
                state.device.address,
                client,
                Tpci::DataConnected(state.transport_next),
                ApciCode::Restart,
                RestartResponse::MSG_LEN,
                |buffer| RestartResponse::write(buffer, 0, 0),
            );
            KnxMessageBuffer::from_buffer(response.as_mut_slice()).tpci_field_mut().set_seqno(state.transport_next);
            state.transport_next = (state.transport_next + 1) & 0x0F;

            let wrapped = wrap(&state.device.key, state.device.outgoing_next, &response);
            state.device.outgoing_next += 1;
            self.log.restarts.fetch_add(1, Ordering::Relaxed);
            self.indicate(&wrapped, CemiMessageCode::LDataInd);

            return;
        }

        assert_eq!(request.get_apci_code(), ApciCode::PropertyExtValueRead, "only property reads are expected");

        let header = PropertyExtValueHeader::parse(request.buf()).expect("extended property request");
        assert_eq!(header.object_type, u16::from(InterfaceObjectType::Security), "only the security object is read");

        // The response takes the device's next sending sequence number; a
        // read of that counter reports it as it stands after the response.
        let sequence = state.device.outgoing_next;

        state.device.outgoing_next += 1;

        let value = match state.device.properties.get(&(header.prop_id, header.start_idx)) {
            Some(value) => value.clone(),
            None if header.prop_id == zweidraehte_proto::pid::security::SEQUENCE_NUMBER_SENDING => {
                seq_to_bytes(state.device.outgoing_next).to_vec()
            }
            None => panic!("the fake device holds no PID {} index {}", header.prop_id, header.start_idx),
        };

        let mut response = application_frame(
            state.device.address,
            client,
            Tpci::DataConnected(state.transport_next),
            ApciCode::PropertyExtValueResponse,
            PropertyExtValueResponse::msg_len(value.len()),
            |buf| {
                PropertyExtValueResponse::write(buf, header.object_type, 1, header.prop_id, 1, header.start_idx, &value)
            },
        );
        KnxMessageBuffer::from_buffer(response.as_mut_slice()).tpci_field_mut().set_seqno(state.transport_next);
        state.transport_next = (state.transport_next + 1) & 0x0F;

        let wrapped = wrap(&state.device.key, sequence, &response);
        self.indicate(&wrapped, CemiMessageCode::LDataInd);
    }
}

impl KnxConnector for PeerBus {
    async fn send_cemi(&mut self, cemi: &[u8]) -> zweidraehte_client::BusResult<()> {
        let internal = cemi_to_knx_message(cemi.to_vec()).expect("the bus task sends complete L_Data frames");
        self.log.frames.lock().expect("log mutex is not poisoned").push(internal.clone());

        if self.faults.refuse_disconnect
            && KnxMessageBuffer::from_buffer(internal.as_slice()).get_tpci() == Some(Tpci::Disconnect)
        {
            return Err(BusError::Timeout);
        }

        self.handle(internal);

        Ok(())
    }

    async fn recv_cemi(&mut self) -> zweidraehte_client::BusResult<Vec<u8>> {
        self.received.recv().await.ok_or(BusError::Disconnected)
    }

    async fn close(&mut self) -> zweidraehte_client::BusResult<()> {
        if self.faults.fail_close { Err(BusError::Timeout) } else { Ok(()) }
    }
}

// ============================================================================
// Frames from the device's side
// ============================================================================

/// The cEMI message that brings the bus task the frame `internal`.
pub(crate) fn indication(internal: &[u8], code: CemiMessageCode) -> Vec<u8> {
    let mut cemi = vec![0; internal.len() + 3];
    cemi[..internal.len()].copy_from_slice(internal);

    let length = knx_to_cemi_message(&mut cemi, 0, internal.len(), code);
    cemi.truncate(length);

    cemi
}

fn new_frame(length: usize) -> KnxMessageBuffer<Vec<u8>> {
    let mut message = KnxMessageBuffer::new(vec![0; length], ServiceType::L_Data_Req);

    // A standard frame carries up to 15 octets after the TPCI octet.
    let data_length = length - (offsets::MSG_TPCI + 1);
    let control = message.ctrl_field_mut();
    control.set_ft(if data_length <= 15 { FrameType::Standard } else { FrameType::Extended });
    control.set_r(Repetition::AllowRepetition);
    control.set_priority(Priority::System);
    control.set_a(AckType::AckDontCare);
    control.set_c(Confirm::NoError);
    message.set_hop_count(6);

    message
}

pub(crate) fn transport_frame(source: IndividualAddress, destination: IndividualAddress, tpci: Tpci) -> Vec<u8> {
    let mut message = new_frame(offsets::MSG_TPCI + 1);
    message.set_source_addr(source);
    message.set_dest_addr(DestinationAddress::Individual(destination));
    message.set_tpci(tpci);
    message.into_inner()
}

pub(crate) fn application_frame(
    source: IndividualAddress,
    destination: IndividualAddress,
    tpci: Tpci,
    apci: ApciCode,
    length: usize,
    write: impl FnOnce(&mut [u8]),
) -> Vec<u8> {
    let mut message = new_frame(length);
    message.set_source_addr(source);
    message.set_dest_addr(DestinationAddress::Individual(destination));
    message.set_tpci(tpci);
    message.set_apci_code(apci);
    write(message.buf_mut());
    message.into_inner()
}

// ============================================================================
// Data Secure from the device's side
// ============================================================================

/// A sequence number as Data Secure carries it: six octets, most
/// significant first.
fn seq_to_bytes(value: u64) -> [u8; 6] {
    value.to_be_bytes()[2..].try_into().expect("six of eight octets")
}

fn seq_from_bytes(bytes: &[u8; 6]) -> u64 {
    let mut wide = [0; 8];
    wide[2..].copy_from_slice(bytes);
    u64::from_be_bytes(wide)
}

/// Wrap a device response in an authenticated and encrypted tool-access
/// `S-A_Data`.
fn wrap(key: &[u8; 16], sequence: u64, frame: &[u8]) -> Vec<u8> {
    let scf = SecurityControlField {
        service: SecureServiceType::Data,
        system_broadcast: false,
        confidentiality: true,
        tool_access: true,
    };
    let source = u16::from_be_bytes(KnxMessageBuffer::from_buffer(frame).get_source_addr().0);
    let mut out = frame.to_vec();
    out.resize(frame.len() + secure::OVERHEAD, 0);

    let layout = secure::wrap_plaintext(&mut out, frame.len(), scf.encode(), &seq_to_bytes(sequence))
        .expect("room for the envelope");
    let context = SecureApduRef::parse(&out).expect("wrapped frame").ccm_context(source);
    let mac = ccm::encrypt_and_mac(key, &context, scf.encode(), &mut out[layout.payload_start..layout.payload_end]);
    out[layout.mac_start..].copy_from_slice(&mac);

    // The envelope may push the frame past what a standard frame carries.
    let data_length = out.len() - (offsets::MSG_TPCI + 1);
    let mut message = KnxMessageBuffer::from_buffer(out);
    message.ctrl_field_mut().set_ft(if data_length <= 15 { FrameType::Standard } else { FrameType::Extended });
    message.into_inner()
}

/// Verify and decrypt a tool's `S-A_Data`; the plain frame and its
/// sequence number.
fn unwrap(key: &[u8; 16], frame: &[u8]) -> (Vec<u8>, u64) {
    let envelope = SecureApduRef::parse(frame).expect("secure APDU");
    let scf = envelope.scf().expect("valid security control field");

    assert!(scf.tool_access, "management is tool access");

    let received = seq_from_bytes(&envelope.seq_nr());
    let source = u16::from_be_bytes(KnxMessageBuffer::from_buffer(frame).get_source_addr().0);
    let context = envelope.ccm_context(source);
    let mac = envelope.mac();
    let mut out = frame.to_vec();
    let mut plain = SecureApduMut::parse(&mut out).expect("secure APDU");
    if scf.confidentiality {
        ccm::verify_and_decrypt(key, &context, envelope.scf_byte(), plain.payload_mut(), &mac)
    } else {
        ccm::verify_mac_auth_only(key, &context, envelope.scf_byte(), plain.payload_mut(), &mac)
    }
    .expect("the request verifies under the device's key");

    let length = plain.unwrap_to_plaintext();
    out.truncate(length);
    (out, received)
}
