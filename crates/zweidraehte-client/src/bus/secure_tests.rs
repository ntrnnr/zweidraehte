//! Data Secure end-to-end tests over an in-memory connector.
//!
//! A channel-backed connector plays the bus; the test body plays the
//! secure device, using the same `SecureChannel` primitives from the
//! opposite side (wrap/unwrap are symmetric — the device's tool-access
//! traffic is the mirror image of ours). Time is tokio-paused, so the
//! sync-timeout paths run instantly.

use crate as zweidraehte_client;
use crate::{AddressTarget, MemorySpace, PropertyAddress, WriteCheck};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use tokio::time::Duration;

use zweidraehte_client::bus::frames;
use zweidraehte_client::security::channel::{SecureChannel, seq_to_bytes};
use zweidraehte_client::security::{MemSeqStore, SeqNumberStore};
use zweidraehte_client::{
    BusError as Error, ConnectorInfo, GroupAddress, GroupValueEncoding, IndividualAddress, InterfaceObjectType, KnxBus,
    KnxConnector, SecurityEntry, SecurityStore,
};
use zweidraehte_client::{ManagementCredential, ManagementKeys};
use zweidraehte_proto::crypto::ccm;
use zweidraehte_proto::crypto::scf::SecurityControlField;
use zweidraehte_proto::encoding::cemi::CemiMessageCode;
use zweidraehte_proto::messages::apdu::device::APCI_ONLY_MSG_LEN;
use zweidraehte_proto::messages::apdu::memory::{MemoryAccess, MemoryResponse};
use zweidraehte_proto::messages::apdu::property::PropertyValueResponse;
use zweidraehte_proto::messages::apdu::property_ext::{
    FunctionPropertyExtRequest, PropertyExtValueHeader, PropertyExtValueWriteConRes, PropertyReturnCode,
};
use zweidraehte_proto::messages::apdu::secure::{self, SyncReqRef};
use zweidraehte_proto::messages::knx::{ApciCode, DestinationAddress, KnxMessageBuffer, Tpci, offsets};

const FDSK: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, //
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const SERIAL: [u8; 6] = [0x00, 0xFA, 0x12, 0x34, 0x56, 0x78];

fn client_ia() -> IndividualAddress {
    IndividualAddress::new(15, 15, 250)
}
fn device_ia() -> IndividualAddress {
    IndividualAddress::new(1, 1, 42)
}

// ============================================================================
// Channel connector + mock-device plumbing
// ============================================================================

struct ChannelConnector {
    to_device: mpsc::UnboundedSender<Vec<u8>>,
    from_device: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl KnxConnector for ChannelConnector {
    async fn send_cemi(&mut self, cemi: &[u8]) -> zweidraehte_client::BusResult<()> {
        self.to_device.send(cemi.to_vec()).map_err(|_| Error::Disconnected)
    }

    async fn recv_cemi(&mut self) -> zweidraehte_client::BusResult<Vec<u8>> {
        self.from_device.recv().await.ok_or(Error::Disconnected)
    }

    async fn close(&mut self) -> zweidraehte_client::BusResult<()> {
        Ok(())
    }
}

/// The test's handle on the fake bus: receive what the client sent,
/// inject indications back.
struct MockBus {
    from_client: mpsc::UnboundedReceiver<Vec<u8>>,
    to_client: mpsc::UnboundedSender<Vec<u8>>,
}

impl MockBus {
    /// Next internal-format frame the client put on the bus.
    async fn recv(&mut self) -> Vec<u8> {
        let cemi = tokio::time::timeout(Duration::from_secs(30), self.from_client.recv())
            .await
            .expect("client frame within timeout")
            .expect("connector channel open");
        frames::cemi_to_internal(&cemi).expect("client sends complete L_Data frames")
    }

    /// Positive L_Data.con echo of a frame the client sent.
    fn confirm(&self, internal: &[u8]) {
        let cemi = frames::internal_to_cemi(internal, CemiMessageCode::LDataCon);
        self.to_client.send(cemi).expect("connector channel open");
    }

    /// Negative L_Data.con echo of a frame the client sent.
    fn reject(&self, internal: &[u8]) {
        let mut rejected = internal.to_vec();
        rejected[offsets::MSG_CONTROL] |= 0x01;

        let cemi = frames::internal_to_cemi(&rejected, CemiMessageCode::LDataCon);
        self.to_client.send(cemi).expect("connector channel open");
    }

    /// L_Data.ind of a device-originated frame.
    fn indicate(&self, internal: &[u8]) {
        let cemi = frames::internal_to_cemi(internal, CemiMessageCode::LDataInd);
        self.to_client.send(cemi).expect("connector channel open");
    }
}

/// A seq store the test can inspect after the bus task consumed it.
#[derive(Clone, Default)]
struct SharedSeqStore(Arc<Mutex<MemSeqStore>>, Arc<AtomicBool>);

impl SeqNumberStore for SharedSeqStore {
    fn reserve_client_seq(&mut self, floor: u64) -> std::io::Result<u64> {
        if self.1.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("sequence journal unavailable"));
        }
        self.0.lock().expect("store mutex").reserve_client_seq(floor)
    }

    fn load_client_seq(&self) -> u64 {
        self.0.lock().expect("store mutex").load_client_seq()
    }
    fn save_client_seq(&mut self, seq: u64) -> std::io::Result<()> {
        self.0.lock().expect("store mutex").save_client_seq(seq)
    }
    fn load_device_seq(&self, serial: &[u8; 6]) -> u64 {
        self.0.lock().expect("store mutex").load_device_seq(serial)
    }
    fn save_device_seq(&mut self, serial: &[u8; 6], seq: u64) -> std::io::Result<()> {
        self.0.lock().expect("store mutex").save_device_seq(serial, seq)
    }
    fn load_sender_seq(&self, ia: IndividualAddress) -> u64 {
        self.0.lock().expect("store mutex").load_sender_seq(ia)
    }
    fn save_sender_seq(&mut self, ia: IndividualAddress, seq: u64) -> std::io::Result<()> {
        self.0.lock().expect("store mutex").save_sender_seq(ia, seq)
    }
}

fn secure_bus(entry: SecurityEntry) -> (KnxBus, MockBus, SharedSeqStore) {
    secure_bus_at(ConnectorInfo::new(client_ia(), 254), entry)
}

fn secure_bus_at(info: ConnectorInfo, entry: SecurityEntry) -> (KnxBus, MockBus, SharedSeqStore) {
    let (to_device_tx, to_device_rx) = mpsc::unbounded_channel();
    let (to_client_tx, to_client_rx) = mpsc::unbounded_channel();

    let connector = ChannelConnector { to_device: to_device_tx, from_device: to_client_rx };
    let store = SharedSeqStore::default();
    let mut security = SecurityStore::with_store(Box::new(store.clone()));
    security.set_device_security(device_ia(), entry);

    let bus = KnxBus::builder().with_security(security).attach(connector, info);
    (bus, MockBus { from_client: to_device_rx, to_client: to_client_tx }, store)
}

// ============================================================================
// Device-side crypto helpers
// ============================================================================

/// The simulated device owns its own sending counter. Production channels
/// accept only sequence values already reserved by the durable station store.
struct PeerChannel {
    channel: SecureChannel,
    next: u64,
}

impl PeerChannel {
    fn new(key: [u8; 16], next: u64, incoming: u64) -> Self {
        Self { channel: SecureChannel::new(key, SERIAL, incoming), next }
    }

    fn wrap(&mut self, source: u16, frame: &[u8]) -> (Vec<u8>, u64) {
        let frame = self.channel.wrap_at(self.next, source, frame);
        self.next += 1;
        (frame, self.next)
    }

    fn unwrap(&mut self, frame: &[u8]) -> Result<(Vec<u8>, u64), crate::security::SecureError> {
        self.channel.unwrap(frame)
    }
}

/// Answer a verified sync request: advertise the device's next sending
/// seq (`seq_remote`) and its expectation of the tool (`seq_local`).
fn build_sync_res(challenge: &[u8; 6], seq_remote: u64, seq_local: u64) -> Vec<u8> {
    build_sync_res_with_key(&FDSK, challenge, seq_remote, seq_local, true, None)
}

fn build_sync_res_with_key(
    key: &[u8; 16],
    challenge: &[u8; 6],
    seq_remote: u64,
    seq_local: u64,
    system_broadcast: bool,
    connected_seq: Option<u8>,
) -> Vec<u8> {
    let random: [u8; 6] = [0xAA; 6];
    let mut cxr = [0u8; 6];
    for i in 0..6 {
        cxr[i] = challenge[i] ^ random[i];
    }
    // SCF 0x93 is point-to-point; 0x9B additionally carries SBC.
    let scf_byte = if system_broadcast { 0x9B } else { 0x93 };
    let src = u16::from_be_bytes(device_ia().0);
    let dst = if system_broadcast { 0 } else { u16::from_be_bytes(client_ia().0) };
    let addr_type = if system_broadcast { 0x80 } else { 0x00 };

    let mut payload = [0u8; 12];
    payload[0..6].copy_from_slice(&seq_to_bytes(seq_remote));
    payload[6..12].copy_from_slice(&seq_to_bytes(seq_local));
    let tpci_high = connected_seq.map_or(0, |seq| 0x40 | ((seq & 0x0F) << 2));
    let tpci_apci = u16::from_be_bytes([tpci_high | 0x03, 0xF1]);
    let mac = ccm::encrypt_and_mac_sync_res(key, &random, src, dst, addr_type, tpci_apci, scf_byte, &mut payload);

    let mut buf = vec![0u8; secure::sync::FRAME_LEN];
    let mac_offset = secure::build_sync_response(
        &mut buf,
        if system_broadcast { 0xA0 } else { 0xB0 },
        src,
        dst,
        if system_broadcast { 0xE0 } else { 0x60 },
        tpci_high,
        scf_byte,
        &cxr,
        &payload[0..6].try_into().expect("6-byte slice"),
        &payload[6..12].try_into().expect("6-byte slice"),
    );
    buf[mac_offset..mac_offset + secure::MAC_LEN].copy_from_slice(&mac);
    buf
}

/// Drive the T_Connect + S-A_Sync opening from the device side.
///
/// Returns the device's `SecureChannel`, primed with the advertised
/// counters (`seq_remote` = its sending counter, `seq_local` = what it
/// expects from the tool).
async fn accept_secure_connect(bus: &mut MockBus, seq_remote: u64, seq_local: u64) -> PeerChannel {
    accept_secure_connect_with_key(bus, FDSK, seq_remote, seq_local, true).await
}

async fn accept_secure_connect_with_key(
    bus: &mut MockBus,
    key: [u8; 16],
    seq_remote: u64,
    seq_local: u64,
    system_broadcast: bool,
) -> PeerChannel {
    let connect = bus.recv().await;
    assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
    bus.confirm(&connect);

    answer_secure_sync(bus, key, seq_remote, seq_local, system_broadcast).await
}

async fn answer_secure_sync(
    bus: &mut MockBus,
    key: [u8; 16],
    seq_remote: u64,
    seq_local: u64,
    system_broadcast: bool,
) -> PeerChannel {
    answer_secure_sync_at(bus, key, seq_remote, seq_local, system_broadcast, 0).await
}

/// As [`answer_secure_sync`], on a connection whose device has already
/// sent `device_sequence` numbered frames: one that synchronises after it
/// was asked something in plain.
async fn answer_secure_sync_at(
    bus: &mut MockBus,
    key: [u8; 16],
    seq_remote: u64,
    seq_local: u64,
    system_broadcast: bool,
    device_sequence: u8,
) -> PeerChannel {
    let sync_req = bus.recv().await;
    let req = SyncReqRef::parse(&sync_req).unwrap_or_else(|error| {
        panic!(
            "31-byte sync request ({error:?}); got {} bytes with {:?}",
            sync_req.len(),
            KnxMessageBuffer::from_buffer(sync_req.as_slice()).get_tpci()
        )
    });
    let serial = req.knx_serial_number();

    let message = KnxMessageBuffer::from_buffer(sync_req.as_slice());

    assert_eq!(
        message.get_dest_addr(),
        if system_broadcast {
            DestinationAddress::SystemBroadcast
        } else {
            DestinationAddress::Individual(device_ia())
        }
    );
    assert_eq!(serial, SERIAL, "known targets are serial-qualified in every communication mode");
    assert_eq!(SecurityControlField::parse(req.scf_byte()).expect("sync SCF").system_broadcast, system_broadcast);

    let request_seq = if system_broadcast {
        assert_eq!(message.get_tpci(), Some(Tpci::DataSystemBroadcast));
        None
    } else {
        let Some(Tpci::DataConnected(seq)) = message.get_tpci() else {
            panic!("Tool-Key sync inside an open TL connection must be connected")
        };

        Some(seq)
    };

    let mut challenge = [0u8; 6];
    challenge.copy_from_slice(req.challenge());

    let ctx = req.ccm_context();
    let mac = req.mac();
    ccm::verify_and_decrypt_sync_req(&key, &ctx, req.scf_byte(), &serial, &mut challenge, &mac)
        .expect("sync request verifies under the active key");

    if let Some(seq) = request_seq {
        bus_ack(bus, seq);
    }

    bus.indicate(&build_sync_res_with_key(
        &key,
        &challenge,
        seq_remote,
        seq_local,
        system_broadcast,
        (!system_broadcast).then_some(device_sequence),
    ));

    if !system_broadcast {
        let response_ack = bus.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(response_ack.as_slice()).get_tpci(), Some(Tpci::Ack(device_sequence)));
    }

    // The device tracks the tool's traffic with the mirrored counters.
    PeerChannel::new(key, seq_remote, seq_local)
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test(start_paused = true)]
async fn broadcast_scan_waits_through_negative_local_confirmation() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    let device = tokio::spawn(async move {
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::IndividualAddressRead);

        // Broadcast discovery responses are independent of the request's
        // local confirmation. The response may consequently arrive after a
        // negative confirmation from the interface.
        mock.reject(&request);

        let response =
            frames::build_broadcast_frame(device_ia(), ApciCode::IndividualAddressResponse, APCI_ONLY_MSG_LEN, |_| {});
        mock.indicate(&response);

        // Keep the connector alive until the client's collection window has
        // elapsed; a real bus access remains open between telegrams too.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let found = bus
        .network_management()
        .read_individual_addresses(AddressTarget::ProgrammingMode, Duration::from_secs(1))
        .await
        .expect("scan survives negative local confirmation");

    assert_eq!(found, vec![device_ia()]);
    device.await.expect("mock device runs to completion");
}

/// The addresses a programming-mode scan reports when `answers` arrive.
async fn scanned_addresses(answers: Vec<Vec<u8>>) -> Vec<IndividualAddress> {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    let devices = tokio::spawn(async move {
        let request = mock.recv().await;
        mock.confirm(&request);

        for answer in &answers {
            mock.indicate(answer);
        }

        // The connector stays open until the collection window has elapsed.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let found = bus
        .network_management()
        .read_individual_addresses(AddressTarget::ProgrammingMode, Duration::from_secs(1))
        .await
        .expect("the scan completes");
    devices.await.expect("mock devices run to completion");

    found
}

#[tokio::test(start_paused = true)]
async fn a_scan_leaves_out_link_layer_repetitions_only() {
    let answer = |address| {
        frames::build_broadcast_frame(address, ApciCode::IndividualAddressResponse, APCI_ONLY_MSG_LEN, |_| {})
    };
    let repeated = |address| {
        let mut frame = answer(address);
        frame[offsets::MSG_CONTROL] &= !0x20;
        frame
    };
    let other = IndividualAddress::new(1, 1, 43);

    // The repetitions of one answer are not further devices.
    let found = scanned_addresses(vec![answer(device_ia()), repeated(device_ia()), repeated(device_ia())]).await;
    assert_eq!(found, [device_ia()]);

    // A repetition whose original was lost still reports its device.
    let found = scanned_addresses(vec![answer(device_ia()), repeated(other)]).await;
    assert_eq!(found, [device_ia(), other]);

    // Two answers of their own are two devices with the same address.
    let found = scanned_addresses(vec![answer(device_ia()), answer(device_ia())]).await;
    assert_eq!(found, [device_ia(), device_ia()]);
}

#[tokio::test(start_paused = true)]
async fn successful_secure_sync_selects_fdsk_without_probing_dd0() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        accept_secure_connect(&mut mock, 100, 50).await;

        // S-A_Sync has already authenticated the FDSK. The descriptor has an
        // independent access policy, so credential selection must not issue a
        // DD0 read which a factory device may mask with FFFFh.
        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));
    });
    let keys = ManagementKeys::for_serial(SERIAL).with_fdsk(&FDSK);

    let (connection, access) =
        bus.connect_management(device_ia(), keys, false).await.expect("verified FDSK opens management access");
    assert_eq!(access, ManagementCredential::Fdsk);
    connection.close().await.expect("management connection closes");
    device.await.expect("mock device runs to completion");
}

#[tokio::test(start_paused = true)]
async fn an_immediately_repeated_connection_reuses_the_recent_sync() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        let mut channel = accept_secure_connect(&mut mock, 100, 50).await;

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
        mock.confirm(&connect);

        // A sync proven moments ago can be reused by the programming pass
        // following preflight. The cache is deliberately much shorter than
        // the lifetime of the persisted sequence floors.
        let request = mock.recv().await;
        assert!(SyncReqRef::parse(&request).is_err(), "a freshly synchronized FDSK is tried directly");
        let (plain, _) = channel.unwrap(&request).expect("the direct FDSK request verifies");
        assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);
        bus_ack(&mock, 0);

        let mut response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::PropertyValueResponse,
            PropertyValueResponse::msg_len(6),
            |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &SERIAL),
        );
        frames::set_connected_seq(&mut response, 0);
        let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &response);
        mock.indicate(&wrapped);
        mock
    });

    let first = bus.connect_device(device_ia()).await.expect("initial FDSK sync succeeds");
    assert!(first.is_secure_management());
    first.close().await.expect("first connection closes");
    let mut second = bus.connect_device(device_ia()).await.expect("recent FDSK state opens directly");
    assert!(second.is_secure_management(), "reusing a sync must retain the secure-channel identity");
    let value = second
        .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
        .await
        .expect("direct FDSK request succeeds");
    assert_eq!(value, SERIAL);
    drop(device.await.expect("mock device runs to completion"));
}

/// Verify that a connected tool-key trial uses point-to-point synchronization. The
/// next connection using the stored FDSK must still synchronize by serial-number
/// broadcast.
#[tokio::test(start_paused = true)]
async fn a_connection_under_its_own_credential_leaves_the_keyring_entry() {
    use zweidraehte_client::bus::driver::LinkCredential;

    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        accept_secure_connect_with_key(&mut mock, TOOL_KEY, 100, 50, false).await;

        let disconnect = mock.recv().await;

        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        accept_secure_connect_with_key(&mut mock, FDSK, 200, 150, true).await;
    });

    let own = LinkCredential::Entry(Box::new(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL)));
    let first = bus.connect_device_under(device_ia(), own, false).await.expect("the tool key synchronises");
    assert!(first.is_secure_management());

    first.close().await.expect("first connection closes");

    let second = bus.connect_device(device_ia()).await.expect("the keyring's FDSK entry synchronises");
    assert!(second.is_secure_management());

    device.await.expect("mock device runs to completion");
}

/// The keyring secures the device, yet a caller that knows it to be
/// switched off reaches it plainly without removing the entry.
#[tokio::test(start_paused = true)]
async fn a_plain_connection_leaves_the_keyring_entry() {
    use zweidraehte_client::bus::driver::LinkCredential;

    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));

        mock.confirm(&connect);

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        accept_secure_connect(&mut mock, 100, 50).await;
    });

    let plain = bus.connect_device_under(device_ia(), LinkCredential::Plain, false).await.expect("plain connect");
    assert!(!plain.is_secure_management());

    plain.close().await.expect("plain connection closes");

    let secured = bus.connect_device(device_ia()).await.expect("the keyring's FDSK entry synchronises");
    assert!(secured.is_secure_management());

    device.await.expect("mock device runs to completion");
}

/// Verify that a connectionless FDSK trial leaves the registered tool key intact.
/// The next connection using the keyring must synchronize point-to-point with that
/// tool key.
#[tokio::test(start_paused = true)]
async fn a_management_candidate_leaves_the_keyring_entry() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));

    let device = tokio::spawn(async move {
        accept_secure_connect_with_key(&mut mock, FDSK, 100, 50, true).await;

        let disconnect = mock.recv().await;

        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        accept_secure_connect_with_key(&mut mock, TOOL_KEY, 200, 150, false).await;
    });

    let keys = ManagementKeys::for_serial(SERIAL).with_fdsk(&FDSK);
    let (first, access) = bus.connect_management(device_ia(), keys, false).await.expect("the FDSK synchronises");

    assert_eq!(access, ManagementCredential::Fdsk);

    first.close().await.expect("first connection closes");

    let second = bus.connect_device(device_ia()).await.expect("the keyring's tool key synchronises");
    assert!(second.is_secure_management());

    device.await.expect("mock device runs to completion");
}

/// Plaintext management access reaches the device without security and
/// keeps the keyring's entry for it: the next keyring connection
/// synchronises.
#[tokio::test(start_paused = true)]
async fn plaintext_management_access_leaves_the_keyring_entry() {
    use zweidraehte_proto::messages::apdu::device::DeviceDescriptorResponse;

    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));

        mock.confirm(&connect);

        // Plaintext access is accepted on a readable descriptor: mask 07B0.
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::DeviceDescriptorRead);

        answer_connected(
            &mut mock,
            0,
            ApciCode::DeviceDescriptorResponse,
            DeviceDescriptorResponse::TYPE0_MSG_LEN,
            |buf| {
                buf[offsets::MSG_APCI + 1] &= 0xC0;
                buf[offsets::MSG_APCI + 2..offsets::MSG_APCI + 4].copy_from_slice(&[0x07, 0xB0]);
            },
        )
        .await;

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        accept_secure_connect(&mut mock, 100, 50).await;
    });

    let (plain, access) =
        bus.connect_management(device_ia(), ManagementKeys::plaintext(), true).await.expect("plaintext access opens");

    assert_eq!(access, ManagementCredential::Plaintext);

    plain.close().await.expect("plain connection closes");

    let secured = bus.connect_device(device_ia()).await.expect("the keyring's FDSK entry synchronises");
    assert!(secured.is_secure_management());

    device.await.expect("mock device runs to completion");
}

/// Verify that serial-number synchronization authenticates the address write with
/// the FDSK. The existing tool-key entry stays at its original address.
#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_secured_serial_number_write_leaves_the_keyring() {
    use zweidraehte_client::bus::network_configuration::BusNetworkConfiguration;
    use zweidraehte_download::access::NetworkConfiguration;
    use zweidraehte_download::path::BroadcastForm;

    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));

    let assigned = IndividualAddress::new(1, 1, 43);

    let device = tokio::spawn(async move {
        answer_secure_sync(&mut mock, FDSK, 100, 50, true).await;

        let write = mock.recv().await;
        let message = KnxMessageBuffer::from_buffer(write.as_slice());
        assert_eq!(message.get_dest_addr(), DestinationAddress::Broadcast);
        assert_eq!(message.get_apci_code(), ApciCode::SecureService, "the address write is secured");

        mock.confirm(&write);

        accept_secure_connect_with_key(&mut mock, TOOL_KEY, 200, 150, false).await;

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        // Nothing secures the new address.
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));

        mock.confirm(&connect);
    });

    let mut network = BusNetworkConfiguration::new(&bus);
    network
        .synchronize_by_serial(SERIAL, device_ia(), FDSK, true, BroadcastForm::System)
        .await
        .expect("the FDSK synchronises by serial number");
    network.write_address_by_serial(SERIAL, assigned, Some(FDSK)).await.expect("the secured write is sent");

    let previous = bus.connect_device(device_ia()).await.expect("the keyring's tool key synchronises");
    assert!(previous.is_secure_management());

    previous.close().await.expect("connection closes");

    let moved = bus.connect_device(assigned).await.expect("plain connect");
    assert!(!moved.is_secure_management());

    device.await.expect("mock device runs to completion");
}

#[tokio::test(start_paused = true)]
async fn an_expired_sync_is_not_reused() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        accept_secure_connect(&mut mock, 100, 50).await;

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        accept_secure_connect(&mut mock, 200, 150).await;
    });

    let first = bus.connect_device(device_ia()).await.expect("initial FDSK sync succeeds");
    first.close().await.expect("first connection closes");

    tokio::time::advance(Duration::from_secs(2)).await;

    bus.connect_device(device_ia()).await.expect("expired state triggers another sync");
    device.await.expect("mock device runs to completion");
}

#[tokio::test(start_paused = true)]
async fn secure_connect_and_property_read_roundtrip() {
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        let mut dev_channel = accept_secure_connect(&mut mock, 100, 50).await;

        // The wrapped property read arrives; unwrap it device-side.
        let request = mock.recv().await;
        let (plain, _) = dev_channel.unwrap(&request).expect("client frame verifies");
        let msg = KnxMessageBuffer::from_buffer(plain.as_slice());
        assert_eq!(msg.get_apci_code(), ApciCode::PropertyValueRead);
        assert_eq!(msg.get_tpci(), Some(Tpci::DataConnected(0)));
        bus_ack(&mock, 0);

        // Wrapped response: serial number property, 6 bytes.
        let mut response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::PropertyValueResponse,
            PropertyValueResponse::msg_len(6),
            |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &SERIAL),
        );
        frames::set_connected_seq(&mut response, 0);
        let (wrapped, _) = dev_channel.wrap(u16::from_be_bytes(device_ia().0), &response);
        mock.indicate(&wrapped);

        mock
    });

    let mut dev = bus.connect_device(device_ia()).await.expect("secure connect succeeds");
    let value = dev
        .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
        .await
        .expect("wrapped property read succeeds");
    assert_eq!(value, SERIAL);

    device.await.expect("mock device runs to completion");

    // The device used seq 100 → we now require 101; our first frame
    // consumed the advertised tool seq 50 → next is 51.
    assert_eq!(store.load_device_seq(&SERIAL), 101);
    assert!(store.load_client_seq() > 200_000_000_000);
}

#[tokio::test(start_paused = true)]
async fn connectionless_plaintext_cannot_complete_secure_reads() {
    for destination in [
        DestinationAddress::Individual(client_ia()),
        DestinationAddress::Broadcast,
        DestinationAddress::SystemBroadcast,
    ] {
        let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));
        let device = tokio::spawn(async move {
            let mut channel = accept_secure_connect(&mut mock, 100, 50).await;
            let request = mock.recv().await;
            channel.unwrap(&request).expect("request authenticates");
            bus_ack(&mock, 0);

            let mut forged = frames::build_individual_frame(
                device_ia(),
                client_ia(),
                Tpci::DataIndividual,
                ApciCode::PropertyValueResponse,
                PropertyValueResponse::msg_len(1),
                |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &[0xAA]),
            );
            KnxMessageBuffer::from_buffer(forged.as_mut_slice()).set_dest_addr(destination);
            mock.indicate(&forged);

            let response = frames::build_individual_frame(
                device_ia(),
                client_ia(),
                Tpci::DataConnected(0),
                ApciCode::PropertyValueResponse,
                PropertyValueResponse::msg_len(1),
                |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &[0xBB]),
            );
            let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &response);
            mock.indicate(&wrapped);
            mock
        });

        let mut connection = bus.connect_device(device_ia()).await.expect("secure connection opens");
        assert_eq!(
            connection
                .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
                .await
                .expect("authenticated response"),
            [0xBB]
        );
        assert_eq!(store.load_device_seq(&SERIAL), 101);
        drop(device.await.expect("mock completes"));
    }
}

#[tokio::test(start_paused = true)]
async fn negative_confirmation_terminates_exchange_before_reuse() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);
        let request = mock.recv().await;
        mock.reject(&request);
        // A delayed ACK belongs to the failed transmission, never the next
        // API call. The failed conversation must close before admitting it.
        bus_ack(&mock, 0);
        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));
        mock
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("connection opens");
    assert!(matches!(
        connection.memory_write(MemorySpace::Standard, 0x100, &[1], WriteCheck::Acknowledged).await,
        Err(Error::NegativeConfirmation)
    ));
    assert!(matches!(
        connection.memory_write(MemorySpace::Standard, 0x101, &[2], WriteCheck::Acknowledged).await,
        Err(Error::TransportClosed)
    ));
    let mut mock = device.await.expect("mock completes");
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::task::yield_now().await;
    assert!(mock.from_client.try_recv().is_err(), "terminal failure leaves no retransmission timer");
    connection.close().await.expect("close after failure is harmless");

    let (opened, ()) = tokio::join!(bus.connect_device(device_ia()), async {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
        mock.confirm(&connect);
    });
    opened.expect("a new conversation can open");
}

/// A BCU 1 restarts on A_Restart before it sends the T_ACK. The restart is
/// done then: it is sent once, the missing acknowledgement ends it without
/// repetition or failure, and the client sends the T_Disconnect the device
/// no longer can (03/05/02 §3.7.3).
#[tokio::test(start_paused = true)]
async fn an_unacknowledged_restart_is_done_and_closes_the_connection() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);
        let restart = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(restart.as_slice()).get_apci_code(), ApciCode::Restart);

        mock.confirm(&restart);
        let disconnect = mock.recv().await;
        assert_eq!(
            KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(),
            Some(Tpci::Disconnect),
            "the restart is not repeated; the connection is closed instead"
        );

        mock.confirm(&disconnect);

        mock
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("connection opens");
    connection.restart().await.expect("a restart without T_ACK is done");

    let mut mock = device.await.expect("mock completes");

    connection.close().await.expect("closing the closed connection is harmless");
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::task::yield_now().await;

    assert!(mock.from_client.try_recv().is_err(), "nothing follows the T_Disconnect");
}

/// A device that acknowledges the restart before it restarts completes it
/// on the T_ACK, as any other request.
#[tokio::test(start_paused = true)]
async fn an_acknowledged_restart_completes_on_its_ack() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);
        let restart = mock.recv().await;
        mock.confirm(&restart);
        bus_ack(&mock, 0);

        mock
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("connection opens");
    tokio::time::timeout(Duration::from_secs(1), connection.restart())
        .await
        .expect("the T_ACK completes the restart at once")
        .expect("an acknowledged restart is done");

    let mut mock = device.await.expect("mock completes");

    connection.close().await.expect("the connection closes");

    let disconnect = mock.recv().await;

    assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));
}

#[tokio::test(start_paused = true)]
async fn sequence_store_failure_reports_its_cause_without_transmitting() {
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));
    let (connection, _) = tokio::join!(bus.connect_device(device_ia()), accept_secure_connect(&mut mock, 100, 50));
    let mut connection = connection.expect("secure connection opens");
    store.1.store(true, Ordering::Relaxed);

    for _ in 0..2 {
        let error = connection
            .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
            .await
            .expect_err("reservation fails");
        assert!(matches!(&error, Error::Io(error) if error.to_string() == "sequence journal unavailable"));
        assert!(mock.from_client.try_recv().is_err(), "failed reservation sends no data");
    }
}

#[tokio::test(start_paused = true)]
async fn secure_retransmission_reuses_bytes_and_reserved_sequence() {
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));
    let observed = store.clone();
    let device = tokio::spawn(async move {
        accept_secure_connect(&mut mock, 100, 50).await;
        let request = mock.recv().await;
        let next = observed.load_client_seq();
        let retransmission = mock.recv().await;
        assert_eq!(request, retransmission);
        assert_eq!(observed.load_client_seq(), next);
        bus_ack(&mock, 0);
        mock
    });
    let mut connection = bus.connect_device(device_ia()).await.expect("secure connection opens");
    connection
        .memory_write(MemorySpace::Standard, 0x100, &[1], WriteCheck::Acknowledged)
        .await
        .expect("retransmission is acknowledged");
    drop(device.await.expect("mock completes"));
}

#[tokio::test(start_paused = true)]
async fn response_before_ack_keeps_exchange_owned_until_transport_completes() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);
        mock.recv().await;
        let response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::PropertyValueResponse,
            PropertyValueResponse::msg_len(1),
            |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &[0xBB]),
        );
        mock.indicate(&response);
        let ack = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(ack.as_slice()).get_tpci(), Some(Tpci::Ack(0)));
        tokio::time::sleep(Duration::from_millis(1)).await;
        bus_ack(&mock, 0);
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_tpci(), Some(Tpci::DataConnected(1)));
        bus_ack(&mock, 1);
        mock
    });
    let mut connection = bus.connect_device(device_ia()).await.expect("connection opens");
    assert_eq!(
        connection
            .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
            .await
            .expect("response completes after ACK"),
        [0xBB]
    );
    connection
        .memory_write(MemorySpace::Standard, 0x100, &[1], WriteCheck::Acknowledged)
        .await
        .expect("next exchange owns its transmission");
    drop(device.await.expect("mock completes"));
}

#[tokio::test(start_paused = true)]
async fn foreign_negative_confirmation_cannot_fail_our_exchange() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);
        let request = mock.recv().await;
        let mut foreign = request.clone();
        KnxMessageBuffer::from_buffer(foreign.as_mut_slice())
            .set_dest_addr(DestinationAddress::Individual(IndividualAddress::new(1, 1, 99)));
        mock.reject(&foreign);
        bus_ack(&mock, 0);
        mock
    });
    let mut connection = bus.connect_device(device_ia()).await.expect("connection opens");
    connection
        .memory_write(MemorySpace::Standard, 0x100, &[1], WriteCheck::Acknowledged)
        .await
        .expect("own ACK completes the write");
    drop(device.await.expect("mock completes"));
}

#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_device_known_not_to_acknowledge_its_frames_is_connected_and_written_all_the_same() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    // A connect the interface confirms negatively fails, as for any device.
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.reject(&connect);

        mock
    });

    assert!(matches!(bus.connect_device(device_ia()).await, Err(Error::TransportConnectFailed(_))));

    let mut mock = device.await.expect("mock completes");

    // Told that this device acts on frames it does not acknowledge, the
    // bus takes its connection's frames as sent. Whether the device got
    // them shows as ever, by its own acknowledgement on the connection.
    bus.accept_unacknowledged(device_ia()).await;

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;

        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));

        mock.reject(&connect);
        let request = mock.recv().await;
        mock.reject(&request);
        bus_ack(&mock, 0);

        mock
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("the connection opens");
    connection
        .memory_write(MemorySpace::Standard, 0x100, &[1], WriteCheck::Acknowledged)
        .await
        .expect("the device's own acknowledgement completes the write");
    drop(device.await.expect("mock completes"));
}

#[tokio::test(start_paused = true)]
async fn tool_key_write_uses_old_key_for_request_and_new_key_for_response_and_reconnect() {
    const NEW_KEY: [u8; 16] = [0x5A; 16];
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        let mut old_channel = accept_secure_connect(&mut mock, 100, 50).await;

        let request = mock.recv().await;
        let (plain, next_tool_seq) = old_channel.unwrap(&request).expect("tool-key write uses the FDSK");
        let request_header = PropertyExtValueHeader::parse(&plain).expect("extended write header");
        assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_apci_code(), ApciCode::PropertyExtValueWriteCon);
        assert_eq!(
            (request_header.object_type, request_header.object_instance, request_header.prop_id),
            (u16::from(InterfaceObjectType::Security), 1, zweidraehte_proto::pid::security::TOOL_KEY)
        );
        assert_eq!(request_header.data(&plain), NEW_KEY);
        bus_ack(&mock, 0);

        // The request changed the device's key. Preserve the two synced
        // counters while replacing only the cipher key, then answer under it.
        let mut new_channel = PeerChannel::new(NEW_KEY, old_channel.next, next_tool_seq);
        let mut response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::PropertyExtValueWriteConRes,
            PropertyExtValueWriteConRes::MSG_LEN,
            |buf| {
                PropertyExtValueWriteConRes::write_success(
                    buf,
                    u16::from(InterfaceObjectType::Security),
                    1,
                    zweidraehte_proto::pid::security::TOOL_KEY,
                    1,
                    1,
                    PropertyReturnCode::Success,
                )
            },
        );
        // Matching plaintext cannot acknowledge key rotation, including a
        // forged failure which would otherwise defeat the genuine success.
        let mut forged = response.clone();
        KnxMessageBuffer::from_buffer(forged.as_mut_slice()).set_tpci(Tpci::DataIndividual);
        PropertyExtValueWriteConRes::write_error(
            &mut forged,
            u16::from(InterfaceObjectType::Security),
            1,
            zweidraehte_proto::pid::security::TOOL_KEY,
            1,
            PropertyReturnCode::AccessDenied,
        );
        mock.indicate(&forged);

        frames::set_connected_seq(&mut response, 0);
        let (wrapped, _) = new_channel.wrap(u16::from_be_bytes(device_ia().0), &response);
        mock.indicate(&wrapped);

        // Closing and reconnecting proves the bus task committed NEW_KEY to
        // its keyring rather than changing only the live channel. Both
        // authenticated floors are preserved, but the credential changed.
        // The next connection therefore synchronizes under NEW_KEY before it
        // becomes available to callers.
        let response_ack = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(response_ack.as_slice()).get_tpci(), Some(Tpci::Ack(0)));
        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
        mock.confirm(&connect);

        let mut new_channel = answer_secure_sync(&mut mock, NEW_KEY, 200, 300, false).await;

        let request = mock.recv().await;
        let (plain, _) = new_channel.unwrap(&request).expect("persisted client counter verifies");
        assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);
        assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_tpci(), Some(Tpci::DataConnected(1)));
        bus_ack(&mock, 1);

        let mut response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::PropertyValueResponse,
            PropertyValueResponse::msg_len(6),
            |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &SERIAL),
        );
        frames::set_connected_seq(&mut response, 1);
        let (wrapped, _) = new_channel.wrap(u16::from_be_bytes(device_ia().0), &response);
        mock.indicate(&wrapped);
        let response_ack = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(response_ack.as_slice()).get_tpci(), Some(Tpci::Ack(1)));
        mock
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("FDSK connect succeeds");
    connection.write_tool_key(NEW_KEY).await.expect("new-key confirmation authenticates");
    connection.close().await.expect("first connection closes");
    let mut connection = bus.connect_device(device_ia()).await.expect("reconnect synchronizes with the committed key");
    let value = connection
        .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
        .await
        .expect("new-key management request succeeds");
    assert_eq!(value, SERIAL);

    drop(device.await.expect("mock device runs to completion"));
}

#[tokio::test(start_paused = true)]
async fn mismatched_authenticated_rotation_response_does_not_commit_tool_key() {
    const NEW_KEY: [u8; 16] = [0x5A; 16];
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));
    let device = tokio::spawn(async move {
        let mut old = accept_secure_connect(&mut mock, 100, 50).await;
        let request = mock.recv().await;
        let (_, next_tool) = old.unwrap(&request).expect("old-key request");
        bus_ack(&mock, 0);

        let mut new = PeerChannel::new(NEW_KEY, old.next, next_tool);
        let response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::PropertyExtValueWriteConRes,
            PropertyExtValueWriteConRes::MSG_LEN,
            |buf| {
                // Authentication cannot make another property's confirmation
                // evidence that the Tool Key operation succeeded.
                PropertyExtValueWriteConRes::write_success(
                    buf,
                    u16::from(InterfaceObjectType::Security),
                    1,
                    zweidraehte_proto::pid::security::TOOL_KEY + 1,
                    1,
                    1,
                    PropertyReturnCode::Success,
                )
            },
        );
        let (wrapped, _) = new.wrap(u16::from_be_bytes(device_ia().0), &response);
        mock.indicate(&wrapped);
        assert_eq!(KnxMessageBuffer::from_buffer(mock.recv().await).get_tpci(), Some(Tpci::Ack(0)));
        assert_eq!(KnxMessageBuffer::from_buffer(mock.recv().await).get_tpci(), Some(Tpci::Disconnect));
        accept_secure_connect(&mut mock, 200, 100).await;
        mock
    });
    let mut connection = bus.connect_device(device_ia()).await.expect("initial FDSK connection");
    assert!(matches!(connection.write_tool_key(NEW_KEY).await, Err(Error::UnexpectedResponse)));
    connection.close().await.expect("close rejected rotation");
    let _connection = bus.connect_device_synchronized(device_ia()).await.expect("reconnect retains uncommitted FDSK");
    drop(device.await.expect("mock device completes"));
}

#[tokio::test(start_paused = true)]
async fn persisted_counters_do_not_suppress_eager_sync() {
    const TOOL_KEY: [u8; 16] = [0x4B; 16];
    const DEVICE_EXPECTS_CLIENT: u64 = 1_000_000_000_000;
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));
    let mut seed = store.clone();
    seed.save_client_seq(20).expect("client floor seeds");
    seed.save_device_seq(&SERIAL, 100).expect("device floor seeds");

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
        mock.confirm(&connect);

        // Persisted floors prevent number reuse, but the client still asks the
        // live device to establish current state before exposing the session.
        let mut channel = answer_secure_sync(&mut mock, TOOL_KEY, 100, DEVICE_EXPECTS_CLIENT, false).await;

        let request = mock.recv().await;
        let (plain, _) = channel.unwrap(&request).expect("request uses the synchronized client floor");
        assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);
        assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_tpci(), Some(Tpci::DataConnected(1)));
        bus_ack(&mock, 1);

        let mut response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::PropertyValueResponse,
            PropertyValueResponse::msg_len(6),
            |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &SERIAL),
        );
        frames::set_connected_seq(&mut response, 1);
        let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &response);
        mock.indicate(&wrapped);
        mock
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("known-state connection synchronizes eagerly");
    let value = connection
        .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
        .await
        .expect("property read succeeds without replay");
    assert_eq!(value, SERIAL);
    drop(device.await.expect("mock device runs to completion"));
    assert!(store.load_client_seq() > DEVICE_EXPECTS_CLIENT);
}

#[tokio::test(start_paused = true)]
async fn explicit_synchronized_connect_ignores_usable_persisted_state() {
    const TOOL_KEY: [u8; 16] = [0x4D; 16];
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));
    let mut seed = store.clone();
    seed.save_client_seq(20).expect("client floor seeds");
    seed.save_device_seq(&SERIAL, 500).expect("device floor seeds");

    let device = tokio::spawn(async move {
        accept_secure_connect_with_key(&mut mock, TOOL_KEY, 600, 20, false).await;
        mock
    });

    let connection = bus.connect_device_synchronized(device_ia()).await.expect("explicit sync succeeds");

    assert_eq!(connection.last_security_sync_remote_sequence(), Some(600));
    assert_eq!(store.load_device_seq(&SERIAL), 600);

    drop(device.await.expect("mock device runs to completion"));
}

/// A device whose sending number fell behind is named as such at once. Once
/// the lower number is accepted it is talked to, also over a connection that
/// reuses the synchronisation, and the stored number never falls.
#[tokio::test(start_paused = true)]
async fn a_device_behind_its_sequence_number_is_used_only_once_that_is_accepted() {
    const TOOL_KEY: [u8; 16] = [0x4E; 16];
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));
    let mut seed = store.clone();
    seed.save_client_seq(20).expect("client floor seeds");
    seed.save_device_seq(&SERIAL, 500).expect("device floor seeds");

    let device = tokio::spawn(async move {
        // Refused: the client closes the connection again.
        let _ = accept_secure_connect_with_key(&mut mock, TOOL_KEY, 100, 20, false).await;
        expect_disconnect(&mut mock).await;

        // Accepted: the device answers with the numbers it announced.
        let mut channel = accept_secure_connect_with_key(&mut mock, TOOL_KEY, 100, 20, false).await;
        answer_serial_number(&mut mock, &mut channel, 1).await;
        expect_disconnect(&mut mock).await;

        // Connected again at once, without another synchronisation.
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
        mock.confirm(&connect);
        answer_serial_number(&mut mock, &mut channel, 0).await;

        mock
    });

    let Err(error) = bus.connect_device(device_ia()).await else { panic!("the number is behind") };
    let Error::SecuritySequenceBehind { serial, reported, expected } = error else { panic!("got {error:?}") };
    assert_eq!((serial, reported, expected), (SERIAL, 100, 500));

    bus.accept_device_sequence(serial, reported).await.expect("the bus runs");

    let serial_number = PropertyAddress::indexed(0, 11).expect("PID fits one octet");

    for _ in 0..2 {
        let mut connection = bus.connect_device(device_ia()).await.expect("the lower number is accepted");
        assert_eq!(connection.property_read(serial_number, 1, 1).await.expect("the answer is no replay"), SERIAL);

        connection.close().await.expect("the connection closes");
        assert_eq!(store.load_device_seq(&SERIAL), 500, "the stored number stays the highest one seen");
    }

    drop(device.await.expect("mock device runs to completion"));
}

/// The next frame the client sends closes the connection.
async fn expect_disconnect(mock: &mut MockBus) {
    let disconnect = mock.recv().await;
    assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

    mock.confirm(&disconnect);
}

/// Answer a secured read of the serial number, as numbered transport frame
/// `sequence` of the device. The client's own frame has the same number, as
/// a synchronisation takes one in each direction.
async fn answer_serial_number(mock: &mut MockBus, channel: &mut PeerChannel, sequence: u8) {
    let request = mock.recv().await;
    let (plain, _) = channel.unwrap(&request).expect("the request verifies");
    assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);
    bus_ack(mock, sequence);

    let mut response = frames::build_individual_frame(
        device_ia(),
        client_ia(),
        Tpci::DataConnected(0),
        ApciCode::PropertyValueResponse,
        PropertyValueResponse::msg_len(6),
        |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &SERIAL),
    );
    frames::set_connected_seq(&mut response, sequence);

    let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &response);
    mock.indicate(&wrapped);

    // The client acknowledges the answer.
    let ack = mock.recv().await;
    assert_eq!(KnxMessageBuffer::from_buffer(ack.as_slice()).get_tpci(), Some(Tpci::Ack(sequence)));
}

#[tokio::test(start_paused = true)]
async fn credential_fallback_synchronizes_tool_key_then_fdsk() {
    const STALE_TOOL_KEY: [u8; 16] = [0x6C; 16];
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_tool_key(STALE_TOOL_KEY, SERIAL));
    let mut seed = store.clone();
    seed.save_client_seq(20).expect("client floor seeds");
    seed.save_device_seq(&SERIAL, 100).expect("device floor seeds");

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);

        for _ in 0..2 {
            let sync = mock.recv().await;
            let request = SyncReqRef::parse(&sync).expect("Tool-Key access starts with S-A_Sync");
            assert_eq!(request.knx_serial_number(), SERIAL);
            assert!(!SecurityControlField::parse(request.scf_byte()).expect("valid SCF").system_broadcast);
            let Some(Tpci::DataConnected(seq)) = KnxMessageBuffer::from_buffer(sync.as_slice()).get_tpci() else {
                panic!("Tool-Key recovery sync must use the open TL connection")
            };
            bus_ack(&mock, seq);
        }
        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        let _channel = accept_secure_connect_with_key(&mut mock, FDSK, 200, 300, true).await;
        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));
        // Keep the channel and connector alive until the caller has observed
        // successful FDSK selection and closed the connection.
        mock
    });

    let keys = ManagementKeys::for_serial(SERIAL).with_tool_key(&STALE_TOOL_KEY).with_fdsk(&FDSK);
    let (connection, access) =
        bus.connect_management(device_ia(), keys, false).await.expect("FDSK fallback opens management access");
    assert_eq!(access, ManagementCredential::Fdsk);
    connection.close().await.expect("FDSK connection closes");
    drop(device.await.expect("mock device runs to completion"));
}

#[tokio::test(start_paused = true)]
async fn interrupted_tool_key_rotation_is_retryable_with_the_persisted_key() {
    const NEW_KEY: [u8; 16] = [0x6A; 16];
    let (first_bus, mut first_mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let first_device = tokio::spawn(async move {
        let mut old_channel = accept_secure_connect(&mut first_mock, 100, 50).await;
        let request = first_mock.recv().await;
        let (plain, _) = old_channel.unwrap(&request).expect("tool-key write uses the FDSK");
        let header = PropertyExtValueHeader::parse(&plain).expect("extended write header");
        assert_eq!(header.data(&plain), NEW_KEY);
        bus_ack(&first_mock, 0);

        // The device has committed NEW_KEY, but its confirmation is lost.
        // The client eventually tears down the inconclusive connection.
        let disconnect = first_mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));
    });

    let mut connection = first_bus.connect_device(device_ia()).await.expect("FDSK connect succeeds");
    let error = connection.write_tool_key(NEW_KEY).await.expect_err("lost confirmation times out");
    assert!(matches!(error, Error::Timeout), "got {error:?}");
    first_device.await.expect("first device run completes");
    drop(first_bus);

    // A commissioning frontend persisted NEW_KEY before the first bus write.
    // Its next invocation therefore tries that key first and can recover even
    // though the previous client never observed the rotation response.
    let (retry_bus, mut retry_mock, _) = secure_bus(SecurityEntry::secure_with_tool_key(NEW_KEY, SERIAL));
    let retry_device = tokio::spawn(async move {
        accept_secure_connect_with_key(&mut retry_mock, NEW_KEY, 101, 51, false).await;
    });
    retry_bus.connect_device(device_ia()).await.expect("retry syncs under the persisted tool key");
    retry_device.await.expect("retry device run completes");
}

fn bus_ack(mock: &MockBus, seq: u8) {
    let ack = frames::build_transport_frame(device_ia(), client_ia(), Tpci::Ack(seq));
    mock.indicate(&ack);
}

#[tokio::test(start_paused = true)]
async fn plain_device_skips_handshake() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
        mock.confirm(&connect);
    });

    bus.connect_device(device_ia()).await.expect("plain connect succeeds without sync");
    device.await.expect("mock device runs to completion");
}

/// The properties of an object are found by their index, as nothing else is
/// known of them. The device names the property in its answer.
#[tokio::test(start_paused = true)]
async fn a_property_is_described_by_its_index() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);

        // Of two properties, the second one is the last: PID 11, PDT_GENERIC_06.
        for (sequence, description) in [[11, 1, 0x16, 0, 1, 0x30], [0, 2, 0, 0, 0, 0]].into_iter().enumerate() {
            let sequence = sequence as u8;
            // Our acknowledgement to the answer before may come first.
            let request = loop {
                let frame = mock.recv().await;
                if KnxMessageBuffer::from_buffer(frame.as_slice()).get_apci_code() == ApciCode::PropertyDescriptionRead
                {
                    break frame;
                }
            };
            assert_eq!(request[offsets::MSG_APCI + 2..], [0, 0, sequence + 1], "no property ID, but an index");
            mock.confirm(&request);
            bus_ack(&mock, sequence);

            let mut response = frames::build_individual_frame(
                device_ia(),
                client_ia(),
                Tpci::DataConnected(0),
                ApciCode::PropertyDescriptionResponse,
                offsets::MSG_APCI + 9,
                |buf| buf[offsets::MSG_APCI + 3..].copy_from_slice(&description),
            );
            frames::set_connected_seq(&mut response, sequence);
            mock.indicate(&response);
        }

        mock
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("the device takes the connection");
    let found = connection.property_description_at(0, 1).await.expect("it is there");
    assert_eq!((found.prop_id, found.pdt, found.max_elements, found.read_access), (11, 22, 1, 3));
    let behind = connection.property_description_at(0, 2).await.expect("the device answers");
    assert!(behind.is_absent());

    device.await.expect("mock device runs to completion");
}

/// Verify that the interrupted request receives the connector error and that a later
/// bus close reports the recorded failure.
#[tokio::test]
async fn a_bus_that_stopped_on_a_connector_failure_says_so_when_it_is_closed() {
    // The connector fails under a request in flight.
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        mock.recv().await;

        // The interface goes away before it confirms the frame.
        drop(mock);
    });

    assert!(matches!(bus.connect_device(device_ia()).await, Err(Error::Disconnected)));

    device.await.expect("mock device runs to completion");

    // A request made after the task stopped is told why as well, whatever
    // its answer could have said: a key for the keyring has no failure of
    // its own to report.
    let later = bus.connect_device(device_ia()).await;
    assert!(matches!(&later, Err(Error::Stopped(cause)) if cause.contains("disconnected")), "{:?}", later.err());

    let keyed = bus.set_group_key(GroupAddress::from_three_level(1, 0, 1), [0x11; 16]).await;
    assert!(matches!(&keyed, Err(Error::Stopped(cause)) if cause.contains("disconnected")), "{keyed:?}");

    let closed = bus.disconnect().await;
    assert!(matches!(&closed, Err(Error::Stopped(cause)) if cause.contains("disconnected")), "{closed:?}");

    // A request queued behind the interrupted one is told why the task
    // stopped as well, not merely that it is gone.
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        mock.recv().await;
        drop(mock);
    });
    let (interrupted, queued, keyed) = tokio::join!(
        bus.connect_device(device_ia()),
        bus.connect_device(device_ia()),
        bus.set_group_key(GroupAddress::from_three_level(1, 0, 1), [0x11; 16]),
    );
    device.await.expect("mock device runs to completion");

    assert!(matches!(interrupted, Err(Error::Disconnected)));
    assert!(matches!(&queued, Err(Error::Stopped(cause)) if cause.contains("disconnected")));
    assert!(matches!(&keyed, Err(Error::Stopped(cause)) if cause.contains("disconnected")), "{keyed:?}");

    // It fails while the bus is idle: no request is there to take the
    // failure, and closing the bus is the only place it shows.
    let (bus, mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    drop(mock);
    tokio::task::yield_now().await;

    assert!(matches!(bus.disconnect().await, Err(Error::Stopped(_))));

    // A bus that is closed while it works closes without a complaint.
    let (bus, _mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    bus.disconnect().await.expect("the bus closes");
}

#[tokio::test(start_paused = true)]
async fn stale_handles_cannot_use_or_close_a_replacement_connection() {
    for timeout in [false, true] {
        for replacement in [device_ia(), IndividualAddress::new(1, 1, 43)] {
            let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
            let (old, ()) = tokio::join!(bus.connect_device(device_ia()), async {
                let connect = mock.recv().await;
                mock.confirm(&connect);
            });
            let mut old = old.expect("original connection opens");

            if timeout {
                tokio::time::advance(Duration::from_secs(7)).await;

                let disconnect = mock.recv().await;

                assert_eq!(KnxMessageBuffer::from_buffer(disconnect).get_tpci(), Some(Tpci::Disconnect));
            } else {
                mock.indicate(&frames::build_transport_frame(device_ia(), client_ia(), Tpci::Disconnect));
                tokio::time::sleep(Duration::from_millis(1)).await;
            }

            let (current, ()) = tokio::join!(bus.connect_device(replacement), async {
                let connect = mock.recv().await;
                let message = KnxMessageBuffer::from_buffer(connect.as_slice());
                assert_eq!(message.get_dest_addr(), DestinationAddress::Individual(replacement));
                assert_eq!(message.get_tpci(), Some(Tpci::Connect));
                mock.confirm(&connect);
            });

            let current = current.expect("replacement connection opens");

            assert!(matches!(
                old.property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1).await,
                Err(Error::TransportClosed)
            ));
            assert!(matches!(
                old.property_write(PropertyAddress::indexed(0, 54).expect("PID fits one octet"), 1, 1, &[0]).await,
                Err(Error::TransportClosed)
            ));
            assert!(matches!(old.write_tool_key([0x55; 16]).await, Err(Error::TransportClosed)));
            assert!(matches!(old.close().await, Err(Error::TransportClosed)));
            assert!(matches!(mock.from_client.try_recv(), Err(mpsc::error::TryRecvError::Empty)));

            current.close().await.expect("replacement still owns its connection");

            let disconnect = mock.recv().await;
            assert_eq!(KnxMessageBuffer::from_buffer(disconnect).get_tpci(), Some(Tpci::Disconnect));

            bus.disconnect().await.expect("bus closes");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn stale_secure_handle_preserves_replacement_keys_and_counters() {
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));
    let (old, _) = tokio::join!(bus.connect_device(device_ia()), accept_secure_connect(&mut mock, 100, 50));
    let mut old = old.expect("original secure connection opens");
    mock.indicate(&frames::build_transport_frame(device_ia(), client_ia(), Tpci::Disconnect));
    tokio::time::sleep(Duration::from_millis(1)).await;

    let (current, mut channel) =
        tokio::join!(bus.connect_device_synchronized(device_ia()), accept_secure_connect(&mut mock, 200, 100));
    let mut current = current.expect("replacement secure connection opens");
    let counters = (store.load_client_seq(), store.load_device_seq(&SERIAL));

    assert!(matches!(
        old.property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1).await,
        Err(Error::TransportClosed)
    ));
    assert!(matches!(
        old.property_write(PropertyAddress::indexed(0, 54).expect("PID fits one octet"), 1, 1, &[0]).await,
        Err(Error::TransportClosed)
    ));
    assert!(matches!(old.write_tool_key([0x55; 16]).await, Err(Error::TransportClosed)));
    assert!(matches!(old.close().await, Err(Error::TransportClosed)));
    assert_eq!((store.load_client_seq(), store.load_device_seq(&SERIAL)), counters);
    assert!(matches!(mock.from_client.try_recv(), Err(mpsc::error::TryRecvError::Empty)));

    // A real encrypted roundtrip proves the old handle did not rotate the live
    // channel, in addition to the absence of outgoing stale requests above.
    let (value, ()) = tokio::join!(
        current.property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1),
        async {
            let request = mock.recv().await;
            let (plain, _) = channel.unwrap(&request).expect("replacement retains its key");
            assert_eq!(KnxMessageBuffer::from_buffer(plain).get_apci_code(), ApciCode::PropertyValueRead);
            bus_ack(&mock, 0);
            let response = frames::build_individual_frame(
                device_ia(),
                client_ia(),
                Tpci::DataConnected(0),
                ApciCode::PropertyValueResponse,
                PropertyValueResponse::msg_len(SERIAL.len()),
                |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &SERIAL),
            );
            let (response, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &response);
            mock.indicate(&response);
        }
    );
    assert_eq!(value.expect("replacement responds"), SERIAL);
}

#[tokio::test(start_paused = true)]
async fn memory_auto_verify_waits_for_the_write_generated_response() {
    const ADDRESS: u16 = 0x010D;
    const DATA: [u8; 1] = [0x00];

    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
        mock.confirm(&connect);

        let request = mock.recv().await;
        let message = KnxMessageBuffer::from_buffer(request.as_slice());
        let memory = MemoryAccess::parse_write(&request).expect("memory-write request parses");
        assert_eq!(message.get_apci_code(), ApciCode::MemoryWrite);
        assert_eq!(message.get_tpci(), Some(Tpci::DataConnected(0)));
        assert_eq!((memory.address, memory.data), (ADDRESS, DATA.as_slice()));
        bus_ack(&mock, 0);

        let response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::MemoryReadResponse,
            MemoryResponse::msg_len(DATA.len()),
            |buf| MemoryResponse::write(buf, DATA.len() as u8, ADDRESS, &DATA),
        );
        mock.indicate(&response);

        let response_ack = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(response_ack.as_slice()).get_tpci(), Some(Tpci::Ack(0)));
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("plain connection opens");
    connection
        .memory_write(MemorySpace::Standard, u32::from(ADDRESS), &DATA, WriteCheck::DeviceVerify)
        .await
        .expect("the write response verifies the data");

    device.await.expect("mock device runs to completion");
}

#[tokio::test(start_paused = true)]
async fn sync_timeout_retries_once_then_fails() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);

        // Two sync requests (initial + retry), never answered.
        let first = mock.recv().await;
        SyncReqRef::parse(&first).expect("first sync request");
        let second = mock.recv().await;
        SyncReqRef::parse(&second).expect("retried sync request");
        assert_ne!(
            SyncReqRef::parse(&first).expect("parsed above").challenge(),
            SyncReqRef::parse(&second).expect("parsed above").challenge(),
            "retry uses a fresh challenge"
        );

        // The failed open closes the connection.
        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));
    });

    let Err(err) = bus.connect_device(device_ia()).await else { panic!("sync must time out") };
    assert!(matches!(err, Error::SecuritySyncTimeout), "got {err:?}");
    device.await.expect("mock device runs to completion");
}

#[tokio::test(start_paused = true)]
async fn invalid_sync_response_fails_connect() {
    for invalid in ["tampered MAC", "truncated", "extra byte", "repeated MAC", "unsupported EFF"] {
        let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

        let device = tokio::spawn(async move {
            let connect = mock.recv().await;
            mock.confirm(&connect);

            let sync_req = mock.recv().await;
            let req = SyncReqRef::parse(&sync_req).expect("sync request");

            let mut challenge = [0u8; 6];
            challenge.copy_from_slice(req.challenge());

            let ctx = req.ccm_context();
            let mac = req.mac();
            ccm::verify_and_decrypt_sync_req(
                &FDSK,
                &ctx,
                req.scf_byte(),
                &req.knx_serial_number(),
                &mut challenge,
                &mac,
            )
            .expect("sync request verifies");

            let mut res = build_sync_res(&challenge, 100, 50);

            match invalid {
                "tampered MAC" => *res.last_mut().expect("sync response has a MAC") ^= 1,
                "truncated" => {
                    res.pop();
                }
                "extra byte" => res.push(0),
                "repeated MAC" => res.extend_from_within(res.len() - 4..),
                "unsupported EFF" => {
                    res[0] &= !0x80;
                    res[5] |= 1;
                }
                _ => unreachable!("test cases are listed above"),
            }

            mock.indicate(&res);

            if invalid == "unsupported EFF" {
                let retry = mock.recv().await;
                SyncReqRef::parse(&retry).expect("ignored format leaves sync pending until retry");
            }

            let disconnect = mock.recv().await;

            assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));
        });

        let Err(err) = bus.connect_device(device_ia()).await else { panic!("{invalid} sync response must fail") };

        if invalid == "unsupported EFF" {
            assert!(matches!(err, Error::SecuritySyncTimeout), "format must be ignored: {err:?}");
        } else {
            assert!(matches!(err, Error::SecurityMacMismatch), "{invalid}: got {err:?}");
        }

        device.await.expect("mock device runs to completion");
    }
}

#[tokio::test(start_paused = true)]
async fn missing_key_fails_secure_connect() {
    let error =
        SecurityEntry::with_credentials(zweidraehte_client::DeviceSecurityMode::Secure, None, None, Some(SERIAL))
            .expect_err("keyless secure entries are rejected");
    assert!(matches!(error, zweidraehte_client::security::SecureError::MissingKey));
}

#[tokio::test(start_paused = true)]
async fn replayed_device_frame_is_dropped() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        let mut dev_channel = accept_secure_connect(&mut mock, 100, 50).await;

        let request = mock.recv().await;
        dev_channel.unwrap(&request).expect("client frame verifies");
        bus_ack(&mock, 0);

        // A stale frame (secure seq below the synced 100) must be
        // ignored, the genuine response afterwards still delivered.
        // The two frames need distinct TL sequence numbers — the stale
        // one is dropped at the *secure* layer, after the transport
        // layer has already consumed its sequence number.
        let build_response = |tl_seq: u8| {
            let mut response = frames::build_individual_frame(
                device_ia(),
                client_ia(),
                Tpci::DataConnected(0),
                ApciCode::PropertyValueResponse,
                PropertyValueResponse::msg_len(1),
                |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &[0xEE]),
            );
            frames::set_connected_seq(&mut response, tl_seq);
            response
        };

        let mut stale_channel = PeerChannel::new(FDSK, 3, 1);
        let (stale, _) = stale_channel.wrap(u16::from_be_bytes(device_ia().0), &build_response(0));
        mock.indicate(&stale);

        let (genuine, _) = dev_channel.wrap(u16::from_be_bytes(device_ia().0), &build_response(1));
        mock.indicate(&genuine);

        // Keep the channels open — the client still sends T_ACKs for
        // both incoming data frames; a closed connector kills the task.
        mock
    });

    let mut dev = bus.connect_device(device_ia()).await.expect("secure connect succeeds");
    let value = dev
        .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
        .await
        .expect("genuine response arrives after the replay");
    assert_eq!(value, [0xEE]);
    drop(device.await.expect("mock device runs to completion"));
}

// ============================================================================
// Group traffic
// ============================================================================

const GROUP_KEY: [u8; 16] = [
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, //
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];

fn secured_ga() -> GroupAddress {
    GroupAddress::from_three_level(2, 0, 3)
}

/// A bus whose keyring secures [`secured_ga`] and nothing else.
fn group_secure_bus() -> (KnxBus, MockBus, SharedSeqStore) {
    let (to_device_tx, to_device_rx) = mpsc::unbounded_channel();
    let (to_client_tx, to_client_rx) = mpsc::unbounded_channel();

    let connector = ChannelConnector { to_device: to_device_tx, from_device: to_client_rx };
    let info = ConnectorInfo::new(client_ia(), 254);

    let store = SharedSeqStore::default();
    let mut security = SecurityStore::with_store(Box::new(store.clone()));
    security.set_group_key(secured_ga(), GROUP_KEY);

    let bus = KnxBus::builder().with_security(security).attach(connector, info);
    (bus, MockBus { from_client: to_device_rx, to_client: to_client_tx }, store)
}

/// A plain A_GroupValue_Write, value 1 (6-bit), from `source`.
fn plain_group_write(source: IndividualAddress, ga: GroupAddress) -> Vec<u8> {
    use zweidraehte_proto::messages::apdu::group_value::GroupValueWriteRequest;
    frames::build_group_frame(source, ga, ApciCode::GroupValueWrite, GroupValueWriteRequest::SHORT_MSG_LEN, |buf| {
        GroupValueWriteRequest::write_short(buf, 1)
    })
}

#[tokio::test(start_paused = true)]
async fn group_write_on_secured_ga_is_wrapped() {
    let (bus, mut mock, store) = group_secure_bus();

    bus.group_write(secured_ga(), &[1], GroupValueEncoding::Short).await.expect("group write accepted");

    let frame = mock.recv().await;
    assert_eq!(&frame[6..8], &[0x03, 0xF1], "SecureService APCI on the wire");
    assert_eq!(frame[secure::SCF], 0x10, "group data SCF: A+C, no tool access");

    // The device side verifies with the same group key; a fresh sender
    // is at floor 1 and the timestamp-seeded seq is far above it.
    let (plain, _) = crate::security::channel::group_unwrap(&GROUP_KEY, &frame, 1).expect("frame verifies");
    let msg = KnxMessageBuffer::from_buffer(plain.as_slice());
    assert_eq!(msg.get_apci_code(), ApciCode::GroupValueWrite);

    // The consumed sending seq was persisted (successor of the
    // timestamp-floored counter).
    assert!(store.load_client_seq() > 200_000_000_000, "client seq persisted, got {}", store.load_client_seq());
}

#[tokio::test(start_paused = true)]
async fn group_write_on_plain_ga_stays_plaintext() {
    let (bus, mut mock, _) = group_secure_bus();
    let other_ga = GroupAddress::from_three_level(2, 0, 4);

    bus.group_write(other_ga, &[1], GroupValueEncoding::Short).await.expect("group write accepted");

    let frame = mock.recv().await;
    let msg = KnxMessageBuffer::from_buffer(frame.as_slice());
    assert_eq!(msg.get_apci_code(), ApciCode::GroupValueWrite, "no secure envelope on an unkeyed GA");
}

#[tokio::test(start_paused = true)]
async fn secure_group_indication_is_decrypted_and_replay_dropped() {
    let (bus, mock, store) = group_secure_bus();
    let mut events = bus.group_events();

    // The device sends a secured write with its own sending seq.
    let plain = plain_group_write(device_ia(), secured_ga());
    let original_floor = store.load_sender_seq(device_ia());
    let mut unsupported = plain.clone();
    unsupported[0] &= !0x80;
    unsupported[5] |= 4; // LTE addressing, not an ordinary group address.
    let foreign_format =
        crate::security::channel::group_wrap(&GROUP_KEY, 1000, u16::from_be_bytes(device_ia().0), &unsupported);
    mock.indicate(&foreign_format);
    assert!(tokio::time::timeout(Duration::from_secs(5), events.recv()).await.is_err());
    assert_eq!(store.load_sender_seq(device_ia()), original_floor, "unsupported format cannot consume the sequence");

    let wrapped = crate::security::channel::group_wrap(&GROUP_KEY, 500, u16::from_be_bytes(device_ia().0), &plain);
    mock.indicate(&wrapped);

    let telegram = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("decrypted telegram delivered")
        .expect("broadcast channel open");
    assert_eq!(telegram.group, secured_ga());
    assert_eq!(telegram.source, device_ia());
    assert_eq!(telegram.data, vec![1]);
    assert!(telegram.secured, "telegram flagged as secured");

    // The sender's replay floor advanced and was persisted.
    assert_eq!(store.load_sender_seq(device_ia()), 501);

    // The identical frame again is a replay: nothing reaches subscribers.
    mock.indicate(&wrapped);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), events.recv()).await.is_err(),
        "replayed frame must not be delivered"
    );
}

#[tokio::test(start_paused = true)]
async fn plaintext_on_secured_ga_is_dropped() {
    let (bus, mock, _) = group_secure_bus();
    let mut events = bus.group_events();

    // Downgrade attempt: plaintext write on the secured address.
    mock.indicate(&plain_group_write(device_ia(), secured_ga()));
    assert!(
        tokio::time::timeout(Duration::from_secs(5), events.recv()).await.is_err(),
        "plaintext on a secured GA must not be delivered"
    );

    // Plaintext on an unkeyed address still flows, unflagged.
    mock.indicate(&plain_group_write(device_ia(), GroupAddress::from_three_level(2, 0, 4)));
    let telegram = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("plain telegram delivered")
        .expect("broadcast channel open");
    assert!(!telegram.secured);
}

/// Answer one connected request: acknowledge it, send `response` as the
/// device's next numbered frame, and take the client's acknowledgement.
async fn answer_connected(
    mock: &mut MockBus,
    sequence: u8,
    apci: ApciCode,
    msg_len: usize,
    writer: impl FnOnce(&mut [u8]),
) {
    bus_ack(mock, sequence);

    let response =
        frames::build_individual_frame(device_ia(), client_ia(), Tpci::DataConnected(sequence), apci, msg_len, writer);
    mock.indicate(&response);
    let ack = mock.recv().await;

    assert_eq!(KnxMessageBuffer::from_buffer(ack.as_slice()).get_tpci(), Some(Tpci::Ack(sequence)));
}

#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_connection_bounded_by_its_path_splits_transfers_to_the_bound() {
    use zweidraehte_download::access::{DeviceManagement, MemorySpace as Space};
    use zweidraehte_proto::messages::apdu::device::DeviceDescriptorResponse;
    use zweidraehte_proto::messages::apdu::property::PropertyValueResponse;

    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));

        mock.confirm(&connect);

        // Device descriptor type 0: mask 07B0.
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::DeviceDescriptorRead);

        answer_connected(
            &mut mock,
            0,
            ApciCode::DeviceDescriptorResponse,
            DeviceDescriptorResponse::TYPE0_MSG_LEN,
            |buf| {
                buf[offsets::MSG_APCI + 1] &= 0xC0;
                buf[offsets::MSG_APCI + 2..offsets::MSG_APCI + 4].copy_from_slice(&[0x07, 0xB0]);
            },
        )
        .await;

        // The device object's PID_MAX_APDULENGTH: 55 octets.
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);

        answer_connected(&mut mock, 1, ApciCode::PropertyValueResponse, PropertyValueResponse::msg_len(2), |buf| {
            PropertyValueResponse::write(buf, 0, 56, 1, 1, &[0x00, 55]);
        })
        .await;

        // Twenty octets at 4000h arrive as 12 and 8 on a short APDU.
        for (sequence, (address, count)) in [(0x4000u16, 12u8), (0x400C, 8)].into_iter().enumerate() {
            let request = mock.recv().await;
            let read = MemoryAccess::parse_read(&request).expect("memory-read request parses");

            assert_eq!((read.address, read.count), (address, count));

            let data: Vec<u8> = (0..count).map(|offset| (address as u8).wrapping_add(offset)).collect();
            answer_connected(
                &mut mock,
                sequence as u8 + 2,
                ApciCode::MemoryReadResponse,
                MemoryResponse::msg_len(data.len()),
                |buf| MemoryResponse::write(buf, count, address, &data),
            )
            .await;
        }

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        mock.confirm(&disconnect);
    });

    let mut access = zweidraehte_client::BusDeviceManagement::new(&bus, device_ia());
    let facts =
        access.connect(false, &zweidraehte_download::access::Credential::Plain).await.expect("the device connects");

    assert_eq!((facts.descriptor, facts.max_apdu), (0x07B0, 55));

    // The caller knows a coupler on the way to pass standard frames only.
    assert_eq!(access.limit_apdu(15), 15);

    let data = access.read_memory(Space::Standard, 0x4000, 20, false).await.expect("both frames answer");
    assert_eq!(data, [(0..12).collect::<Vec<u8>>(), (0x0C..0x14).collect()].concat());

    access.disconnect().await.expect("the connection closes");
    device.await.expect("mock device runs to completion");
}

/// Verify that identification and APDU negotiation can use plaintext before
/// synchronization enables secure management.
#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_connection_to_be_secured_asks_in_plain_until_it_synchronises() {
    use zweidraehte_download::access::{Credential, DeviceManagement, MemorySpace as Space};
    use zweidraehte_proto::messages::apdu::device::DeviceDescriptorResponse;
    use zweidraehte_proto::messages::apdu::property::PropertyValueResponse;

    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));

        mock.confirm(&connect);

        // Descriptor and frame length are asked in plain.
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::DeviceDescriptorRead);

        answer_connected(
            &mut mock,
            0,
            ApciCode::DeviceDescriptorResponse,
            DeviceDescriptorResponse::TYPE0_MSG_LEN,
            |buf| {
                buf[offsets::MSG_APCI + 1] &= 0xC0;
                buf[offsets::MSG_APCI + 2..offsets::MSG_APCI + 4].copy_from_slice(&[0x07, 0xB0]);
            },
        )
        .await;

        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);

        answer_connected(&mut mock, 1, ApciCode::PropertyValueResponse, PropertyValueResponse::msg_len(2), |buf| {
            PropertyValueResponse::write(buf, 0, 56, 1, 1, &[0x00, 55]);
        })
        .await;

        // So is a read before the synchronisation. This device is in
        // secure mode and refuses it: a response without data.
        let request = mock.recv().await;
        let read = MemoryAccess::parse_read(&request).expect("the plain memory read parses");
        assert_eq!((read.address, read.count), (0x0115, 1));

        answer_connected(&mut mock, 2, ApciCode::MemoryReadResponse, MemoryResponse::msg_len(0), |buf| {
            MemoryResponse::write(buf, 0, 0x0115, &[]);
        })
        .await;

        // The synchronisation is the connection's next numbered frame.
        let mut channel = answer_secure_sync_at(&mut mock, TOOL_KEY, 200, 150, false, 3).await;

        // From here on requests are wrapped.
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::SecureService);

        let (plain, _) = channel.unwrap(&request).expect("the secured request verifies");

        let read = MemoryAccess::parse_read(&plain).expect("the secured memory read parses");
        assert_eq!((read.address, read.count), (0x0116, 1));

        bus_ack(&mock, 4);

        let mut response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataConnected(0),
            ApciCode::MemoryReadResponse,
            MemoryResponse::msg_len(1),
            |buf| MemoryResponse::write(buf, 1, 0x0116, &[0x5A]),
        );
        frames::set_connected_seq(&mut response, 4);

        let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &response);
        mock.indicate(&wrapped);
        let ack = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(ack.as_slice()).get_tpci(), Some(Tpci::Ack(4)));

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        mock.confirm(&disconnect);
    });

    let mut access = zweidraehte_client::BusDeviceManagement::new(&bus, device_ia());
    let facts = access.connect(false, &Credential::secure(TOOL_KEY, Some(SERIAL))).await.expect("the device connects");

    // What the connection carries is what it will carry once secured.
    assert_eq!(facts.descriptor, 0x07B0);
    assert!(facts.max_apdu < 55);

    access.read_memory(Space::Standard, 0x0115, 1, false).await.expect_err("the plain read is refused");
    access.synchronize().await.expect("the device holds the key");
    let data = access.read_memory(Space::Standard, 0x0116, 1, false).await.expect("the secured read answers");
    assert_eq!(data, [0x5A]);

    access.disconnect().await.expect("the connection closes");
    device.await.expect("mock device runs to completion");
}

/// A device in Security Mode answers a plain descriptor read with FFFFh
/// (AN193 §2.2.4.5). A connection to be secured is then synchronised at
/// once and the descriptor asked again under the key; the frame length
/// is asked secured too, and a later `synchronize` has nothing left to do.
#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_device_in_security_mode_is_identified_under_its_key() {
    use zweidraehte_download::access::{Credential, DeviceManagement};
    use zweidraehte_proto::messages::apdu::device::DeviceDescriptorResponse;
    use zweidraehte_proto::messages::apdu::property::PropertyValueResponse;

    fn descriptor(buf: &mut [u8], value: [u8; 2]) {
        buf[offsets::MSG_APCI + 1] &= 0xC0;
        buf[offsets::MSG_APCI + 2..offsets::MSG_APCI + 4].copy_from_slice(&value);
    }

    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::DeviceDescriptorRead);

        answer_connected(
            &mut mock,
            0,
            ApciCode::DeviceDescriptorResponse,
            DeviceDescriptorResponse::TYPE0_MSG_LEN,
            |buf| descriptor(buf, [0xFF, 0xFF]),
        )
        .await;

        let mut channel = answer_secure_sync_at(&mut mock, TOOL_KEY, 200, 150, false, 1).await;

        // Each secured request, and the device's secured answer to it.
        let mut answer = |mock: &mut MockBus, sequence: u8, apci, len, write: &dyn Fn(&mut [u8])| {
            bus_ack(mock, sequence);

            let mut response =
                frames::build_individual_frame(device_ia(), client_ia(), Tpci::DataConnected(0), apci, len, write);
            frames::set_connected_seq(&mut response, sequence);

            let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &response);
            mock.indicate(&wrapped);
        };

        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::SecureService);

        answer(&mut mock, 2, ApciCode::DeviceDescriptorResponse, DeviceDescriptorResponse::TYPE0_MSG_LEN, &|buf| {
            descriptor(buf, [0x00, 0x21])
        });

        assert_eq!(KnxMessageBuffer::from_buffer(mock.recv().await.as_slice()).get_tpci(), Some(Tpci::Ack(2)));

        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::SecureService);

        answer(&mut mock, 3, ApciCode::PropertyValueResponse, PropertyValueResponse::msg_len(2), &|buf| {
            PropertyValueResponse::write(buf, 0, 56, 1, 1, &[0x00, 40])
        });

        assert_eq!(KnxMessageBuffer::from_buffer(mock.recv().await.as_slice()).get_tpci(), Some(Tpci::Ack(3)));

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        mock.confirm(&disconnect);
    });

    let mut access = zweidraehte_client::BusDeviceManagement::new(&bus, device_ia());
    let facts = access.connect(false, &Credential::secure(TOOL_KEY, Some(SERIAL))).await.expect("the device connects");

    assert_eq!(facts.descriptor, 0x0021, "the secured descriptor, not the plain FFFFh");

    access.synchronize().await.expect("the link is already secured");
    access.disconnect().await.expect("the connection closes");
    device.await.expect("mock device runs to completion");
}

/// Verify that synchronization reopens a connection lost to an unanswered plaintext
/// request.
#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_connection_lost_to_an_unanswered_plain_request_is_opened_again_to_secure_it() {
    use zweidraehte_download::access::{Credential, DeviceManagement, MemorySpace as Space};
    use zweidraehte_proto::messages::apdu::device::DeviceDescriptorResponse;
    use zweidraehte_proto::messages::apdu::property::PropertyValueResponse;

    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));

        mock.confirm(&connect);
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::DeviceDescriptorRead);

        answer_connected(
            &mut mock,
            0,
            ApciCode::DeviceDescriptorResponse,
            DeviceDescriptorResponse::TYPE0_MSG_LEN,
            |buf| {
                buf[offsets::MSG_APCI + 1] &= 0xC0;
                buf[offsets::MSG_APCI + 2..offsets::MSG_APCI + 4].copy_from_slice(&[0x07, 0xB0]);
            },
        )
        .await;

        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);

        answer_connected(&mut mock, 1, ApciCode::PropertyValueResponse, PropertyValueResponse::msg_len(2), |buf| {
            PropertyValueResponse::write(buf, 0, 56, 1, 1, &[0x00, 55]);
        })
        .await;

        // The plain read is acknowledged and never answered.
        let request = mock.recv().await;
        MemoryAccess::parse_read(&request).expect("the plain memory read parses");
        bus_ack(&mock, 2);

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        mock.confirm(&disconnect);

        accept_secure_connect_with_key(&mut mock, TOOL_KEY, 200, 150, false).await;

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        mock.confirm(&disconnect);
    });

    let mut access = zweidraehte_client::BusDeviceManagement::new(&bus, device_ia());
    access.connect(false, &Credential::secure(TOOL_KEY, Some(SERIAL))).await.expect("the device connects");
    access.read_memory(Space::Standard, 0x0115, 1, false).await.expect_err("the plain read is not answered");
    access.synchronize().await.expect("the device holds the key");

    assert!(access.is_connected());

    access.disconnect().await.expect("the connection closes");
    device.await.expect("mock device runs to completion");
}

/// On a direct connection through an interface that sends long frames, the
/// device is asked how long an APDU it takes, and transfers are sized by
/// its answer.
#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_direct_connection_asks_the_device_for_its_apdu_length_and_uses_long_frames() {
    use zweidraehte_download::access::{DeviceManagement, MemorySpace as Space};
    use zweidraehte_proto::messages::apdu::device::DeviceDescriptorResponse;
    use zweidraehte_proto::messages::apdu::property::PropertyValueResponse;

    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));

        mock.confirm(&connect);

        // Device descriptor type 0: mask 07B0.
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::DeviceDescriptorRead);

        answer_connected(
            &mut mock,
            0,
            ApciCode::DeviceDescriptorResponse,
            DeviceDescriptorResponse::TYPE0_MSG_LEN,
            |buf| {
                buf[offsets::MSG_APCI + 1] &= 0xC0;
                buf[offsets::MSG_APCI + 2..offsets::MSG_APCI + 4].copy_from_slice(&[0x07, 0xB0]);
            },
        )
        .await;

        // The device object's PID_MAX_APDULENGTH: 55 octets.
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);

        answer_connected(&mut mock, 1, ApciCode::PropertyValueResponse, PropertyValueResponse::msg_len(2), |buf| {
            PropertyValueResponse::write(buf, 0, 56, 1, 1, &[0x00, 55]);
        })
        .await;

        // Sixty octets at 4000h arrive as 52 and 8 on a 55-octet APDU.
        for (sequence, (address, count)) in [(0x4000u16, 52u8), (0x4034, 8)].into_iter().enumerate() {
            let request = mock.recv().await;
            let read = MemoryAccess::parse_read(&request).expect("memory-read request parses");

            assert_eq!((read.address, read.count), (address, count));

            let data = vec![0xA5; usize::from(count)];
            answer_connected(
                &mut mock,
                sequence as u8 + 2,
                ApciCode::MemoryReadResponse,
                MemoryResponse::msg_len(data.len()),
                |buf| MemoryResponse::write(buf, count, address, &data),
            )
            .await;
        }

        let disconnect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(disconnect.as_slice()).get_tpci(), Some(Tpci::Disconnect));

        mock.confirm(&disconnect);
    });

    let mut access = zweidraehte_client::BusDeviceManagement::new(&bus, device_ia());
    let facts =
        access.connect(false, &zweidraehte_download::access::Credential::Plain).await.expect("the device connects");

    // The interface sends 254 octets; the device's 55 bound the connection.
    assert_eq!((facts.descriptor, facts.max_apdu), (0x07B0, 55));

    let data = access.read_memory(Space::Standard, 0x4000, 60, false).await.expect("both frames answer");
    assert_eq!(data, vec![0xA5; 60]);

    access.disconnect().await.expect("the connection closes");
    device.await.expect("mock device runs to completion");
}

/// On a connection to the device itself a frame has no addresses and no
/// transport sequence number, and the device counts all of them as zero in
/// the MAC (03/03/07 §5.1.3). An FDSK is used point-to-point there, as no
/// broadcast reaches the device.
#[tokio::test(start_paused = true)]
async fn a_direct_connection_is_secured_without_any_addressing() {
    use zweidraehte_client::LocalAccess;
    use zweidraehte_proto::crypto::ccm::CcmContext;

    // What the device's own transport layer sees of a frame.
    let without_addressing = |frame: &[u8]| {
        let mut frame = frame.to_vec();
        frame[1..5].fill(0);
        frame[offsets::MSG_TPCI] &= 0x03;
        frame
    };
    let addressed = |mut frame: Vec<u8>, tpci: u8| {
        frame[1..3].copy_from_slice(device_ia().as_bytes());
        frame[offsets::MSG_TPCI] |= tpci;
        frame
    };

    let nobody = IndividualAddress::new(0, 0, 0);
    let acknowledgement = move |sequence| frames::build_transport_frame(device_ia(), nobody, Tpci::Ack(sequence));

    let local = LocalAccess::new(Some(SERIAL), true).direct(device_ia());
    let info = ConnectorInfo::new(nobody, 254).with_local(Some(local));
    let (bus, mut mock, _) = secure_bus_at(info, SecurityEntry::secure_with_fdsk(FDSK, SERIAL));

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(connect.as_slice()).get_tpci(), Some(Tpci::Connect));
        mock.confirm(&connect);

        let sync_req = mock.recv().await;
        let message = KnxMessageBuffer::from_buffer(sync_req.as_slice());
        assert_eq!(message.get_dest_addr(), DestinationAddress::Individual(device_ia()));
        assert_eq!(message.get_tpci(), Some(Tpci::DataConnected(0)));

        let req = SyncReqRef::parse(&sync_req).expect("a point-to-point sync request");
        let nowhere = CcmContext { seq_nr: req.seq_nr_local(), src: 0, dst: 0, addr_type: 0, tpci_apci: 0x03F1 };
        let mut challenge: [u8; 6] = req.challenge().try_into().expect("six octets");
        ccm::verify_and_decrypt_sync_req(&FDSK, &nowhere, req.scf_byte(), &SERIAL, &mut challenge, &req.mac())
            .expect("the request verifies without addressing");
        mock.indicate(&acknowledgement(0));

        let random = [0xAA; 6];
        let cxr = std::array::from_fn(|index| challenge[index] ^ random[index]);
        let mut payload = [0; 12];
        payload[..6].copy_from_slice(&seq_to_bytes(100));
        payload[6..].copy_from_slice(&seq_to_bytes(50));
        let mac = ccm::encrypt_and_mac_sync_res(&FDSK, &random, 0, 0, 0, 0x03F1, 0x93, &mut payload);
        let mut answer = vec![0; secure::sync::FRAME_LEN];
        let (remote, local) = payload.split_at(6);
        let mac_offset = secure::build_sync_response(
            &mut answer,
            0xB0,
            0,
            0,
            0x60,
            0,
            0x93,
            &cxr,
            remote.try_into().expect("six octets"),
            local.try_into().expect("six octets"),
        );
        answer[mac_offset..mac_offset + secure::MAC_LEN].copy_from_slice(&mac);
        mock.indicate(&addressed(answer, 0x40));
        let ack = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(ack.as_slice()).get_tpci(), Some(Tpci::Ack(0)));

        let mut channel = PeerChannel::new(FDSK, 100, 50);
        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_tpci(), Some(Tpci::DataConnected(1)));
        let (plain, _) = channel.unwrap(&without_addressing(&request)).expect("the read verifies without addressing");
        assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_apci_code(), ApciCode::PropertyValueRead);
        mock.indicate(&acknowledgement(1));

        let response = frames::build_individual_frame(
            nobody,
            nobody,
            Tpci::DataIndividual,
            ApciCode::PropertyValueResponse,
            PropertyValueResponse::msg_len(6),
            |buf| PropertyValueResponse::write(buf, 0, 11, 1, 1, &SERIAL),
        );
        let (wrapped, _) = channel.wrap(0, &response);
        mock.indicate(&addressed(wrapped, 0x44));

        // The bus ends with its connector, which has to outlive the read.
        mock
    });

    let mut connection = bus.connect_device(device_ia()).await.expect("the FDSK opens the connection");
    let value = connection
        .property_read(PropertyAddress::indexed(0, 11).expect("PID fits one octet"), 1, 1)
        .await
        .expect("the answer verifies without addressing");
    assert_eq!(value, SERIAL);
    drop(device.await.expect("mock device runs to completion"));
}

/// A connection to a device itself confirms a broadcast that nobody gets. A
/// service that needs one must not look done.
#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_direct_connection_refuses_what_is_meant_for_the_bus() {
    use zweidraehte_client::LocalAccess;
    use zweidraehte_download::access::NetworkConfiguration;

    let local = LocalAccess::new(Some(SERIAL), true).direct(device_ia());
    let info = ConnectorInfo::new(IndividualAddress::new(0, 0, 0), 254).with_local(Some(local));
    let (bus, mut mock, _) = secure_bus_at(info, SecurityEntry::plain(SERIAL));
    let mut network = zweidraehte_client::BusNetworkConfiguration::new(&bus);
    let peer = IndividualAddress::new(1, 1, 43);

    network.write_address(peer).await.expect_err("no broadcast leaves the device");
    network.write_address_by_serial(SERIAL, peer, None).await.expect_err("no broadcast leaves the device");
    network.read_sequence_number(peer, FDSK, None).await.expect_err("no other device is reached");
    assert!(mock.from_client.try_recv().is_err(), "nothing was sent");
}

// ============================================================================
// Connectionless secure session
// ============================================================================

const TOOL_KEY: [u8; 16] = [0x33; 16];

/// The security mode function property, addressed by object type as the
/// connectionless key search reaches it.
fn security_mode() -> PropertyAddress {
    PropertyAddress::Extended {
        object_type: InterfaceObjectType::Security,
        object_instance: 1,
        property_id: zweidraehte_proto::pid::security::SECURITY_MODE,
    }
}

/// Answer a connectionless S-A_Sync_Req (DM_SecureSync_RCl): both sides
/// stay on `T_Data_Individual`, without transport acknowledgements.
async fn answer_connectionless_sync(mock: &mut MockBus, key: [u8; 16], seq_remote: u64, seq_local: u64) -> PeerChannel {
    let sync_req = mock.recv().await;
    let req = SyncReqRef::parse(&sync_req).expect("31-byte sync request");

    let message = KnxMessageBuffer::from_buffer(sync_req.as_slice());

    assert_eq!(message.get_dest_addr(), DestinationAddress::Individual(device_ia()));
    assert_eq!(message.get_tpci(), Some(Tpci::DataIndividual), "a connectionless sync is connectionless");
    assert_eq!(req.knx_serial_number(), SERIAL);

    let mut challenge = [0u8; 6];
    challenge.copy_from_slice(req.challenge());
    ccm::verify_and_decrypt_sync_req(&key, &req.ccm_context(), req.scf_byte(), &SERIAL, &mut challenge, &req.mac())
        .expect("sync request verifies under the tool key");
    mock.indicate(&build_sync_res_with_key(&key, &challenge, seq_remote, seq_local, false, None));
    PeerChannel::new(key, seq_remote, seq_local)
}

/// A function-property state response from the device, `T_Data_Individual`.
fn security_mode_response(state: u8) -> Vec<u8> {
    frames::build_individual_frame(
        device_ia(),
        client_ia(),
        Tpci::DataIndividual,
        ApciCode::FunctionPropertyExtStateResponse,
        FunctionPropertyExtRequest::msg_len(2),
        |buf| {
            FunctionPropertyExtRequest::write(
                buf,
                u16::from(InterfaceObjectType::Security),
                1,
                zweidraehte_proto::pid::security::SECURITY_MODE,
                &[0, state],
            )
        },
    )
}

#[tokio::test(start_paused = true)]
async fn connectionless_session_synchronizes_and_authenticates_type_addressed_services() {
    let (bus, mut mock, store) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));

    let device = tokio::spawn(async move {
        let mut channel = answer_connectionless_sync(&mut mock, TOOL_KEY, 100, 50).await;

        let request = mock.recv().await;
        assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_tpci(), Some(Tpci::DataIndividual));

        let (plain, _) = channel.unwrap(&request).expect("the request is wrapped under the tool key");

        assert_eq!(
            KnxMessageBuffer::from_buffer(plain.as_slice()).get_apci_code(),
            ApciCode::FunctionPropertyExtStateRead
        );

        // A plaintext answer with the device's source cannot complete the
        // secured request; the authenticated one does.
        mock.indicate(&security_mode_response(0));

        let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &security_mode_response(1));
        mock.indicate(&wrapped);

        mock
    });

    let network = bus.network_management();
    assert!(network.open_session(device_ia()).await.expect("the session synchronizes"));

    let state = network
        .function_property_state_read(device_ia(), security_mode(), &[0])
        .await
        .expect("the authenticated state answers");

    assert_eq!((state.return_code, state.data), (0, vec![1]));

    network.close_session().await.expect("the session closes");

    drop(device.await.expect("mock device runs to completion"));

    assert_eq!(store.load_device_seq(&SERIAL), 101);
}

/// A load that switches the security of a device off resets it over the
/// connectionless session that found its key.
#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_master_reset_needs_no_transport_connection() {
    use zweidraehte_download::access::{Credential, DeviceManagement};
    use zweidraehte_proto::messages::apdu::restart::{EraseCode, RestartParsed, RestartResponse};

    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    let device = tokio::spawn(async move {
        mock.recv().await;
        mock.indicate(&descriptor_response([0x07, 0xB0]));

        let mut channel = answer_connectionless_sync(&mut mock, TOOL_KEY, 100, 50).await;
        let request = mock.recv().await;
        let (plain, _) = channel.unwrap(&request).expect("the reset is wrapped under the tool key");

        let mut expected = plain.clone();
        RestartParsed::write_master_reset(&mut expected, EraseCode::from(7), 0);
        assert_eq!(plain, expected);
        assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_tpci(), Some(Tpci::DataIndividual));

        let answer = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataIndividual,
            ApciCode::Restart,
            RestartResponse::MSG_LEN,
            |buf| RestartResponse::write(buf, 0, 20),
        );
        let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &answer);
        mock.indicate(&wrapped);

        mock
    });

    let mut access = zweidraehte_client::BusDeviceManagement::new(&bus, device_ia());
    access.connect(true, &Credential::secure(TOOL_KEY, Some(SERIAL))).await.expect("the device answers");
    access.synchronize().await.expect("the device holds the key");

    // The device announces its process time in seconds.
    assert_eq!(access.master_reset(7, 0).await.expect("the device is reset"), 20);

    drop(device.await.expect("mock device runs to completion"));
}

/// The coupler's answer to a descriptor read, `T_Data_Individual`.
#[cfg(feature = "download")]
fn descriptor_response(descriptor: [u8; 2]) -> Vec<u8> {
    use zweidraehte_proto::messages::apdu::device::DeviceDescriptorResponse;

    frames::build_individual_frame(
        device_ia(),
        client_ia(),
        Tpci::DataIndividual,
        ApciCode::DeviceDescriptorResponse,
        DeviceDescriptorResponse::TYPE0_MSG_LEN,
        |buf| {
            buf[offsets::MSG_APCI + 1] &= 0xC0;
            buf[offsets::MSG_APCI + 2..offsets::MSG_APCI + 4].copy_from_slice(&descriptor);
        },
    )
}

/// A secured coupler states its mask only under its key. A coupler that does
/// not answer to the key is asked in plaintext after all.
#[cfg(feature = "download")]
#[tokio::test(start_paused = true)]
async fn a_secured_coupler_on_the_way_is_asked_under_its_key() {
    use zweidraehte_download::access::{CouplerAccess, Credential};

    // The coupler stands at the address the other tests give their device.
    let coupler = device_ia();
    let target = IndividualAddress::new(1, 2, 77);
    let credential = Credential::secure(TOOL_KEY, Some(SERIAL));

    for holds_the_key in [true, false] {
        let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

        let device = tokio::spawn(async move {
            let request = mock.recv().await;
            assert_eq!(
                KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(),
                ApciCode::DeviceDescriptorRead
            );
            mock.indicate(&descriptor_response([0xFF, 0xFF]));

            if !holds_the_key {
                for _ in 0..2 {
                    SyncReqRef::parse(&mock.recv().await).expect("sync request");
                }

                return mock;
            }

            let mut channel = answer_connectionless_sync(&mut mock, TOOL_KEY, 100, 50).await;
            let request = mock.recv().await;
            let (plain, _) = channel.unwrap(&request).expect("the request is wrapped under the tool key");
            assert_eq!(KnxMessageBuffer::from_buffer(plain.as_slice()).get_apci_code(), ApciCode::DeviceDescriptorRead);

            let (wrapped, _) = channel.wrap(u16::from_be_bytes(device_ia().0), &descriptor_response([0x29, 0x20]));
            mock.indicate(&wrapped);

            mock
        });

        let mut access = zweidraehte_client::BusDeviceManagement::new(&bus, target);
        let facts = access.connect_coupler(coupler, &credential).await.expect("the coupler answers");
        assert_eq!(facts.descriptor, if holds_the_key { 0x2920 } else { 0xFFFF });

        access.disconnect_coupler().await.expect("the session closes");
        drop(device.await.expect("mock coupler runs to completion"));
    }
}

#[tokio::test(start_paused = true)]
async fn connectionless_session_with_a_foreign_key_times_out() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));

    let device = tokio::spawn(async move {
        // A device that does not hold the key leaves both attempts unanswered.
        for _ in 0..2 {
            let request = mock.recv().await;
            SyncReqRef::parse(&request).expect("sync request");

            assert_eq!(KnxMessageBuffer::from_buffer(request.as_slice()).get_tpci(), Some(Tpci::DataIndividual));
        }

        mock
    });

    let network = bus.network_management();

    let Err(error) = network.open_session(device_ia()).await else { panic!("the sync must time out") };

    assert!(matches!(error, Error::SecuritySyncTimeout), "got {error:?}");

    let mock = device.await.expect("mock device runs to completion");

    // The failed session is gone: the next request to the device is plain.
    let request = tokio::spawn(async move {
        let mut mock = mock;
        let request = mock.recv().await;

        assert_eq!(
            KnxMessageBuffer::from_buffer(request.as_slice()).get_apci_code(),
            ApciCode::FunctionPropertyExtStateRead
        );
    });
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        network.function_property_state_read(device_ia(), security_mode(), &[0]),
    )
    .await;
    request.await.expect("plain request observed");
}

#[tokio::test(start_paused = true)]
async fn plain_entry_opens_a_plain_connectionless_session() {
    let (bus, _mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    assert!(!bus.network_management().open_session(device_ia()).await.expect("no sync is needed"));
}

#[tokio::test(start_paused = true)]
async fn connectionless_tool_key_write_answers_under_the_new_key_and_commits_it() {
    const NEW_KEY: [u8; 16] = [0x5A; 16];

    let (bus, mut mock, _) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));

    let device = tokio::spawn(async move {
        let mut old_channel = answer_connectionless_sync(&mut mock, TOOL_KEY, 100, 50).await;

        let request = mock.recv().await;
        let (plain, next_tool_seq) = old_channel.unwrap(&request).expect("the write uses the old key");

        let header = PropertyExtValueHeader::parse(&plain).expect("extended write header");

        assert_eq!(header.prop_id, zweidraehte_proto::pid::security::TOOL_KEY);
        assert_eq!(header.data(&plain), NEW_KEY);

        let mut new_channel = PeerChannel::new(NEW_KEY, old_channel.next, next_tool_seq);
        let response = frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataIndividual,
            ApciCode::PropertyExtValueWriteConRes,
            PropertyExtValueWriteConRes::MSG_LEN,
            |buf| {
                PropertyExtValueWriteConRes::write_success(
                    buf,
                    u16::from(InterfaceObjectType::Security),
                    1,
                    zweidraehte_proto::pid::security::TOOL_KEY,
                    1,
                    1,
                    PropertyReturnCode::Success,
                )
            },
        );
        let (wrapped, _) = new_channel.wrap(u16::from_be_bytes(device_ia().0), &response);
        mock.indicate(&wrapped);

        // The keyring now holds the new key: the next session syncs under it.
        answer_connectionless_sync(&mut mock, NEW_KEY, 200, 300).await;

        mock
    });

    let network = bus.network_management();
    network.open_session(device_ia()).await.expect("the session synchronizes");

    network.write_tool_key(device_ia(), NEW_KEY).await.expect("the new-key answer authenticates");

    network.close_session().await.expect("the session closes");

    assert!(network.open_session(device_ia()).await.expect("the committed key synchronizes"));

    drop(device.await.expect("mock device runs to completion"));
}

#[tokio::test(start_paused = true)]
async fn connectionless_tool_key_write_needs_a_secure_session() {
    let (bus, _mock, _) = secure_bus(SecurityEntry::secure_with_tool_key(TOOL_KEY, SERIAL));

    let Err(error) = bus.network_management().write_tool_key(device_ia(), [0x5A; 16]).await else {
        panic!("a plain tool-key write must be refused")
    };

    assert!(matches!(error, Error::SecurityMissingKey), "got {error:?}");
}

// ============================================================================
// Telegrams put together by hand
// ============================================================================

/// A control telegram of the transport layer, or one with data, from the client
/// to `device`.
fn by_hand(device: IndividualAddress, control: Tpci) -> Vec<u8> {
    let nobody = IndividualAddress([0, 0]);
    let telegram = match control {
        Tpci::DataConnected(_) | Tpci::DataIndividual => frames::build_individual_frame(
            nobody,
            device,
            control,
            ApciCode::DeviceDescriptorRead,
            APCI_ONLY_MSG_LEN,
            |_| {},
        ),
        _ => frames::build_transport_frame(nobody, device, control),
    };

    frames::internal_to_cemi(&telegram, CemiMessageCode::LDataReq)
}

fn control_of(telegram: &[u8]) -> Option<Tpci> {
    KnxMessageBuffer::from_buffer(telegram).get_tpci()
}

/// Nothing goes out in the next second, which is less than any timeout.
async fn assert_silent(mock: &mut MockBus) {
    let sent = tokio::time::timeout(Duration::from_secs(1), mock.from_client.recv()).await;
    assert!(sent.is_err(), "the bus sent {sent:02X?}");
}

#[tokio::test(start_paused = true)]
async fn a_telegram_by_hand_is_sent_as_it_is() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    // Alarm priority, hop count 3 and additional information, to a group
    // address with a key: none of it is changed.
    bus.set_group_key(secured_ga(), GROUP_KEY).await.expect("the key is registered");
    let [high, low] = secured_ga().0;
    let telegram = [0x11, 0x04, 0x03, 0x02, 0xAA, 0xBB, 0xB8, 0xB0, 0x11, 0x05, high, low, 0x01, 0x00, 0x81];
    bus.send_frame(&telegram).await.expect("the interface takes it");
    assert_eq!(mock.from_client.recv().await.expect("a telegram"), telegram);

    // Only the source is filled in where there is none.
    let mut without_source = telegram;
    without_source[8..10].fill(0);
    bus.send_frame(&without_source).await.expect("the interface takes it");
    let sent = mock.from_client.recv().await.expect("a telegram");
    assert_eq!(sent[8..10], client_ia().0);
    assert_eq!((&sent[..8], &sent[10..]), (&telegram[..8], &telegram[10..]));
}

#[tokio::test(start_paused = true)]
async fn an_rf_multi_interface_is_told_how_to_send_a_telegram_by_hand() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    bus.set_rf_multi_frames(Some(crate::bus::RfMultiFrames::Slow)).await.expect("the bus runs");

    bus.send_frame(&by_hand(device_ia(), Tpci::Connect)).await.expect("the interface takes it");
    let sent = mock.from_client.recv().await.expect("a telegram");
    assert_eq!(sent[1..8], [6, 0x08, 4, 8, 0xFF, 0, 7]);
    frames::cemi_to_internal(&sent).expect("it is still complete");
}

#[tokio::test(start_paused = true)]
async fn what_is_no_request_is_not_sent() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    let mut indication = by_hand(device_ia(), Tpci::Connect);
    indication[0] = CemiMessageCode::LDataInd.into();
    let complete = by_hand(device_ia(), Tpci::Connect);

    assert!(matches!(bus.send_frame(&indication).await, Err(Error::Unsupported(_))));
    assert!(matches!(bus.send_frame(&[]).await, Err(Error::Unsupported(_))));
    assert!(matches!(bus.send_frame(&complete[..complete.len() - 1]).await, Err(Error::Parse(_))));
    // An interface without local device management.
    assert!(matches!(bus.send_frame(&[0xF1]).await, Err(Error::Unsupported(_))));
    assert!(matches!(bus.send_frame(&[0xFC, 0, 0, 1, 57, 0x10, 1]).await, Err(Error::Unsupported(_))));

    assert_silent(&mut mock).await;
}

#[tokio::test(start_paused = true)]
async fn the_connection_of_a_tool_is_not_disturbed_by_hand() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    let device = tokio::spawn(async move {
        let connect = mock.recv().await;
        mock.confirm(&connect);
        mock
    });
    let connection = bus.connect_device(device_ia()).await.expect("the connection opens");
    let mut mock = device.await.expect("mock completes");

    for control in [Tpci::Connect, Tpci::Disconnect, Tpci::Ack(0), Tpci::Nack(0), Tpci::DataConnected(0)] {
        let refused = bus.send_frame(&by_hand(device_ia(), control)).await;
        assert!(matches!(refused, Err(Error::ConnectionInUse(device)) if device == device_ia()), "{control:?}");
    }

    // Without a connection, and to other devices, everything passes.
    let other = IndividualAddress::new(1, 1, 43);
    for (device, control) in [(device_ia(), Tpci::DataIndividual), (other, Tpci::Connect), (other, Tpci::Ack(0))] {
        bus.send_frame(&by_hand(device, control)).await.expect("the interface takes it");
        assert_eq!(control_of(&mock.recv().await), Some(control));
    }

    drop(connection);
}

#[tokio::test(start_paused = true)]
async fn the_bus_leaves_a_connection_by_hand_alone() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    // The bus refuses a device that connects.
    let connect = frames::build_transport_frame(device_ia(), client_ia(), Tpci::Connect);
    mock.indicate(&connect);
    assert_eq!(control_of(&mock.recv().await), Some(Tpci::Disconnect));

    // But not one that the user has a connection with.
    bus.send_frame(&by_hand(device_ia(), Tpci::Connect)).await.expect("the interface takes it");
    mock.recv().await;
    mock.indicate(&connect);
    assert_silent(&mut mock).await;

    // Nor does it answer its data while it connects to another device.
    let bus = Arc::new(bus);
    let opening = tokio::spawn({
        let bus = Arc::clone(&bus);
        async move { bus.connect_device(IndividualAddress::new(1, 1, 43)).await.map(drop) }
    });
    let request = mock.recv().await;
    assert_eq!(control_of(&request), Some(Tpci::Connect));
    let data = frames::build_individual_frame(
        device_ia(),
        client_ia(),
        Tpci::DataConnected(0),
        ApciCode::DeviceDescriptorRead,
        APCI_ONLY_MSG_LEN,
        |_| {},
    );
    mock.indicate(&data);
    assert_silent(&mut mock).await;
    mock.confirm(&request);
    opening.await.expect("the task ends").expect("the other device is connected");
}

#[tokio::test(start_paused = true)]
async fn a_tool_waits_for_a_connection_by_hand_to_end() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let connect = by_hand(device_ia(), Tpci::Connect);

    let is_busy = async || match tokio::time::timeout(Duration::from_millis(10), bus.connect_device(device_ia())).await
    {
        Ok(Err(Error::ConnectionBusy)) => true,
        // Nobody answers, so it is still connecting.
        Err(_) => false,
        Ok(other) => panic!("neither busy nor connecting: {:?}", other.map(drop)),
    };

    bus.send_frame(&connect).await.expect("the interface takes it");
    assert!(is_busy().await);

    // Each telegram of the connection keeps it for 6 s more.
    tokio::time::sleep(Duration::from_secs(4)).await;
    bus.send_frame(&by_hand(device_ia(), Tpci::Ack(0))).await.expect("the interface takes it");
    tokio::time::sleep(Duration::from_secs(4)).await;
    bus_ack(&mock, 0);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(is_busy().await);

    // Then the device has closed it, if it was there at all.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!is_busy().await);

    while mock.from_client.try_recv().is_ok() {}
}

#[tokio::test(start_paused = true)]
async fn a_connection_by_hand_ends_when_one_side_disconnects() {
    for is_by_device in [false, true] {
        let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
        bus.send_frame(&by_hand(device_ia(), Tpci::Connect)).await.expect("the interface takes it");
        mock.recv().await;

        if is_by_device {
            mock.indicate(&frames::build_transport_frame(device_ia(), client_ia(), Tpci::Disconnect));
            // The bus has to have read it.
            tokio::time::sleep(Duration::from_millis(1)).await;
        } else {
            bus.send_frame(&by_hand(device_ia(), Tpci::Disconnect)).await.expect("the interface takes it");
            mock.recv().await;
        }

        let device = tokio::spawn(async move {
            let connect = mock.recv().await;
            mock.confirm(&connect);
            mock
        });
        bus.connect_device(device_ia()).await.expect("the tool can connect");
        device.await.expect("mock completes");
    }
}

#[tokio::test(start_paused = true)]
async fn a_telegram_that_nobody_waits_for_is_not_sent() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    // A scan is under way, which nothing can go between.
    let scan = async {
        bus.network_management()
            .read_programming_mode_devices(Duration::from_secs(3), crate::BroadcastForm::Ordinary)
            .await
    };
    let telegram = by_hand(device_ia(), Tpci::DataIndividual);
    let cancelled = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let sending = tokio::time::timeout(Duration::from_secs(1), bus.send_frame(&telegram)).await;
        assert!(sending.is_err(), "it waits for the scan");
    };
    let (scanned, ()) = tokio::join!(scan, cancelled);
    scanned.expect("the scan ends");

    mock.recv().await;
    assert_silent(&mut mock).await;
}

/// The key is the caller's: the bus has none for these recipients.
#[tokio::test(start_paused = true)]
async fn a_telegram_by_hand_is_secured_as_its_recipient_needs() {
    let (bus, mut mock, store) = secure_bus(SecurityEntry::plain(SERIAL));

    let group = [0x11, 0x00, 0xBC, 0xB0, 0x00, 0x00, 0x0A, 0x03, 0x01, 0x00, 0x81];
    let broadcast = [0x11, 0x00, 0xB0, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00];
    let recipients = [
        (group.to_vec(), GROUP_KEY, 0x10),
        (by_hand(device_ia(), Tpci::DataIndividual), FDSK, 0x90),
        (by_hand(device_ia(), Tpci::DataConnected(5)), FDSK, 0x90),
        (broadcast.to_vec(), FDSK, 0x90),
    ];

    for (telegram, key, control) in recipients {
        let sequence = store.load_client_seq();
        bus.send_frame_secured(&telegram, &key).await.expect("the interface takes it");
        let sent = mock.recv().await;
        assert_eq!(sent[secure::SCF], control);
        assert!(store.load_client_seq() > sequence, "each has a number of its own");

        let channel = &mut SecureChannel::new(key, SERIAL, 1);
        let (plain, next) = channel.unwrap(&sent).expect("the key fits");
        assert_eq!(next, store.load_client_seq());

        // The source is that of the bus, and the rest is as it was: the hop
        // count, the priority and the sequence number of the connection.
        let mut expected = frames::cemi_to_internal(&telegram).expect("a complete telegram");
        expected[offsets::MSG_SOURCE_ADDR..offsets::MSG_SOURCE_ADDR + 2].copy_from_slice(client_ia().as_bytes());
        const FRAME_TYPE: u8 = 0x80;
        assert_eq!(plain[0] | FRAME_TYPE, expected[0] | FRAME_TYPE);
        assert_eq!(plain[1..], expected[1..]);
    }
}

#[tokio::test(start_paused = true)]
async fn securing_by_hand_keeps_the_additional_information() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));

    let telegram = [0x11, 0x04, 0x03, 0x02, 0xAA, 0xBB, 0xB8, 0xB0, 0x00, 0x00, 0x0A, 0x03, 0x01, 0x00, 0x81];
    bus.send_frame_secured(&telegram, &GROUP_KEY).await.expect("the interface takes it");

    let sent = mock.from_client.recv().await.expect("a telegram");
    assert_eq!(sent[..6], telegram[..6]);
}

#[tokio::test(start_paused = true)]
async fn what_cannot_be_secured_is_not_sent() {
    let (bus, mut mock, store) = secure_bus(SecurityEntry::plain(SERIAL));

    let mut from_another = by_hand(device_ia(), Tpci::DataIndividual);
    from_another[4..6].copy_from_slice(device_ia().as_bytes());
    let mut secured = by_hand(device_ia(), Tpci::DataIndividual);
    secured[9..11].copy_from_slice(&[0x03, 0xF1]);
    // One octet more than fits with the overhead of the security.
    let longest = 254 - secure::OVERHEAD + 1;
    let mut too_long = [&[0x11, 0x00, 0x30, 0x60, 0, 0, 0x11, 0x05], &[0u8; 1][..], &[0x02, 0x80]].concat();
    too_long.resize(too_long.len() + longest, 0);
    too_long[8] = u8::try_from(longest + 1).expect("it is a complete telegram");

    for telegram in [
        by_hand(device_ia(), Tpci::Connect),
        by_hand(device_ia(), Tpci::Ack(0)),
        secured,
        from_another,
        // For the interface itself.
        vec![0xF1],
        vec![0xFC, 0, 0, 1, 57, 0x10, 1],
    ] {
        let refused = bus.send_frame_secured(&telegram, &FDSK).await;
        assert!(matches!(refused, Err(Error::Unsupported(_))), "{telegram:02X?}: {refused:?}");
    }
    let refused = bus.send_frame_secured(&too_long, &FDSK).await;
    assert!(matches!(refused, Err(Error::Parse(reason)) if reason.contains("length")), "{refused:?}");
    assert_eq!(store.load_client_seq(), 1, "no number was used");

    store.1.store(true, Ordering::Relaxed);
    let refused = bus.send_frame_secured(&by_hand(device_ia(), Tpci::DataIndividual), &FDSK).await;
    assert!(matches!(refused, Err(Error::Io(_))), "{refused:?}");

    assert_silent(&mut mock).await;
}

#[tokio::test(start_paused = true)]
async fn a_request_does_not_fail_with_the_telegram_before_it() {
    let (bus, mut mock, _) = secure_bus(SecurityEntry::plain(SERIAL));
    let network = bus.network_management();

    let answering = async {
        let write = mock.recv().await;
        let request = mock.recv().await;
        mock.reject(&write);

        // The interface may count a hop of its own.
        let mut confirmation = request.clone();
        confirmation[offsets::MSG_ADDR_TYPE] ^= 0x10;
        mock.confirm(&confirmation);
        mock.indicate(&frames::build_individual_frame(
            device_ia(),
            client_ia(),
            Tpci::DataIndividual,
            ApciCode::DeviceDescriptorResponse,
            APCI_ONLY_MSG_LEN + 2,
            |buf| buf[offsets::MSG_APDU..].copy_from_slice(&[0x07, 0xB0]),
        ));

        // Its own ends it, before the time for an answer is over.
        let request = mock.recv().await;
        let mut confirmation = request.clone();
        confirmation[offsets::MSG_ADDR_TYPE] ^= 0x10;
        mock.reject(&confirmation);
    };
    let asking = async {
        bus.group_read(secured_ga()).await.expect("the interface takes it");
        let answer = network.device_descriptor_read(device_ia(), 0).await;
        assert_eq!(answer.expect("the device answers"), [0x07, 0xB0]);

        let refused = network.device_descriptor_read(device_ia(), 0).await;
        assert!(matches!(refused, Err(Error::NegativeConfirmation)), "{refused:?}");
    };
    tokio::join!(answering, asking);
}
