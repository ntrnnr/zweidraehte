//! Bus implementation of the download interpreter's [`DeviceManagement`] services.
//!
//! [`BusDeviceManagement`] manages one device connection, splits transfers into
//! frames, and maps bus failures to the errors used by load controls. The
//! interpreter selects services, determines property element widths, and decides
//! which writes to verify.

use std::time::Duration;

use zweidraehte_download::access::{
    AccessError, AccessErrorKind, AccessResult, ConnectionFacts, CouplerAccess, Credential, DeviceManagement,
    InterfaceControl, MemorySpace as Space, ObjectSelector, PropertyDescription as Description, RfFrames,
};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::device::MaskFamily;
use zweidraehte_proto::dpt::InterfaceObjectType;
use zweidraehte_proto::messages::apdu::property_ext::PropertyReturnCode;
use zweidraehte_proto::messages::apdu::restart::EraseCode;
use zweidraehte_proto::messages::apdu::secure;
use zweidraehte_proto::pid;

use crate::bus::driver::LinkCredential;
use crate::bus::{
    BusError, DeviceConnection, KnxBus, MemorySpace, PropertyAddress, PropertyDescription, SegmentRegistration,
    WriteCheck,
};
use crate::security::{DeviceSecurityMode, SecurityEntry};

/// Standard-frame APDU size, supported by every device and coupler on the path.
const SHORT_FRAME_APDU: u16 = 15;
/// Descriptor-0 value returned when Security Mode denies a descriptor read (AN193
/// §2.2.4.5).
const DENIED_DESCRIPTOR: u16 = 0xFFFF;

/// The longest APDU a device may claim in `PID_MAX_APDULENGTH`.
const LONGEST_APDU: u16 = 254;

/// The object type of the RF Medium object.
const RF_MEDIUM_OBJECT: u16 = 19;
/// The object type of the router object.
const ROUTER_OBJECT: u16 = 6;
/// Device control (device object PID 14) and its verify-mode bit.
const DEVICE_CONTROL: u16 = 14;
const VERIFY_MODE: u8 = 0x04;

/// Current management link to the device.
enum Link {
    Closed,
    /// A transport connection.
    Connected(DeviceConnection),
    /// Individually addressed management telegrams without a transport connection.
    /// After synchronization the bus can secure them through its connectionless
    /// session.
    Connectionless,
}

/// The APDU lengths of one connection: what its frames may carry after the
/// interface, the device and the couplers on the way, and how much of that
/// the security envelope takes. What is left for a service is derived from
/// both, so it cannot go stale when either changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectionApdu {
    /// The longest APDU a frame of the connection carries, envelope included.
    frame: u16,
    /// The octets the security envelope adds to an APDU; zero when plain.
    envelope: u16,
}

impl ConnectionApdu {
    /// A plain connection of standard frames.
    const SHORT: Self = Self { frame: SHORT_FRAME_APDU, envelope: 0 };

    /// The longest APDU left for a service inside the envelope. At least the
    /// standard length, which a device that accepts secured frames must
    /// accept.
    fn carried(self) -> u16 {
        self.frame.saturating_sub(self.envelope).max(SHORT_FRAME_APDU)
    }

    /// Frames along a route carry at most `max_apdu`. Never below the
    /// standard length.
    fn narrow(&mut self, max_apdu: u16) {
        self.frame = self.frame.min(max_apdu).max(SHORT_FRAME_APDU);
    }
}

/// One device's management services on a bus.
///
/// Holds at most one transport connection or connectionless session, opened
/// by `connect` and closed by `disconnect`; [`close`](Self::close) ends one
/// a procedure left open.
pub struct BusDeviceManagement<'a> {
    bus: BusRef<'a>,
    address: IndividualAddress,
    link: Link,
    /// Credential pending synchronization. Requests use plaintext until
    /// `synchronize` installs the credential.
    securing: Option<LinkCredential>,
    /// What the connection's frames carry, and what of that is left for a
    /// service.
    apdu: ConnectionApdu,
    /// Address of the coupler currently being queried.
    coupler: Option<IndividualAddress>,
    /// Whether the device echoes written bytes, according to the last verify-mode
    /// setting written by the procedure.
    verify_mode: bool,
    /// Upstream segment registration to renew between management services.
    registration: Option<&'a SegmentRegistration>,
    /// Optional task-specific limit on memory bytes per service, in addition to the
    /// frame-size limit.
    memory_service_limit: Option<usize>,
    /// Discovery and connection settings for switching to direct device management.
    direct: Option<DirectSwitch<'a>>,
}

/// Either the caller's bus or a direct connection owned by this management session.
enum BusRef<'a> {
    Borrowed(&'a KnxBus),
    Owned(Box<KnxBus>),
}

impl std::ops::Deref for BusRef<'_> {
    type Target = KnxBus;

    fn deref(&self) -> &KnxBus {
        match self {
            Self::Borrowed(bus) => bus,
            Self::Owned(bus) => bus,
        }
    }
}

/// Settings for discovering the target on IP and switching to direct device
/// management after network configuration.
pub struct DirectSwitch<'a> {
    search: crate::connector::IpSearch,
    secure:
        Option<Box<dyn Fn(std::net::SocketAddrV4) -> Option<crate::connector::SecureTunnelTarget> + Send + Sync + 'a>>,
}

impl<'a> DirectSwitch<'a> {
    /// Search the local network for the device, and open a plain device
    /// management connection to it.
    pub fn new(search: crate::connector::IpSearch) -> Self {
        Self { search, secure: None }
    }

    /// Use the secure target returned by `secure` for the discovered server
    /// endpoint, if available.
    pub fn secured_by(
        mut self,
        secure: impl Fn(std::net::SocketAddrV4) -> Option<crate::connector::SecureTunnelTarget> + Send + Sync + 'a,
    ) -> Self {
        self.secure = Some(Box::new(secure));
        self
    }
}

impl<'a> BusDeviceManagement<'a> {
    /// Allow the load to switch to a direct connection once the target's network
    /// configuration is in place.
    #[must_use]
    pub fn switching_to_direct(mut self, switch: DirectSwitch<'a>) -> Self {
        self.direct = Some(switch);
        self
    }

    /// Find the device by serial number, open a direct management connection, and
    /// verify that its individual address matches the target.
    async fn open_direct(&self, switch: &DirectSwitch<'a>, serial: [u8; 6]) -> Result<KnxBus, String> {
        use crate::connector::{BusTarget, DeviceManagementTarget, InterfaceAccess, find_by_serial};

        let found = find_by_serial(serial, switch.search)
            .await
            .map_err(|error| format!("the search failed: {error}"))?
            .ok_or("no KNXnet/IP device answers with that serial number")?;

        let InterfaceAccess::Ip { control, device_management, .. } = found.access else {
            return Err("the device found is no KNXnet/IP device".into());
        };

        // Version 1 carries local management alone; a load needs the
        // transport layer of version 2 (03/08/03 §2.6).
        if device_management.is_none_or(|version| version < 2) {
            return Err(format!(
                "the device offers no device management with a transport layer ({device_management:?})"
            ));
        }

        let target = match switch.secure.as_ref().and_then(|secure| secure(control)) {
            Some(secure) => DeviceManagementTarget::Secure(secure),
            None => DeviceManagementTarget::Plain(control),
        };

        let bus = KnxBus::connect(&BusTarget::IpDeviceManagement(target))
            .await
            .map_err(|error| format!("the connection to {control} failed: {error}"))?;
        if bus.interface_address() != Some(self.address) {
            let at = bus.interface_address();
            let _ = bus.disconnect().await;

            return Err(format!("the device at {control} has address {at:?}, not {}", self.address));
        }

        Ok(bus)
    }

    /// Renew the tool's segment registration between management services.
    #[must_use]
    pub fn below(mut self, registration: Option<&'a SegmentRegistration>) -> Self {
        self.registration = registration;
        self
    }

    /// Refresh the tool's segment registration before a service if renewal is due.
    ///
    /// Secure renewal needs the bus's single connectionless session. Defer it while
    /// the target device or a coupler is using that session.
    async fn keep_registered(&self) {
        if let Some(registration) = self.registration {
            let session_free = !self.is_connectionless() && self.coupler.is_none();
            registration.keep(&self.bus, session_free).await;
        }
    }

    /// The services of the device at `address`.
    pub fn new(bus: &'a KnxBus, address: IndividualAddress) -> Self {
        Self {
            bus: BusRef::Borrowed(bus),
            direct: None,
            address,
            link: Link::Closed,
            securing: None,
            apdu: ConnectionApdu::SHORT,
            coupler: None,
            verify_mode: false,
            registration: None,
            memory_service_limit: None,
        }
    }

    /// Maximum bytes per memory transfer in `space`, after applying frame and task
    /// limits.
    fn memory_chunk(&self, space: MemorySpace) -> usize {
        let fitting = DeviceConnection::memory_payload(space, self.apdu.carried()).max(1);
        self.memory_service_limit.map_or(fitting, |limit| fitting.min(limit.max(1)))
    }

    /// Negotiate the smaller of the interface and device APDU limits. The caller
    /// applies any route limit through [`limit_apdu`](DeviceManagement::limit_apdu).
    ///
    /// Read `PID_MAX_APDULENGTH` only if the interface supports extended frames and
    /// the device supports property services. Fall back to the standard size if the
    /// read fails or the reported length is outside 15–254 bytes.
    ///
    /// A BCU 1 mask is taken at its word and not asked, unless the
    /// connection is to be secured (`secure`): Data Secure keys and IP
    /// Secure credentials need longer APDUs, and a secure device that runs
    /// a BCU 1 mask, as a KNXnet/IP interface on twisted pair may, can
    /// still have the property.
    async fn negotiate_apdu(&self, connection: &mut DeviceConnection, descriptor: u16, secure: bool) -> u16 {
        let interface = self.bus.max_apdu().min(LONGEST_APDU);
        if interface <= SHORT_FRAME_APDU {
            return SHORT_FRAME_APDU;
        }

        if !secure && MaskFamily::from_mask_version(descriptor) == Some(MaskFamily::Bcu1) {
            return SHORT_FRAME_APDU;
        }

        let Ok(property) = PropertyAddress::indexed(0, pid::device::MAX_APDU_LENGTH) else {
            return SHORT_FRAME_APDU;
        };

        let device = match connection.property_read(property, 1, 1).await.as_deref() {
            Ok([length]) => u16::from(*length),
            Ok([high, low]) => u16::from_be_bytes([*high, *low]),
            Ok(_) | Err(_) => SHORT_FRAME_APDU,
        };
        if !(SHORT_FRAME_APDU..=LONGEST_APDU).contains(&device) {
            return SHORT_FRAME_APDU;
        }

        interface.min(device)
    }

    /// Close a connection or connectionless session the procedure left open.
    pub async fn close(mut self) -> Result<(), BusError> {
        let closed = self.close_link().await;

        // A bus the management opened to the device itself ends with it.
        if let BusRef::Owned(bus) = self.bus {
            bus.disconnect().await?;
        }

        closed
    }

    async fn close_link(&mut self) -> Result<(), BusError> {
        self.securing = None;

        match std::mem::replace(&mut self.link, Link::Closed) {
            Link::Closed => Ok(()),
            Link::Connected(connection) => connection.close().await,
            Link::Connectionless => self.bus.network_management().close_session().await,
        }
    }

    /// Return the transport connection for services that require connected
    /// management.
    fn connection(&mut self) -> AccessResult<&mut DeviceConnection> {
        match &mut self.link {
            Link::Connected(connection) => Ok(connection),
            Link::Connectionless => {
                Err(AccessError::new(AccessErrorKind::Failed, "the service needs a transport connection"))
            }
            Link::Closed => Err(AccessError::new(AccessErrorKind::Failed, "no management connection is open")),
        }
    }

    fn is_connectionless(&self) -> bool {
        matches!(self.link, Link::Connectionless)
    }
}

/// Select link credentials for this connection or session. Trying a credential
/// leaves the project's keyring entry, including its keys and serial number, intact.
fn link_credential(credential: &Credential) -> AccessResult<LinkCredential> {
    match credential {
        Credential::Plain => Ok(LinkCredential::Plain),
        Credential::Secure { key, serial } => {
            let key = key
                .key16()
                .map_err(|_| AccessError::new(AccessErrorKind::Failed, "a Data Secure key has 16 octets"))?;
            let entry = SecurityEntry::with_credentials(DeviceSecurityMode::Secure, Some(key), None, *serial)
                .map_err(|error| AccessError::new(AccessErrorKind::Failed, error.to_string()))?;

            Ok(LinkCredential::Entry(Box::new(entry)))
        }
    }
}

// ================================================================================
// Mapping
// ================================================================================

/// The mask version device descriptor 0 states.
fn mask_of(descriptor: &[u8]) -> AccessResult<u16> {
    match descriptor {
        [high, low, ..] => Ok(u16::from_be_bytes([*high, *low])),
        _ => Err(AccessError::new(AccessErrorKind::Failed, "device descriptor 0 is shorter than two octets")),
    }
}

/// Select the bus service for the requested memory space. Extended memory services
/// use the absolute address for all spaces. Legacy coupler accesses use the
/// dedicated filter-table or router-memory service.
fn memory_space(space: Space, extended: bool) -> MemorySpace {
    match space {
        _ if extended => MemorySpace::Extended,
        Space::Standard => MemorySpace::Standard,
        Space::User => MemorySpace::User,
        Space::LcFilter => MemorySpace::FilterTable,
        Space::LcSlave => MemorySpace::Router,
    }
}

/// Convert an object selector and property ID to a bus property address. Type-based
/// selectors use zero-based occurrences, while extended addressing uses one-based
/// instances.
fn property_address(object: ObjectSelector, pid: u16) -> AccessResult<PropertyAddress> {
    let out_of_range =
        || AccessError::new(AccessErrorKind::Failed, format!("property {pid} of {object:?} is not addressable"));

    Ok(match object {
        ObjectSelector::Index(index) => PropertyAddress::Indexed {
            object_index: u8::try_from(index).map_err(|_| out_of_range())?,
            property_id: u8::try_from(pid).map_err(|_| out_of_range())?,
        },
        ObjectSelector::Type { object_type, occurrence } => PropertyAddress::extended(
            InterfaceObjectType::from(object_type),
            occurrence.checked_add(1).ok_or_else(out_of_range)?,
            pid,
        )
        .map_err(|_| out_of_range())?,
    })
}

/// A property description in the words of the download engine.
fn described(description: &PropertyDescription) -> Description {
    Description {
        property_id: description.prop_id,
        pdt: description.pdt,
        max_elements: description.max_elements,
        writable: description.write_enabled,
        read_level: description.read_access,
        write_level: description.write_access,
    }
}

/// Maximum number of whole property elements per request. Keep unknown-width
/// transfers and individual elements intact.
fn elements_per_frame(property: PropertyAddress, element_size: u16, count: u16, max_apdu: u16) -> u16 {
    if element_size == 0 || count <= 1 {
        return count;
    }

    let payload = DeviceConnection::property_payload(property, max_apdu);
    let fitting = (payload / usize::from(element_size)).max(1);
    let most = fitting.min(property.max_count());
    u16::try_from(most).unwrap_or(u16::MAX).min(count)
}

/// Map a bus error to the download engine's access error.
fn access_error(error: BusError) -> AccessError {
    let kind = match &error {
        BusError::PropertyValueUnavailable { .. } => AccessErrorKind::ResourceUnavailable,
        BusError::VerifyMismatch { .. } => AccessErrorKind::VerificationMismatch,
        // A device that does not hold the key leaves its sync unanswered.
        BusError::SecuritySyncTimeout => AccessErrorKind::NoSecureResponse,
        BusError::SecuritySequenceBehind { serial, reported, .. } => {
            AccessErrorKind::SequenceNumberBehind { serial: *serial, reported: *reported }
        }
        BusError::DeviceError(code) => match PropertyReturnCode::from(*code) {
            PropertyReturnCode::AccessReadOnly | PropertyReturnCode::AccessDenied => AccessErrorKind::WriteProtected,
            PropertyReturnCode::DataVoid => AccessErrorKind::ValueVoid,
            PropertyReturnCode::AddressVoid | PropertyReturnCode::TemporarilyNotAvailable => {
                AccessErrorKind::ResourceUnavailable
            }
            _ => AccessErrorKind::Failed,
        },
        _ => AccessErrorKind::Failed,
    };

    AccessError::new(kind, error.to_string())
}

/// Classify what a memory read failed with. An answer without the memory is told
/// apart from no answer: after it, the connection is as good as before.
fn memory_error(error: BusError) -> AccessError {
    let is_answer = matches!(error, BusError::DeviceError(_));
    let mut error = access_error(error);

    if is_answer && error.kind == AccessErrorKind::Failed {
        error.kind = AccessErrorKind::MemoryRefused;
    }

    error
}

/// Classify what reading the A/D converter failed with. A device that cannot do
/// it answers with a count of zero, and does not say why (03/03/07 §3.5.2).
fn analog_error(error: BusError, channel: u8) -> AccessError {
    if matches!(error, BusError::DeviceError(0)) {
        let message = format!("the device has no channel {channel}, or the sum of the readings is too high");
        return AccessError::new(AccessErrorKind::ResourceUnavailable, message);
    }

    access_error(error)
}

/// Classify failures during connection and the initial descriptor read. An
/// unacknowledged connect or unanswered descriptor read can indicate an absent
/// device, as in
/// [`NetworkManagement::is_device_present`](crate::bus::NetworkManagement::is_device_present).
/// A disconnect from the peer shows that it is present.
fn link_error(error: BusError) -> AccessError {
    let absent =
        matches!(error, BusError::Timeout | BusError::NegativeConfirmation | BusError::TransportConnectFailed(_));
    let mut error = access_error(error);

    if absent {
        error.kind = AccessErrorKind::DeviceNotFound;
    }

    error
}

/// Classify a missing reply, synchronization timeout or unacknowledged
/// connectionless frame as an unanswered service. The bus cannot distinguish frame
/// loss from a silent device.
fn datagram_error(error: BusError) -> AccessError {
    let unanswered =
        matches!(error, BusError::Timeout | BusError::NegativeConfirmation | BusError::SecuritySyncTimeout);
    let mut error = access_error(error);

    if unanswered {
        error.kind = AccessErrorKind::Unanswered;
    }

    error
}

// ================================================================================
// Services
// ================================================================================

impl DeviceManagement for BusDeviceManagement<'_> {
    /// Open a plaintext link to identify the device and negotiate its APDU size. A
    /// later `synchronize` normally enables Data Secure.
    ///
    /// In Security Mode, a device can deny a plaintext descriptor-0 read by
    /// returning FFFFh (AN193 §2.2.4.5, policy 3FF/0CC). If a secure credential is
    /// available, synchronize immediately and retry the read. A factory device using
    /// its FDSK can answer the plaintext read.
    async fn connect(&mut self, connectionless: bool, credential: &Credential) -> AccessResult<ConnectionFacts> {
        self.keep_registered().await;

        let under = link_credential(credential)?;

        if connectionless {
            let network = self.bus.network_management();

            // No session of an earlier link may secure this one's requests.
            network.close_session().await.map_err(access_error)?;
            let descriptor = network.device_descriptor_read(self.address, 0).await.map_err(link_error)?;
            let mut descriptor = mask_of(&descriptor)?;

            self.link = Link::Connectionless;
            self.securing = credential.is_secure().then_some(under);
            self.apdu = ConnectionApdu::SHORT;

            if descriptor == DENIED_DESCRIPTOR && self.securing.is_some() {
                self.synchronize().await?;

                // The session now secures what is sent to the device.
                let network = self.bus.network_management();
                descriptor = mask_of(&network.device_descriptor_read(self.address, 0).await.map_err(link_error)?)?;
            }

            return Ok(ConnectionFacts { descriptor, max_apdu: self.apdu.carried() });
        }

        let mut connection =
            self.bus.connect_device_under(self.address, LinkCredential::Plain, false).await.map_err(link_error)?;

        let mut descriptor =
            match connection.device_descriptor_read(0).await.map_err(link_error).and_then(|d| mask_of(&d)) {
                Ok(descriptor) => descriptor,
                Err(error) => {
                    let _ = connection.close().await;

                    return Err(error);
                }
            };

        self.link = Link::Connected(connection);
        self.securing = credential.is_secure().then_some(under);
        self.verify_mode = false;

        if descriptor == DENIED_DESCRIPTOR && self.securing.is_some() {
            // `synchronize` closes the link where it fails.
            self.synchronize().await?;
            let read = self.connection()?.device_descriptor_read(0).await.map_err(link_error).and_then(|d| mask_of(&d));
            descriptor = match read {
                Ok(descriptor) => descriptor,
                Err(error) => {
                    let _ = self.close_link().await;

                    return Err(error);
                }
            };
        }

        let Link::Connected(mut connection) = std::mem::replace(&mut self.link, Link::Closed) else {
            unreachable!("the link was connected above")
        };

        let frame = self.negotiate_apdu(&mut connection, descriptor, credential.is_secure()).await;
        self.link = Link::Connected(connection);

        // What the connection carries is reported as it will be once it
        // is secured, so that the facts hold for the whole connection.
        let envelope = if credential.is_secure() { secure::OVERHEAD as u16 } else { 0 };
        self.apdu = ConnectionApdu { frame, envelope };

        Ok(ConnectionFacts { descriptor, max_apdu: self.apdu.carried() })
    }

    async fn disconnect(&mut self) -> AccessResult<()> {
        self.close_link().await.map_err(access_error)
    }

    async fn switch_to_direct(&mut self, serial: [u8; 6], credential: &Credential) -> bool {
        let Some(switch) = self.direct.take() else { return false };

        // A device managed under Data Secure stays on the bus: its
        // sequence counters are the bus's, which a second bus would not
        // share.
        // TODO: share the security store with the direct bus, so that a
        // Data Secure device is loaded over it too.
        if credential.is_secure() {
            log::info!("{} stays on the bus: its management is secured", self.address);

            return false;
        }

        if let Err(error) = self.close_link().await {
            log::warn!("closing the link to {} before a direct connection: {error}", self.address);
        }

        match self.open_direct(&switch, serial).await {
            Ok(bus) => {
                log::info!("{} is loaded on over a device management connection to it", self.address);
                self.bus = BusRef::Owned(Box::new(bus));

                // The tool's registration below a segment coupler is no
                // longer what reaches the device.
                self.registration = None;
                true
            }
            Err(reason) => {
                log::info!("{} stays on the bus: {reason}", self.address);
                false
            }
        }
    }

    fn limit_memory_services(&mut self, octets: Option<u16>) {
        self.memory_service_limit = octets.map(usize::from);
    }

    async fn accept_unacknowledged_frames(&mut self) {
        self.bus.accept_unacknowledged(self.address).await;
    }

    fn envelope(&self) -> u16 {
        self.apdu.envelope
    }

    fn limit_apdu(&mut self, max_apdu: u16) -> u16 {
        self.apdu.narrow(max_apdu);
        self.apdu.carried()
    }

    // TODO: read a coupler's property descriptions. Without them a
    // property Master Data does not type is read as untyped.

    fn is_connected(&self) -> bool {
        !matches!(self.link, Link::Closed)
    }

    /// Synchronize the link using the credential supplied at connect time. A
    /// synchronization timeout closes the transport connection. If an earlier
    /// unanswered plaintext request already closed it, reopen it with the secure
    /// credential.
    async fn synchronize(&mut self) -> AccessResult<()> {
        self.keep_registered().await;

        let Some(under) = self.securing.take() else { return Ok(()) };

        let secured = match &mut self.link {
            Link::Closed => return Err(AccessError::new(AccessErrorKind::Failed, "no connection is open")),
            Link::Connected(connection) => match connection.secure(under.clone()).await {
                Err(BusError::TransportClosed) => {
                    self.bus.connect_device_under(self.address, under, false).await.map(|reopened| {
                        self.link = Link::Connected(reopened);
                    })
                }
                secured => secured,
            },
            Link::Connectionless => {
                self.bus.network_management().open_session_under(self.address, under).await.map(|_| ())
            }
        };
        if let Err(error) = secured {
            let _ = self.close_link().await;

            return Err(access_error(error));
        }

        Ok(())
    }

    async fn read_memory(&mut self, space: Space, address: u32, count: u32, extended: bool) -> AccessResult<Vec<u8>> {
        self.keep_registered().await;

        let space = memory_space(space, extended);
        let chunk = self.memory_chunk(space) as u32;
        let connection = self.connection()?;

        if space == MemorySpace::FilterTable {
            // TODO: remember an open filter table per connection instead of
            // opening it for every transfer.
            connection.filter_table_open().await.map_err(access_error)?;
        }

        let mut data = Vec::with_capacity(count as usize);
        let mut offset = 0;

        while offset < count {
            let length = chunk.min(count - offset);
            let part = connection.memory_read(space, address + offset, length as u8).await.map_err(memory_error)?;
            data.extend_from_slice(&part);
            offset += length;
        }

        Ok(data)
    }

    async fn write_memory(
        &mut self,
        space: Space,
        address: u32,
        data: &[u8],
        verify: bool,
        extended: bool,
    ) -> AccessResult<()> {
        self.keep_registered().await;

        let space = memory_space(space, extended);

        // A device in verify mode answers each write with its bytes; others
        // are read back. Extended writes confirm with a return code and
        // have no echo.
        let check = match (verify, self.verify_mode && space != MemorySpace::Extended) {
            (false, _) => WriteCheck::Acknowledged,
            (true, true) => WriteCheck::DeviceVerify,
            (true, false) => WriteCheck::ReadBack,
        };

        let chunk = self.memory_chunk(space);
        let connection = self.connection()?;

        if space == MemorySpace::FilterTable {
            connection.filter_table_open().await.map_err(access_error)?;
        }

        for (index, part) in data.chunks(chunk).enumerate() {
            let at = address + (index * chunk) as u32;
            connection.memory_write(space, at, part, check).await.map_err(access_error)?;
        }

        Ok(())
    }

    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        self.keep_registered().await;

        let property = property_address(object, pid)?;

        // Connectionless reads are single requests.
        // TODO: split connectionless reads as connected ones are split.
        if self.is_connectionless() {
            return self
                .bus
                .network_management()
                .property_read(self.address, property, start, count)
                .await
                .map_err(access_error);
        }

        let per_frame = elements_per_frame(property, element_size, count, self.apdu.carried()).max(1);
        let connection = self.connection()?;

        let mut data = Vec::new();
        let mut done = 0;

        // The element count (`start` 0) is one read.
        while done < count.max(1) {
            let elements = if start == 0 { count } else { per_frame.min(count - done) };

            let part = connection.property_read(property, start + done, elements).await.map_err(access_error)?;
            data.extend_from_slice(&part);
            done += elements.max(1);
        }

        Ok(data)
    }

    /// Use the device's write confirmation for verification. The `verify` flag
    /// requires no additional read.
    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        data: &[u8],
        _verify: bool,
    ) -> AccessResult<()> {
        self.keep_registered().await;

        let property = property_address(object, pid)?;

        let element_size = match count {
            0 => 0,
            count => u16::try_from(data.len() / usize::from(count)).unwrap_or(0),
        };

        if self.is_connectionless() {
            // TODO: split connectionless writes as connected ones are split.
            self.bus
                .network_management()
                .property_write(self.address, property, start, count, data)
                .await
                .map_err(access_error)?;

            return Ok(());
        }

        let per_frame = if start == 0 {
            count
        } else {
            elements_per_frame(property, element_size, count, self.apdu.carried()).max(1)
        };

        let connection = self.connection()?;
        let width = usize::from(element_size.max(1));
        let mut done = 0;

        while done < count.max(1) {
            let elements = per_frame.min(count - done).max(1);
            let from = usize::from(done) * width;

            let to = if start == 0 { data.len() } else { (from + usize::from(elements) * width).min(data.len()) };

            connection.property_write(property, start + done, elements, &data[from..to]).await.map_err(access_error)?;
            done += elements;
        }

        if object == ObjectSelector::Index(0) && pid == DEVICE_CONTROL && start == 1 {
            self.verify_mode = data.first().is_some_and(|control| control & VERIFY_MODE != 0);
        }

        Ok(())
    }

    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<Description> {
        self.keep_registered().await;

        let property = property_address(object, pid)?;

        let description = self.connection()?.property_description_read(property).await.map_err(access_error)?;
        if description.is_absent() {
            return Err(AccessError::new(
                AccessErrorKind::ResourceNotFound,
                format!("property {pid} of {object:?} is not described"),
            ));
        }

        Ok(described(&description))
    }

    async fn describe_property_at(&mut self, object_index: u16, property_index: u16) -> AccessResult<Description> {
        self.keep_registered().await;

        let absent = || {
            AccessError::new(
                AccessErrorKind::ResourceNotFound,
                format!("object {object_index} has no property at index {property_index}"),
            )
        };

        // What the service cannot number is not there to be scanned.
        let (Ok(object), Ok(index)) = (u8::try_from(object_index), u8::try_from(property_index)) else {
            return Err(absent());
        };

        let description = self.connection()?.property_description_at(object, index).await.map_err(access_error)?;
        if description.is_absent() {
            return Err(absent());
        }

        Ok(described(&description))
    }

    /// Return the new state from a standard control-property write. An extended
    /// write returns a status code, so read the property separately to obtain its
    /// state.
    async fn control_property(&mut self, object: ObjectSelector, pid: u16, data: &[u8]) -> AccessResult<u8> {
        self.keep_registered().await;

        let property = property_address(object, pid)?;
        let connection = self.connection()?;
        let mut answer = connection.property_write_answer(property, 1, 1, data).await.map_err(access_error)?;

        if matches!(property, PropertyAddress::Extended { .. }) {
            answer = connection.property_read(property, 1, 1).await.map_err(access_error)?;
        }

        answer
            .first()
            .copied()
            .ok_or_else(|| AccessError::new(AccessErrorKind::Failed, "the control property answered no state"))
    }

    /// The reply leads with the device's return code, as the interpreter
    /// expects.
    async fn function_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        data: &[u8],
        read: bool,
    ) -> AccessResult<Vec<u8>> {
        self.keep_registered().await;

        let property = property_address(object, pid)?;

        if self.is_connectionless() {
            let network = self.bus.network_management();
            let result = if read {
                network.function_property_state_read(self.address, property, data).await
            } else {
                network.function_property_command(self.address, property, data).await
            }
            .map_err(access_error)?;
            let mut reply = vec![result.return_code];
            reply.extend_from_slice(&result.data);

            return Ok(reply);
        }

        let connection = self.connection()?;
        let result = if read {
            connection.function_property_state_read(property, data).await
        } else {
            connection.function_property_command(property, data).await
        }
        .map_err(access_error)?;
        let mut reply = vec![result.return_code];
        reply.extend_from_slice(&result.data);

        Ok(reply)
    }

    /// Send the wake command to the RF Medium object using connectionless
    /// management. A slow receiver can miss the command.
    ///
    /// Reuse the device's current connectionless link when available. Otherwise, a
    /// secure credential requires a temporary session for synchronization and the
    /// command. Close it before opening the next device link.
    // TODO: RF Multi. A device on slow reception hears slow frames only.
    // The bus has no interface or media coupler it could tell to send
    // them, so this reaches a device only while it still receives fast.
    async fn keep_fast_reception(&mut self, seconds: u8, credential: &Credential) -> AccessResult<()> {
        self.keep_registered().await;

        let property = property_address(
            ObjectSelector::Type { object_type: RF_MEDIUM_OBJECT, occurrence: 0 },
            pid::rf::RF_BIDIR_TIMEOUT,
        )?;
        let network = self.bus.network_management();
        let own_session = credential.is_secure() && !self.is_connectionless();

        if own_session {
            let under = link_credential(credential)?;

            network.close_session().await.map_err(access_error)?;

            network.open_session_under(self.address, under).await.map_err(datagram_error)?;
        }

        let answer = network.function_property_command(self.address, property, &[seconds]).await;

        if own_session {
            let _ = network.close_session().await;
        }

        match answer.map_err(datagram_error)?.return_code {
            0 => Ok(()),
            code => Err(AccessError::new(
                AccessErrorKind::ControlFailed,
                format!("the device refused to keep receiving fast (return code {code:#04x})"),
            )),
        }
    }

    async fn restart(&mut self) -> AccessResult<()> {
        self.connection()?.restart().await.map_err(access_error)
    }

    async fn master_reset(&mut self, erase_code: u8, channel: u8) -> AccessResult<u16> {
        self.keep_registered().await;

        let erase_code = EraseCode::from(erase_code);
        let acknowledgement = if self.is_connectionless() {
            self.bus.network_management().master_reset(self.address, erase_code, channel).await
        } else {
            self.connection()?.master_reset(erase_code, channel).await
        }
        .map_err(access_error)?;

        Ok(u16::try_from(acknowledgement.process_time.as_secs()).unwrap_or(u16::MAX))
    }

    async fn authorize(&mut self, key: u32) -> AccessResult<u8> {
        self.keep_registered().await;
        self.connection()?.authorize(&key.to_be_bytes()).await.map_err(access_error)
    }

    async fn write_tool_key(&mut self, key: [u8; 16]) -> AccessResult<()> {
        if self.is_connectionless() {
            return self.bus.network_management().write_tool_key(self.address, key).await.map_err(access_error);
        }

        self.connection()?.write_tool_key(key).await.map_err(access_error)
    }

    async fn write_key(&mut self, level: u8, key: u32) -> AccessResult<u8> {
        let confirmed = self.connection()?.key_write(level, &key.to_be_bytes()).await.map_err(access_error)?;
        if confirmed == 0xFF {
            return Err(AccessError::new(
                AccessErrorKind::WriteProtected,
                format!("the device refused the key of level {level}"),
            ));
        }

        Ok(confirmed)
    }

    async fn read_adc(&mut self, channel: u8, count: u8) -> AccessResult<u16> {
        self.keep_registered().await;
        self.connection()?.adc_read(channel, count).await.map_err(|error| analog_error(error, channel))
    }

    async fn delay(&mut self, milliseconds: u32) {
        // A wait is where a registration runs out unnoticed.
        self.keep_registered().await;
        tokio::time::sleep(Duration::from_millis(u64::from(milliseconds))).await;
    }
}

impl InterfaceControl for BusDeviceManagement<'_> {
    fn interface_apdu(&self) -> u16 {
        self.bus.max_apdu().min(LONGEST_APDU)
    }

    fn interface_address(&self) -> Option<IndividualAddress> {
        Some(self.bus.assigned_address())
    }

    fn rf_multi_interface(&self) -> bool {
        self.bus.is_rf_multi()
    }

    /// Set the frame format for subsequent transmissions on an RF Multi interface
    /// ([`KnxBus::set_rf_multi_frames`]). Other interfaces continue using RF Ready
    /// frames.
    async fn set_interface_frames(&mut self, frames: RfFrames) -> AccessResult<()> {
        if !self.bus.is_rf_multi() {
            return Ok(());
        }

        let frames = match frames {
            RfFrames::Ready => crate::bus::RfMultiFrames::Ready,
            RfFrames::Fast => crate::bus::RfMultiFrames::Fast,
            RfFrames::Slow => crate::bus::RfMultiFrames::Slow,
        };

        self.bus
            .set_rf_multi_frames(Some(frames))
            .await
            .map_err(|error| AccessError::new(AccessErrorKind::Failed, error.to_string()))
    }
}

impl CouplerAccess for BusDeviceManagement<'_> {
    /// Set the RF coupler mode with a connectionless function-property command on
    /// its router object. The payload contains a reserved byte, service 00h (write
    /// mode), and a mode byte. Bits 0–2 select fast, slow, and RF Ready
    /// transmission. Bits 3–5 select the corresponding receive formats. Slow
    /// receivers reply fast. Broadcasts cannot use slow frames (AN186 2.3.3.3,
    /// 2.3.3.4).
    // The router object is the one of the RF side, the second, addressed
    // by its type and instance. Unicast is written before broadcast.
    // TODO: three couplers this does not serve. One without extended
    // property services takes the command by the index of that object,
    // which is looked up once. A secured one takes it under its tool key,
    // after a synchronisation. One with an access key takes it on a
    // transport connection that was authorized with the key.
    // TODO: none of this has met a coupler; what one without the control
    // answers is to be seen on one.
    async fn set_rf_coupler_frames(
        &mut self,
        coupler: IndividualAddress,
        unicast: Option<RfFrames>,
        broadcast: Option<RfFrames>,
    ) -> AccessResult<()> {
        const SENDS_FAST: u8 = 0x01;
        const SENDS_SLOW: u8 = 0x02;
        const SENDS_READY: u8 = 0x04;
        const HEARS_FAST: u8 = 0x08;
        const HEARS_READY: u8 = 0x20;
        self.keep_registered().await;

        let controls = [
            (pid::router::RF_MULTI_UNICAST_CONTROL, unicast),
            // A broadcast is never sent slowly.
            (
                pid::router::RF_MULTI_BROADCAST_CONTROL,
                broadcast.map(|frames| match frames {
                    RfFrames::Slow => RfFrames::Fast,
                    other => other,
                }),
            ),
        ];

        for (control, frames) in controls {
            let Some(frames) = frames else { continue };

            let mode = match frames {
                RfFrames::Ready => SENDS_READY | HEARS_READY,
                RfFrames::Fast => SENDS_FAST | HEARS_FAST,
                RfFrames::Slow => SENDS_SLOW | HEARS_FAST,
            };

            let property =
                property_address(ObjectSelector::Type { object_type: ROUTER_OBJECT, occurrence: 1 }, control)?;

            let answer = self
                .bus
                .network_management()
                .function_property_command(coupler, property, &[0x00, 0x00, mode])
                .await
                .map_err(access_error)?;
            if answer.return_code != 0 {
                return Err(AccessError::new(
                    AccessErrorKind::ResourceUnavailable,
                    format!(
                        "coupler {coupler} did not take the RF frame control (return code {:#04x})",
                        answer.return_code
                    ),
                ));
            }
        }

        Ok(())
    }

    /// Probe the coupler with an individually addressed, connectionless descriptor
    /// read. This leaves the bus's transport connection available for the target
    /// device.
    ///
    /// A secure `credential` opens the bus's connectionless session with the
    /// coupler. The bus has one such session, so a target that is itself managed
    /// without a connection keeps it, and the coupler is asked in plaintext. So is
    /// a coupler that does not answer to the key: it may not have been given it
    /// yet.
    async fn connect_coupler(
        &mut self,
        coupler: IndividualAddress,
        credential: &Credential,
    ) -> AccessResult<ConnectionFacts> {
        self.keep_registered().await;

        let under = link_credential(credential)?;
        let network = self.bus.network_management();

        // Whether the coupler is there at all is found out in plaintext, which
        // every coupler answers. An absent one is not kept waiting for.
        let mut descriptor =
            network.device_descriptor_read(coupler, 0).await.map_err(access_error).and_then(|d| mask_of(&d))?;

        if credential.is_secure() && !self.is_connectionless() {
            let secured = async {
                network.open_session_under(coupler, under).await?;
                network.device_descriptor_read(coupler, 0).await
            }
            .await;

            match secured.map_err(access_error).and_then(|d| mask_of(&d)) {
                Ok(stated) => descriptor = stated,
                Err(error) => {
                    log::info!(
                        "coupler {coupler} does not answer under its tool key and is asked in plaintext: {error}"
                    );
                    network.close_session().await.map_err(access_error)?;
                }
            }
        }

        self.coupler = Some(coupler);

        Ok(ConnectionFacts { descriptor, max_apdu: SHORT_FRAME_APDU })
    }

    async fn read_coupler_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        _element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        let coupler =
            self.coupler.ok_or_else(|| AccessError::new(AccessErrorKind::Failed, "no coupler is being asked"))?;
        let property = property_address(object, pid)?;
        self.bus.network_management().property_read(coupler, property, start, count).await.map_err(access_error)
    }

    async fn disconnect_coupler(&mut self) -> AccessResult<()> {
        self.coupler = None;

        // The session is the target's own where that is managed without a
        // connection.
        if self.is_connectionless() {
            return Ok(());
        }

        self.bus.network_management().close_session().await.map_err(access_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_extended_memory_service_reaches_every_space() {
        for space in [Space::Standard, Space::User, Space::LcFilter, Space::LcSlave] {
            assert_eq!(memory_space(space, true), MemorySpace::Extended);
        }

        // Without it each space has its own service.
        assert_eq!(memory_space(Space::Standard, false), MemorySpace::Standard);
        assert_eq!(memory_space(Space::User, false), MemorySpace::User);
        assert_eq!(memory_space(Space::LcFilter, false), MemorySpace::FilterTable);
        assert_eq!(memory_space(Space::LcSlave, false), MemorySpace::Router);
    }

    #[test]
    fn a_service_gets_what_the_frames_carry_less_the_envelope() {
        let envelope = secure::OVERHEAD as u16;

        // A plain connection of long frames leaves them whole to a service.
        let plain = ConnectionApdu { frame: 55, envelope: 0 };
        assert_eq!(plain.carried(), 55);

        // A secured one leaves what the envelope does not take.
        let mut secured = ConnectionApdu { frame: 55, envelope };
        assert_eq!(secured.carried(), 55 - envelope);

        // A route that carries less narrows the frames; the envelope stays.
        secured.narrow(40);
        assert_eq!(secured, ConnectionApdu { frame: 40, envelope });
        assert_eq!(secured.carried(), (40 - envelope).max(SHORT_FRAME_APDU));

        // Neither the frames nor what a service gets fall below the
        // standard length.
        secured.narrow(10);
        assert_eq!(secured.frame, SHORT_FRAME_APDU);
        assert_eq!(secured.carried(), SHORT_FRAME_APDU);
        assert_eq!(ConnectionApdu::SHORT.carried(), SHORT_FRAME_APDU);
    }

    #[test]
    fn frames_carry_what_a_short_apdu_holds() {
        assert_eq!(DeviceConnection::memory_payload(MemorySpace::Standard, 15), 12);
        assert_eq!(DeviceConnection::memory_payload(MemorySpace::Extended, 15), 10);

        let indexed = PropertyAddress::Indexed { object_index: 1, property_id: 23 };

        assert_eq!(DeviceConnection::property_payload(indexed, 15), 10);

        // Fourteen 2-octet elements go five to a frame; one element of any
        // width and unknown widths stay whole.
        assert_eq!(elements_per_frame(indexed, 2, 14, 15), 5);
        assert_eq!(elements_per_frame(indexed, 10, 1, 15), 1);
        assert_eq!(elements_per_frame(indexed, 0, 14, 15), 14);
        assert_eq!(elements_per_frame(indexed, 30, 3, 15), 1);
    }

    #[test]
    fn long_frames_carry_no_more_than_a_service_counts() {
        // A 55-octet APDU carries 52 octets of standard memory.
        assert_eq!(DeviceConnection::memory_payload(MemorySpace::Standard, 55), 52);

        // The longest APDU still stops at each service's count field.
        assert_eq!(DeviceConnection::memory_payload(MemorySpace::Standard, 254), 63);
        assert_eq!(DeviceConnection::memory_payload(MemorySpace::User, 254), 15);

        // An indexed property request names at most 15 elements.
        let indexed = PropertyAddress::Indexed { object_index: 1, property_id: 23 };

        assert_eq!(elements_per_frame(indexed, 2, 100, 254), 15);
        assert_eq!(elements_per_frame(indexed, 2, 100, 55), 15);
        assert_eq!(elements_per_frame(indexed, 10, 100, 55), 5);
    }

    #[test]
    fn occurrences_count_from_zero_and_instances_from_one() {
        let address = property_address(ObjectSelector::Type { object_type: 11, occurrence: 0 }, 92).unwrap();

        assert_eq!(address, PropertyAddress::Extended {
            object_type: InterfaceObjectType::from(11),
            object_instance: 1,
            property_id: 92
        });
        assert!(property_address(ObjectSelector::Index(300), 1).is_err());
    }

    #[test]
    fn bus_failures_map_onto_load_control_causes() {
        let kind = |error| access_error(error).kind;

        assert_eq!(
            kind(BusError::PropertyValueUnavailable { object_index: 1, property_id: 2 }),
            AccessErrorKind::ResourceUnavailable
        );
        assert_eq!(kind(BusError::DeviceError(0xFB)), AccessErrorKind::WriteProtected);
        assert_eq!(kind(BusError::DeviceError(0xFD)), AccessErrorKind::ResourceUnavailable);
        assert_eq!(kind(BusError::DeviceError(0xF8)), AccessErrorKind::ValueVoid);
        assert_eq!(kind(BusError::VerifyMismatch { address: 0x4000 }), AccessErrorKind::VerificationMismatch);
        assert_eq!(kind(BusError::SecuritySyncTimeout), AccessErrorKind::NoSecureResponse);
        assert_eq!(kind(BusError::Timeout), AccessErrorKind::Failed);
    }

    #[test]
    fn a_link_nothing_answers_is_a_device_that_is_not_there() {
        let kind = |error| link_error(error).kind;
        let absent = IndividualAddress::new(1, 1, 23);

        assert_eq!(kind(BusError::Timeout), AccessErrorKind::DeviceNotFound);
        assert_eq!(kind(BusError::NegativeConfirmation), AccessErrorKind::DeviceNotFound);
        assert_eq!(kind(BusError::TransportConnectFailed(absent)), AccessErrorKind::DeviceNotFound);

        // A device that closes the connection is there, and the bus itself
        // failing says nothing about the device.
        assert_eq!(kind(BusError::TransportClosed), AccessErrorKind::Failed);
        assert_eq!(kind(BusError::Disconnected), AccessErrorKind::Failed);
    }

    #[test]
    fn a_channel_that_a_device_does_not_have_is_an_answer() {
        assert_eq!(analog_error(BusError::DeviceError(0), 9).kind, AccessErrorKind::ResourceUnavailable);
        assert_eq!(analog_error(BusError::Timeout, 9).kind, AccessErrorKind::Failed);
    }

    #[tokio::test]
    async fn a_task_bounds_how_much_memory_one_service_carries() {
        let (bus, _commands) = KnxBus::scripted(crate::ConnectorInfo::new(IndividualAddress::new(1, 1, 250), 254));
        let mut device = BusDeviceManagement::new(&bus, IndividualAddress::new(1, 1, 23));

        // A connection of long frames carries what fits them.
        device.apdu = ConnectionApdu { frame: 55, envelope: 0 };
        let fitting = device.memory_chunk(MemorySpace::Standard);

        assert!(fitting > 12, "{fitting}");

        // Bounded, a service carries 12 octets by whichever memory
        // service.
        device.limit_memory_services(Some(12));

        assert_eq!(device.memory_chunk(MemorySpace::Standard), 12);
        assert_eq!(device.memory_chunk(MemorySpace::Extended), 12);
        assert_eq!(device.memory_chunk(MemorySpace::User), 12);

        // A connection whose frames take less than the bound is not widened.
        let short = DeviceConnection::memory_payload(MemorySpace::Standard, SHORT_FRAME_APDU);
        device.limit_memory_services(Some(20));
        device.apdu = ConnectionApdu::SHORT;

        assert!(short < 20, "{short}");
        assert_eq!(device.memory_chunk(MemorySpace::Standard), short);

        // The bound is the task's to lift again.
        device.apdu = ConnectionApdu { frame: 55, envelope: 0 };
        device.limit_memory_services(None);

        assert_eq!(device.memory_chunk(MemorySpace::Standard), fitting);
    }
}
