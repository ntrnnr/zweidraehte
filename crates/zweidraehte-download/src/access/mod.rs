//! Device-management services used by the download engine to execute load
//! procedures.
//!
//! The management traits distinguish three recipients.
//!
//! | Trait | Receiver |
//! | --- | --- |
//! | [`DeviceManagement`] | The device, and the connection to it |
//! | [`InterfaceControl`] | The tool's own interface to the bus |
//! | [`CouplerAccess`] | A coupler on the way to the device |
//!
//! [`DeviceManagement`] exposes memory and property transfers, load-state controls,
//! function properties and restarts. The interpreter selects services, element
//! widths, verification and write optimizations. Implementations translate requests
//! into bus telegrams or handle them in memory for tests.
//!
//! A task uses [`ToolAccess`] to combine target management, local interface control
//! and coupler access. Together these provide the transfer limits on the route from
//! the tool to the device.
//!
//! The traits are async without requiring `Send`, so the crate needs no
//! runtime; an implementation may block inside its futures.

use std::fmt;

use zweidraehte_proto::address::IndividualAddress;

mod network;
mod reception;
mod rf_way;

pub use network::{LocalConnection, LocalInterface, NetworkConfiguration, ProgrammingModeDevice, ProgrammingModeScan};
pub(crate) use reception::FastReception;
pub use rf_way::RfFrames;
pub(crate) use rf_way::{RfWay, Tool};
/// The domain address types [`NetworkConfiguration`] writes, so that an
/// implementation needs no dependency of its own on the protocol crate.
pub use zweidraehte_proto::messages::apdu::device::{IpDomainAddress, OpenMediumDomainAddress, SerialDomainAddress};

/// An absolute memory space a memory service addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemorySpace {
    Standard,
    User,
    /// Line-coupler slave memory.
    LcSlave,
    /// Line-coupler filter-table memory.
    LcFilter,
}

/// An interface object, by index or by type and occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectSelector {
    Index(u16),
    Type { object_type: u16, occurrence: u16 },
}

/// Device capabilities reported when a management connection opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionFacts {
    /// Device descriptor type 0, the mask version.
    pub descriptor: u16,
    /// The largest APDU the connection carries.
    pub max_apdu: u16,
}

/// A property description as the device reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertyDescription {
    pub property_id: u16,
    pub pdt: u8,
    pub max_elements: u16,
    pub writable: bool,
    /// The access level a read takes, of the four bits the description has.
    pub read_level: u8,
    /// The access level a write takes.
    pub write_level: u8,
}

/// Why a management service failed.
///
/// The kinds are the outcome categories load controls distinguish in their
/// error handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessErrorKind {
    /// The device denied access to the resource.
    ResourceUnavailable,
    /// The resource exists, but an extended property service reported “data void”.
    /// Treat this like [`Self::ResourceUnavailable`] unless the procedure explicitly
    /// permits that response to a write.
    ValueVoid,
    /// The resource is write protected.
    WriteProtected,
    /// Read-back after a verified write differs.
    VerificationMismatch,
    /// The function or control did not succeed.
    ControlFailed,
    /// The device has no such object or property. Raised by the lookup that
    /// precedes a service, never by the service itself.
    ResourceNotFound,
    /// A secured connection got no answer to its synchronisation: the key
    /// is not the device's, or the device is not reachable.
    NoSecureResponse,
    /// The device with this serial number holds the key, but continues at
    /// the sequence number `reported`, below one it has already sent. Its
    /// answers count as replays until the user accepts the lower number.
    SequenceNumberBehind { serial: [u8; 6], reported: u64 },
    /// No device answered at the target address during
    /// [`DeviceManagement::connect`]. A timeout after connection setup is a service
    /// failure and does not establish that the device is absent.
    DeviceNotFound,
    /// A connectionless request received no reply.
    /// [`DeviceManagement::keep_fast_reception`] uses this when the receiver may
    /// have missed the frame.
    Unanswered,
    /// The device answered a memory read without the memory. The services say
    /// so for the whole of a request, of which it may have had a part. For a
    /// load this is a failure like [`Self::Failed`].
    MemoryRefused,
    /// Any other negative response or transport failure.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessError {
    pub kind: AccessErrorKind,
    pub message: String,
}

impl AccessError {
    pub fn new(kind: AccessErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

impl fmt::Display for AccessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AccessError {}

pub type AccessResult<T> = Result<T, AccessError>;

/// How a connection to the device is secured.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum Credential {
    /// Plain management.
    #[default]
    Plain,
    /// Data Secure management using a tool key or FDSK. When supplied, the serial
    /// number identifies the device's sequence counters.
    Secure { key: zweidraehte_util::secret::SecretBytes, serial: Option<[u8; 6]> },
}

impl Credential {
    /// Data Secure management under `key`.
    pub fn secure(key: [u8; 16], serial: Option<[u8; 6]>) -> Self {
        Self::Secure { key: zweidraehte_util::secret::SecretBytes::from(key), serial }
    }

    pub fn is_secure(&self) -> bool {
        matches!(self, Self::Secure { .. })
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain => formatter.write_str("Plain"),
            Self::Secure { serial, .. } => {
                formatter.debug_struct("Secure").field("key", &"[REDACTED]").field("serial", serial).finish()
            }
        }
    }
}

/// Management services and transfer limits for a single device.
///
/// The tool reaches a device through its interface and past the couplers
/// on the way. Those are two more things it talks to, and each has a trait
/// of its own: [`InterfaceControl`] and [`CouplerAccess`]. An access that
/// has all three is a [`ToolAccess`], which is what a task works through.
///
/// Memory services name whether they use the extended (32-bit address)
/// variant; a type-addressed property service is the extended property
/// service by definition. Transfers larger than one frame are split by the
/// implementation, which knows the connection's frame size.
///
/// Objects are found by the interpreter itself (IO list, then a scan of
/// object types), so there is no discovery service.
#[allow(async_fn_in_trait)]
pub trait DeviceManagement {
    /// Open a management link for `credential`. Initial identification requests can
    /// use plaintext before [`synchronize`](Self::synchronize) establishes the
    /// secure channel.
    ///
    /// Where nothing answers at the device's address the failure is
    /// [`AccessErrorKind::DeviceNotFound`], which a task may report as a
    /// finding about the installation instead of as its own failure.
    async fn connect(&mut self, connectionless: bool, credential: &Credential) -> AccessResult<ConnectionFacts>;

    async fn disconnect(&mut self) -> AccessResult<()>;

    /// Return whether a link is open after [`connect`](Self::connect) and before
    /// [`disconnect`](Self::disconnect). Tasks use this to close an outstanding link
    /// during error cleanup.
    fn is_connected(&self) -> bool;

    /// Secure the open connection under the credential it was opened
    /// with, agreeing on its sequence numbers; everything after goes out
    /// secured. A device that does not hold the credential's key leaves
    /// this unanswered: [`AccessErrorKind::NoSecureResponse`]. Nothing
    /// happens on a plain connection, or on one already secured.
    async fn synchronize(&mut self) -> AccessResult<()>;

    /// Read `count` octets of memory at `address`.
    ///
    /// `extended` asks for the extended memory service, which addresses all
    /// of a device's memory by one number: `space` is then not sent, whatever
    /// it names, and tells only where the range lies for the caller that
    /// falls back to the service of that space. Without `extended` the
    /// service is the one of `space`: the coupler spaces have their own.
    async fn read_memory(
        &mut self,
        space: MemorySpace,
        address: u32,
        count: u32,
        extended: bool,
    ) -> AccessResult<Vec<u8>>;

    /// Write `data` to memory at `address`; `space` and `extended` as for
    /// [`read_memory`](Self::read_memory).
    async fn write_memory(
        &mut self,
        space: MemorySpace,
        address: u32,
        data: &[u8],
        verify: bool,
        extended: bool,
    ) -> AccessResult<()>;

    /// Read elements `start..start + count`; element 0 is the element count.
    /// `element_size` is the width of one element in octets, 0 when the
    /// caller does not know it; an implementation splits a read that does
    /// not fit one frame by it. A read of one element is never split.
    async fn read_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        element_size: u16,
    ) -> AccessResult<Vec<u8>>;

    async fn write_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        start: u16,
        count: u16,
        data: &[u8],
        verify: bool,
    ) -> AccessResult<()>;

    async fn describe_property(&mut self, object: ObjectSelector, pid: u16) -> AccessResult<PropertyDescription>;

    /// Describe the property at `property_index` of the object, whichever it
    /// is, to find out what properties the object has. Behind the last one this
    /// fails as [`AccessErrorKind::ResourceNotFound`].
    ///
    /// No load asks for this. The default fails in another way, so that an
    /// implementation without it does not pass for a device without properties.
    async fn describe_property_at(
        &mut self,
        object_index: u16,
        property_index: u16,
    ) -> AccessResult<PropertyDescription> {
        Err(AccessError::new(
            AccessErrorKind::Failed,
            format!("property index {property_index} of object {object_index} cannot be looked up"),
        ))
    }

    /// Write a control property (load state control); returns its state.
    async fn control_property(&mut self, object: ObjectSelector, pid: u16, data: &[u8]) -> AccessResult<u8>;

    /// Invoke (`read == false`) or read a function property.
    async fn function_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
        data: &[u8],
        read: bool,
    ) -> AccessResult<Vec<u8>>;

    /// Ask the device, which receives slowly in RF Multi, to receive fast
    /// for `seconds`: the function property command on the bidirectional
    /// mode time-out of its RF Medium object (object type 19, PID 60;
    /// 03_05_01 4.15.10, AN202), sent without a connection and secured as
    /// `credential` says.
    ///
    /// A device that runs on slow reception hears nothing else a tool
    /// sends, so a task sends this before each connection it opens, and
    /// once more with a short time when the connection is closed, after
    /// which the device goes back to slow reception by itself. It needs no
    /// open connection and leaves an open one as it is.
    ///
    /// A command nothing answered fails as
    /// [`AccessErrorKind::Unanswered`].
    // TODO: RF Multi. The command has to reach a device that still
    // listens for slow frames, which takes an interface or a media
    // coupler that is told to send them; this access names neither.
    async fn keep_fast_reception(&mut self, seconds: u8, credential: &Credential) -> AccessResult<()>;

    async fn restart(&mut self) -> AccessResult<()>;

    /// Returns the restart time in seconds the device reports.
    async fn master_reset(&mut self, erase_code: u8, channel: u8) -> AccessResult<u16>;

    async fn authorize(&mut self, key: u32) -> AccessResult<u8>;

    /// Replace the device's tool key on the active secure connection. Continue using
    /// the new key on this connection and supply it when opening subsequent links.
    async fn write_tool_key(&mut self, key: [u8; 16]) -> AccessResult<()>;

    /// Set the access key of `level`; returns the level the device
    /// confirms.
    async fn write_key(&mut self, level: u8, key: u32) -> AccessResult<u8>;

    async fn read_adc(&mut self, channel: u8, count: u8) -> AccessResult<u16>;

    /// Wait without addressing the device.
    async fn delay(&mut self, milliseconds: u32);

    /// Attempt to switch to direct KNXnet/IP device management for the device
    /// identified by `serial`, using `credential`. Return true if subsequent
    /// services use that connection and no longer traverse the couplers.
    ///
    /// Asked once a device's network configuration is loaded and it has
    /// restarted on it, with no connection open. The default stays.
    async fn switch_to_direct(&mut self, serial: [u8; 6], credential: &Credential) -> bool {
        let _ = (serial, credential);
        false
    }

    /// Limit outgoing APDUs to `max_apdu` bytes: what the way to the device
    /// passes, or what a failed extended service falls back to. Return the
    /// resulting service payload limit, accounting for the security envelope. An
    /// implementation that splits transfers into frames sizes them by the new
    /// limit from then on.
    ///
    /// Required of every implementation, a wrapper around another included:
    /// with a default that changes nothing, a wrapper that does not pass the
    /// call on sends frames the way to the device does not carry. An
    /// implementation that splits nothing returns `max_apdu`.
    fn limit_apdu(&mut self, max_apdu: u16) -> u16;

    /// Current maximum service APDU size, if it has changed since
    /// [`ConnectionFacts`] was returned. A live connection can fall back to shorter
    /// frames.
    fn carried_apdu(&self) -> Option<u16> {
        None
    }

    /// Size in bytes of the security envelope added to a service APDU, or zero for
    /// plaintext. Connection capabilities report the size available inside the
    /// envelope.
    fn envelope(&self) -> u16 {
        0
    }

    /// Carry at most `octets` of memory in one memory service, on the open
    /// connection and every later one, however long a frame they carry;
    /// `None` lifts the limit. A task says this once it knows the device:
    /// a device whose mask has no long memory services answers them
    /// wrongly although its connection may carry long frames for other
    /// services, and so do a few products on masks that have them.
    ///
    /// It is the implementation's to honour because the implementation
    /// splits a transfer into services. The default splits as before.
    fn limit_memory_services(&mut self, _octets: Option<u16>) {}

    /// Take a frame to this device as sent although the bus reported no
    /// acknowledgement for it, from now on. A few products do not
    /// acknowledge frames they nevertheless act on; without this their
    /// connection fails as it opens. Said before the first connection.
    /// The default changes nothing.
    async fn accept_unacknowledged_frames(&mut self) {}
}

/// Local bus interface capabilities and controls used by a programming task.
///
/// Every method has a default: an interface that says nothing of itself
/// sends the longest frames from an address nobody knows, and is no RF
/// Multi interface.
#[allow(async_fn_in_trait)]
pub trait InterfaceControl {
    /// The longest APDU the interface sends,
    /// known without a connection. The default is the longest an extended
    /// frame carries.
    fn interface_apdu(&self) -> u16 {
        254
    }

    /// Individual address the interface uses for transmission, if known.
    fn interface_address(&self) -> Option<IndividualAddress> {
        None
    }

    /// Whether this interface can select its RF Multi frame format using
    /// [`Self::set_interface_frames`]. Other RF interfaces use Ready frames (AN186
    /// §1.3.2.1). The default returns false.
    fn rf_multi_interface(&self) -> bool {
        false
    }

    /// Select `frames` for subsequent RF Multi transmissions and reception,
    /// including broadcasts and coupler commands, until the next call. Only
    /// interfaces reporting [`Self::rf_multi_interface`] use this setting. The
    /// default sends no command.
    // A cEMI RF Multi interface takes the kind with every frame, as the
    // cEMI additional information 08h (AN186 3.1.7).
    async fn set_interface_frames(&mut self, frames: RfFrames) -> AccessResult<()> {
        let _ = frames;
        Ok(())
    }
}

/// The couplers between the tool and a device.
///
/// They are asked for the device's sake: how long a frame its connection
/// may carry is what the couplers on its way pass on, and an RF media
/// coupler has to be told in which kind of frames to send to it. Each is
/// reached while the device's own connection stays as it is.
#[allow(async_fn_in_trait)]
pub trait CouplerAccess {
    /// Set the RF coupler's unicast and broadcast frame modes. A `None` argument
    /// preserves that mode. Write the router object's function properties (type 6,
    /// PIDs 79 and 114, AN186 §2.3.3.3) without opening a connection to the
    /// downstream device. The selected modes remain active on the coupler.
    ///
    /// A coupler that has no such control fails as
    /// [`AccessErrorKind::ResourceUnavailable`]. With both `None` nothing
    /// is sent.
    async fn set_rf_coupler_frames(
        &mut self,
        coupler: IndividualAddress,
        unicast: Option<RfFrames>,
        broadcast: Option<RfFrames>,
    ) -> AccessResult<()>;

    /// Query `coupler` while keeping the target's transport connection open. A
    /// secured coupler withholds its mask and its router object from plaintext
    /// requests, so it is queried under `credential`. One that does not answer to
    /// it is still queried in plaintext, and may then report
    /// [`LOCKED_MASK_VERSION`](crate::profile::LOCKED_MASK_VERSION). The default implementation provides no coupler
    /// access.
    async fn connect_coupler(
        &mut self,
        coupler: IndividualAddress,
        credential: &Credential,
    ) -> AccessResult<ConnectionFacts> {
        let _ = credential;
        Err(AccessError::new(AccessErrorKind::Failed, format!("no access to coupler {coupler}")))
    }

    /// [`read_property`](Self::read_property) on the coupler opened last.
    async fn read_coupler_property(
        &mut self,
        _object: ObjectSelector,
        _pid: u16,
        _start: u16,
        _count: u16,
        _element_size: u16,
    ) -> AccessResult<Vec<u8>> {
        Err(AccessError::new(AccessErrorKind::Failed, "no coupler is open"))
    }

    /// [`describe_property`](Self::describe_property) on the coupler opened
    /// last. The default finds no description, which leaves a property's
    /// type to what Master Data declares.
    async fn describe_coupler_property(
        &mut self,
        object: ObjectSelector,
        pid: u16,
    ) -> AccessResult<PropertyDescription> {
        Err(AccessError::new(
            AccessErrorKind::ResourceNotFound,
            format!("property {pid} of the coupler's {object:?} is not described"),
        ))
    }

    /// End the access [`connect_coupler`](Self::connect_coupler) opened.
    async fn disconnect_coupler(&mut self) -> AccessResult<()> {
        Ok(())
    }
}

/// Device, interface and coupler services available to a task.
///
/// Nothing implements this by hand; whatever is all three is one.
pub trait ToolAccess: DeviceManagement + InterfaceControl + CouplerAccess {}

impl<T: DeviceManagement + InterfaceControl + CouplerAccess> ToolAccess for T {}
