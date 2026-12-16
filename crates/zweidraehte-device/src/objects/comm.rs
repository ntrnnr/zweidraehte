use core::cell::RefCell;

use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};
use zweidraehte_proto::dpt::DatapointType;
use zweidraehte_proto::messages::knx::RequiredSecurity;
use zweidraehte_proto::security::GoSecurityFlags;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
/// Status of a communication object
///
/// Defined in KNX 03/04/01 3.2 - Communication flags
///
/// BCU1/BCU2 flag byte format:
/// - Bit 6: Idle indicator (1 = idle, 0 = transmitting)
/// - Bit 3: Update flag
/// - Bit 2: Read request pending
/// - Bit 1: Write/Transmit request pending
/// - Bit 0: Error flag (1 = error, 0 = ok)
#[derive(Default)]
pub enum ComObjectStatus {
    /// Object was updated remotely (0x48)
    Updated,

    /// Read request pending (0x44).
    ///
    /// Set after the `A_GroupValue_Read` went out on the bus. The object
    /// stays in this state until a `GroupValue_Response` arrives
    /// (transitioning to `Updated`) or until the application resets it.
    ReadRequest,

    /// Read request waiting for the application layer to transmit it
    /// (0x07: transmit request and read request).
    ///
    /// This is the read counterpart of [`WriteRequest`](Self::WriteRequest).
    /// It is distinct from [`ReadRequest`](Self::ReadRequest) because the
    /// application layer transmits every object it finds in a request
    /// state: if a sent read also stayed in the queued state, the layer
    /// would send it again on every pass.
    ReadQueued,

    /// Read request failed (transmission error or disabled) (0x45)
    ReadRequestError,

    /// Write request waiting for the application layer to transmit it
    /// (0x03: transmit request)
    WriteRequest,

    /// Write request failed (transmission error or disabled) (0x41)
    WriteRequestError,

    /// Read or Write request is currently handled (0x02)
    Busy,

    /// Object is idle (0x40)
    IdleOk,

    /// Object encountered an error during last requested bus transaction (0x41)
    IdleError,

    /// Object is currently uninitialized
    #[default]
    Uninitialized,
}

impl ComObjectStatus {
    /// Convert status to a BCU1-style flags byte.
    ///
    /// Format (8 bits):
    /// - Bit 6: Idle indicator (1 = idle, 0 = transmitting)
    /// - Bit 3: Update flag
    /// - Bit 2: Read request pending
    /// - Bits 1-0: Transmission status: `00` idle/OK, `01` idle/error,
    ///   `10` transmitting, `11` transmit request
    ///
    /// The low nibble is the GO Status that Group Object Diagnostics
    /// reports (03/05/01 §4.8.1.1.6, Table 33).
    ///
    /// Common values:
    /// - 0x40: IdleOk
    /// - 0x41: IdleError
    /// - 0x02: Busy (transmitting)
    /// - 0x03: WriteRequest (waiting for transmission)
    /// - 0x44: ReadRequest pending (idle)
    /// - 0x07: ReadQueued (read waiting for transmission)
    /// - 0x48: Updated
    pub fn to_flags_byte(&self) -> u8 {
        match self {
            ComObjectStatus::IdleOk => 0x40,            // Idle, OK
            ComObjectStatus::IdleError => 0x41,         // Idle, Error
            ComObjectStatus::Busy => 0x02,              // Transmitting (not idle)
            ComObjectStatus::WriteRequest => 0x03,      // Transmit request (not idle)
            ComObjectStatus::WriteRequestError => 0x41, // Idle, Error (write failed)
            ComObjectStatus::ReadRequest => 0x44,       // Idle + Read request pending
            ComObjectStatus::ReadQueued => 0x07,        // Transmit request + Read request (not idle)
            ComObjectStatus::ReadRequestError => 0x45,  // Idle + Read request pending + Error
            ComObjectStatus::Updated => 0x48,           // Idle + Updated
            ComObjectStatus::Uninitialized => 0x40,     // Treat as IdleOk
        }
    }

    /// Create status from a BCU1-style flags byte.
    ///
    /// Format (8 bits):
    /// - Bit 7: Set command (when writing, 1 = set flags, 0 = clear/read)
    /// - Bit 6: Idle indicator (ignored when parsing)
    /// - Bit 3: Update flag
    /// - Bit 2: Read request pending
    /// - Bits 1-0: Transmission status (bit 1 set: transmitting or
    ///   transmit request, both read as a request)
    ///
    /// This is a **best-effort** inverse of [`to_flags_byte`](Self::to_flags_byte):
    /// the BCU1 byte cannot represent every
    /// status variant distinctly, so three variants do not round-trip:
    ///
    /// - `Busy` (`0x02`, transmitting) parses back as `WriteRequest`,
    /// - `WriteRequestError` parses back as `IdleError` (encodes `0x41`),
    /// - `Uninitialized` parses back as `IdleOk` (encodes `0x40`;
    ///   "uninitialized" is a device-local notion with no flag bit).
    ///
    /// All other variants — including `ReadRequestError` (`0x45`,
    /// read-request bit + error bit) — round-trip exactly.
    pub fn from_flags_byte(flags: u8) -> Self {
        // Check special flags first (read request and update take priority)
        if flags & 0x04 != 0 {
            // Read request pending. A transmit request alongside it means
            // the read still has to go out; otherwise bit 0
            // distinguishes the error variant.
            if flags & 0x02 != 0 {
                ComObjectStatus::ReadQueued
            } else if flags & 0x01 != 0 {
                ComObjectStatus::ReadRequestError
            } else {
                ComObjectStatus::ReadRequest
            }
        } else if flags & 0x08 != 0 {
            ComObjectStatus::Updated
        } else if flags & 0x02 != 0 {
            // Write/Transmit request pending
            ComObjectStatus::WriteRequest
        } else if flags & 0x01 != 0 {
            ComObjectStatus::IdleError
        } else {
            ComObjectStatus::IdleOk
        }
    }

    /// Check if the object is idle (not transmitting).
    ///
    /// Returns true if the object can accept a new write/read request.
    /// Returns false if a transmission is in progress.
    pub fn is_idle(&self) -> bool {
        // Bit 6 of the flags byte is the idle indicator (1 = idle, 0 = transmitting)
        self.to_flags_byte() & 0x40 != 0
    }
}

/// A trait for communication object values to abstract over different DatapointTypes.
///
/// The `Unaligned` bound guarantees that values of this type can be safely
/// constructed from and cast to a byte buffer at **any** address. This is
/// required by `ComObjectStorage::as_typed` and `TypedComObj::get`, which
/// reinterpret a `[u8; N]` buffer (no alignment guarantee) as a `&T`. Without
/// `Unaligned`, the cast could be undefined behaviour on architectures where
/// misaligned loads trap (e.g. ARMv6-M, some RISC-V variants).
///
/// The `FromBytes` bound makes the read direction (`as_typed`, `TypedComObj::get`)
/// sound: every bit pattern that can arrive on the bus is a valid `T`. Bus data
/// originates from untrusted remote devices, so accepting any byte sequence is
/// both correct (the device interprets it as whatever bit pattern it is) and safe
/// (no undefined behaviour from invalid bit patterns in `T`).
pub trait ComObjectValueType: Clone + Default + AsRef<[u8]> + AsMut<[u8]> + Sized + Unaligned + FromBytes {}

// Implement the trait for all DatapointType instances.
// DatapointType<PDT, MAIN, SUB> delegates to PDT for AsRef/AsMut; the
// Unaligned and FromBytes bounds propagate naturally from PDT.
impl<T, const MAIN: u16, const SUB: u16> ComObjectValueType for DatapointType<T, MAIN, SUB>
where
    T: Clone + Default,
    DatapointType<T, MAIN, SUB>: Clone + Default + AsRef<[u8]> + AsMut<[u8]> + Unaligned + FromBytes,
{
}

/// Generic communication object with value of type T
pub struct ComObject<T: ComObjectValueType> {
    /// The actual value
    pub value: T,

    /// Status byte containing transmission state and flags
    pub status: ComObjectStatus,
}

impl<T: ComObjectValueType> ComObject<T> {
    pub fn new(value: T) -> Self {
        Self { value, status: ComObjectStatus::default() }
    }
}

pub struct ComObjectInfo<'a> {
    pub status: &'a ComObjectStatus,
    pub value: &'a [u8],
}

// ============================================================================
// Multi-Ref Communication Object Storage
// ============================================================================

/// Raw byte storage for multi-ref communication objects.
///
/// This type is used when a communication object can have multiple DPT interpretations
/// (via ComObjectRefs). The size is auto-derived by the proc macro from the maximum
/// size across all ref DPT types.
///
/// `[u8; SIZE]` is trivially `Unaligned` (alignment 1) and `FromBytes` (all byte
/// patterns are valid), so `ComObjectStorage` satisfies the `ComObjectValueType`
/// bounds unconditionally.
///
/// # Example
///
/// A comm object with refs for `DPT_Switch` (1 byte), `DPT_Scaling` (1 byte),
/// `DPT_Value_Temp` (2 bytes), and `DPT_Colour_RGB` (3 bytes) would use
/// `ComObjectStorage<3>` since 3 is the maximum size.
#[derive(Clone, Copy, FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct ComObjectStorage<const SIZE: usize> {
    data: [u8; SIZE],
}

impl<const SIZE: usize> Default for ComObjectStorage<SIZE> {
    fn default() -> Self {
        Self { data: [0u8; SIZE] }
    }
}

impl<const SIZE: usize> AsRef<[u8]> for ComObjectStorage<SIZE> {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl<const SIZE: usize> AsMut<[u8]> for ComObjectStorage<SIZE> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl<const SIZE: usize> ComObjectValueType for ComObjectStorage<SIZE> {}

impl<const SIZE: usize> ComObjectStorage<SIZE> {
    /// Create a new storage with zeroed data.
    pub const fn new() -> Self {
        Self { data: [0u8; SIZE] }
    }

    /// Get the raw data bytes.
    pub fn data(&self) -> &[u8; SIZE] {
        &self.data
    }

    /// Get the raw data bytes mutably.
    pub fn data_mut(&mut self) -> &mut [u8; SIZE] {
        &mut self.data
    }

    /// Interpret the storage as a typed reference.
    ///
    /// `T` must implement [`zerocopy::Unaligned`] and [`FromBytes`]:
    /// - `Unaligned` ensures that casting a `[u8; SIZE]` buffer (alignment 1) to `&T`
    ///   is well-defined on all target architectures.
    /// - `FromBytes` ensures that every bus-received bit pattern is a valid `T`.
    ///
    /// # Panics
    ///
    /// Panics if `size_of::<T>() > SIZE`.
    #[inline]
    pub fn as_typed<T: Unaligned + FromBytes>(&self) -> &T {
        assert!(core::mem::size_of::<T>() <= SIZE, "T does not fit in ComObjectStorage");
        // SAFETY: Unaligned removes the alignment precondition; FromBytes guarantees
        // every bit pattern is a valid T.  The byte slice has at least size_of::<T>()
        // bytes, enforced in every build by the assertion above.
        unsafe { &*(self.data.as_ptr() as *const T) }
    }

    /// Interpret the storage as a mutable typed reference.
    ///
    /// Same requirements as [`as_typed`](Self::as_typed).
    ///
    /// # Panics
    ///
    /// Panics if `size_of::<T>() > SIZE`.
    #[inline]
    pub fn as_typed_mut<T: Unaligned + FromBytes>(&mut self) -> &mut T {
        assert!(core::mem::size_of::<T>() <= SIZE, "T does not fit in ComObjectStorage");
        // SAFETY: Same as as_typed; mut variant adds that the exclusive borrow prevents
        // aliasing and that writing any bit pattern (valid by FromBytes) into the buffer
        // is sound.
        unsafe { &mut *(self.data.as_mut_ptr() as *mut T) }
    }

    /// Write a typed value into the storage by copying its byte representation.
    ///
    /// This is a plain byte copy and requires no unsafe: `value.as_ref()` provides a
    /// well-defined `&[u8]` slice that is copied into the internal buffer.
    #[inline]
    pub fn write_typed<T: AsRef<[u8]>>(&mut self, value: &T) {
        let bytes = value.as_ref();
        debug_assert!(bytes.len() <= SIZE, "T does not fit in ComObjectStorage");
        self.data[..bytes.len()].copy_from_slice(bytes);
    }
}

/// Typed wrapper for accessing a communication object with a specific DPT type.
///
/// This struct provides type-safe access to a comm object's value when you know
/// which DPT interpretation is active (e.g., from a selector parameter). The const
/// generic `INDEX` carries the ASAP index for use with stack operations.
///
/// # Usage
///
/// ```rust,ignore
/// // Generated by the EtsComObjects macro when matching on a selector:
/// match params.button_mode.comm_objects(&mut comm_objs) {
///     ButtonModeSelectorObjs::Switch { mut output, status } => {
///         // output is TypedComObj<'_, DPT_Switch, 1>
///         let current = output.get().value();
///         output.set(DPT_Switch::from(!current));
///
///         // Use the index with stack methods
///         stack.update_object(TypedComObj::<_, 1>::index(), output.get());
///     },
///     // ...
/// }
/// ```
pub struct TypedComObj<'a, T: ComObjectValueType, const INDEX: u16> {
    storage: &'a mut [u8],
    status: &'a mut ComObjectStatus,
    _phantom: core::marker::PhantomData<T>,
}

impl<'a, T: ComObjectValueType, const INDEX: u16> TypedComObj<'a, T, INDEX> {
    /// Create a new typed comm object wrapper.
    ///
    /// The `ComObjectValueType` supertrait bounds (`Unaligned` + `FromBytes`) make the
    /// pointer cast in `get()` / `get_mut()` sound without additional preconditions on
    /// alignment or bit-pattern validity.
    ///
    /// # Panics
    ///
    /// Panics if `storage` has fewer than `size_of::<T>()` bytes.
    #[inline]
    pub fn new(storage: &'a mut [u8], status: &'a mut ComObjectStatus) -> Self {
        assert!(storage.len() >= core::mem::size_of::<T>(), "T does not fit in comm object storage");
        Self { storage, status, _phantom: core::marker::PhantomData }
    }

    /// Get a typed reference to the value.
    ///
    /// Sound because `T: Unaligned` (no alignment requirement on the buffer pointer)
    /// and `T: FromBytes` (every bus-received bit pattern is valid).
    #[inline]
    pub fn get(&self) -> &T {
        // SAFETY: Unaligned + FromBytes (via ComObjectValueType) make this cast sound.
        // The assertion in new() guards the size precondition in every build.
        unsafe { &*(self.storage.as_ptr() as *const T) }
    }

    /// Get a mutable typed reference to the value.
    ///
    /// Sound for the same reasons as `get`.
    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        // SAFETY: Same as get; exclusive borrow prevents aliasing.
        unsafe { &mut *(self.storage.as_mut_ptr() as *mut T) }
    }

    /// Set the value.
    #[inline]
    pub fn set(&mut self, value: T) {
        self.storage[..core::mem::size_of::<T>()].copy_from_slice(value.as_ref());
    }

    /// Get the 0-based logical (DSL) index for use with stack methods.
    /// The wire ASAP / ETS object number is this plus the family's
    /// `FIRST_ASAP` (0 for System 7, 1 for System B).
    #[inline]
    pub const fn index() -> u16 {
        INDEX
    }

    /// Get the current status.
    #[inline]
    pub fn status(&self) -> ComObjectStatus {
        *self.status
    }

    /// Set the status.
    #[inline]
    pub fn set_status(&mut self, status: ComObjectStatus) {
        *self.status = status;
    }
}

pub struct ComObjectInfoMut<'a> {
    pub status: &'a mut ComObjectStatus,
    pub value: &'a mut [u8],
}

/// Typed handle on a device's communication objects, generated by the
/// `EtsComObjects` derive. Both methods speak the 0-based logical (DSL)
/// index — the value of `#[ets(index = N)]`; the wire ASAP is
/// `logical + FIRST_ASAP`.
pub const trait ComObjectIndex: Clone + Sized {
    fn from_index(idx: u16) -> Option<Self>;
    fn index(&self) -> u16;
}

// ============================================================================
// Empty comm-object set
// ============================================================================

/// Index type for a device with no group objects. Uninhabited: no valid
/// index exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoComObjectIndex {}

impl ComObjectIndex for NoComObjectIndex {
    fn from_index(_idx: u16) -> Option<Self> {
        None
    }

    fn index(&self) -> u16 {
        match *self {}
    }
}

/// [`ComObjects`] implementation for devices with no group objects.
///
/// Pure bridge/interface products (a KNX/IP interface, for example) still
/// have to name a `ComObjects` type in their
/// [`StackDefinition`](crate::StackDefinition). Without
/// this they each hand-write an uninhabited index enum plus three trait
/// impls — about 35 lines that say nothing but "there are none".
///
/// ```rust,ignore
/// type CO = NoComObjects;
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoComObjects;

impl ComObjects for NoComObjects {
    type Index = NoComObjectIndex;

    fn new() -> Self {
        Self
    }

    fn info(&self, _idx: u16) -> Option<ComObjectInfo<'_>> {
        None
    }

    fn info_mut(&mut self, _idx: u16) -> Option<ComObjectInfoMut<'_>> {
        None
    }
}

impl ComObjectBusHook for NoComObjects {}

/// Trait for managing communication objects in a KNX application.
///
/// All index-taking accessors return `None` (or no-op) for an out-of-range
/// index. The index typically originates from the association table, which
/// is downloaded from ETS and therefore untrusted: a malicious or corrupt
/// table must not be able to panic the device.
pub trait ComObjects {
    type Index: ComObjectIndex;

    /// Logical index of the device's lowest-numbered communication
    /// object. The `EtsComObjects` derive sets it to the smallest
    /// `#[ets(index = N)]`; the default covers containers with no
    /// objects. The AL's read-on-init self-detection probes this
    /// object's status.
    const FIRST_INDEX: u16 = 0;

    fn new() -> Self;
    fn info<'a>(&'a self, idx: u16) -> Option<ComObjectInfo<'a>>;
    fn info_mut<'a>(&'a mut self, idx: u16) -> Option<ComObjectInfoMut<'a>>;

    #[inline]
    fn status(&self, idx: u16) -> Option<ComObjectStatus> {
        self.info(idx).map(|info| *info.status)
    }

    /// Set the status of the object at `idx`. No-op for an invalid index —
    /// every caller in the stack reaches this only after the same index
    /// succeeded in a value/COT lookup, so an invalid index here means the
    /// container changed under us and dropping the status write is the
    /// safest response.
    #[inline]
    fn set_status(&mut self, idx: u16, status: ComObjectStatus) {
        if let Some(info) = self.info_mut(idx) {
            *info.status = status;
        }
    }

    #[inline]
    fn value(&self, idx: u16) -> Option<&[u8]> {
        self.info(idx).map(|info| info.value)
    }

    #[inline]
    fn value_mut(&mut self, idx: u16) -> Option<&mut [u8]> {
        self.info_mut(idx).map(|info| info.value)
    }

    /// Acknowledge that an update has been processed by the application.
    ///
    /// This clears the `Updated` status flag, transitioning the object to `IdleOk`.
    /// Call this after your application has handled a `ComObjectEvent::Updated` event
    /// to indicate that the new value has been processed.
    ///
    /// Only affects objects in `Updated` status; other statuses (and invalid
    /// indices) are left unchanged.
    #[inline]
    fn acknowledge_update(&mut self, idx: u16) {
        if self.status(idx) == Some(ComObjectStatus::Updated) {
            self.set_status(idx, ComObjectStatus::IdleOk);
        }
    }

    /// Reset all communication objects to their initial state.
    ///
    /// Clears all values and sets all statuses back to `Uninitialized`.
    /// Called when the application starts running, ensuring read-on-init
    /// correctly re-reads values from the bus after a reload.
    #[inline]
    fn reset(&mut self)
    where
        Self: Sized,
    {
        *self = Self::new();
    }
}

/// Opt-in bus-inbound hook for comm-object containers.
///
/// The application layer calls [`prepare_read`](Self::prepare_read) before
/// serving an incoming `GroupValue_Read` and
/// [`handle_write`](Self::handle_write) after processing an incoming
/// `GroupValue_Write` or `GroupValue_Response`. The vast majority of
/// devices don't need either hook — the ETS-macro-generated containers
/// rely on the empty defaults below.
///
/// Devices that do need the hooks (e.g. BCU1-style shadow objects in
/// the conformance harness) override them on their concrete
/// `ComObjects` type. Any references to other stack state the hook
/// needs (e.g. the CoTab for runtime flag mutation) must be held by the
/// implementing type directly — the trait deliberately has no
/// associated "context" type so that the `ComObjects` trait itself
/// stays minimal.
pub trait ComObjectBusHook {
    /// Called synchronously just before a `GroupValue_Read` response
    /// is serialised. Typical use: populate a synthesised value into
    /// `self` that mirrors some other live state.
    #[inline]
    fn prepare_read(&mut self, _idx: u16) {}

    /// Called synchronously immediately after a bus-originated update
    /// to the object at `idx`. The new value has already been written
    /// into `self` and the status set to `Updated`. Typical use:
    /// propagate the write elsewhere (side-effect another object,
    /// mutate a live CoTab entry, …).
    #[inline]
    fn handle_write(&mut self, _idx: u16) {}
}

/// Trait for device states that provide access to communication objects.
///
/// Mirrors `HasAddressTable` / `HasAssociationTable` — device states that
/// hold comm objects implement this so that layers and augments can access
/// group object values through the state reference.
pub trait HasCommObjects {
    /// The concrete communication objects type.
    type CO: ComObjects;

    /// Get a reference to the communication objects.
    fn comm_objects(&self) -> &RefCell<Self::CO>;
}

/// Per-destination required security policy view.
///
/// Producers in the Application Layer (group sends, future spontaneous
/// P2P writes, broadcasts) consult this trait through the device state to
/// stamp [`RequiredSecurity`] onto outbound messages. The Secure Application
/// Layer reads the stamp at outbox drain and applies the §5.5.3.x decision
/// tree (03/03/07) — encrypt with the appropriate key, or send plaintext.
///
/// All methods default to [`RequiredSecurity::Plain`](zweidraehte_proto::messages::knx::RequiredSecurity::Plain). Insecure device
/// states satisfy the trait with an empty `impl` block:
///
/// ```ignore
/// impl HasGoSecurityView for MyInsecureState {}
/// ```
///
/// Secure device states override the methods to consult Security IO state
/// (`PID_GO_SECURITY_FLAGS`, P2P key table, security mode flag) and return
/// the spec-correct level per ASAP / peer IA / destination type. Keeping
/// the default at `Plain` rather than `Unspecified` guarantees that an
/// insecure-stack call site always emits plaintext deterministically;
/// `Unspecified` only carries meaning on secure stacks where it lets the
/// reactive `respond_to` propagation inherit the indication's stamp.
///
/// The trait deliberately exposes no Security IO types so the plain
/// Application Layer compiles without any `HasSecurityState` bound.
///
/// [`RequiredSecurity`]: zweidraehte_proto::messages::knx::RequiredSecurity
pub trait HasGoSecurityView {
    /// The `PID_GO_SECURITY_FLAGS` entry of the group object at wire
    /// ASAP `asap`, or `None` when the table has no entry for it.
    ///
    /// Devices without
    /// KNX Data Secure have no table and keep the default. This is the
    /// one primitive the per-object security decisions derive from:
    /// [`required_security_for_asap`](Self::required_security_for_asap)
    /// for sending, and the security floor and configuration report of
    /// Group Object Diagnostics.
    fn go_security_flags(&self, _asap: u16) -> Option<GoSecurityFlags> {
        None
    }

    /// Required security for sending from this ASAP (originating GO).
    ///
    /// Per 03/05/01 §6.3.15.3 Table 108: the GO Server uses the GO's
    /// configured `auth`/`conf` bits as `par_auth`/`par_conf` for
    /// `A_GroupValue_Write.req`, `A_GroupValue_Read.req`, and
    /// `A_GroupValue_Read.res`. NOTE 111: the response uses the GO's
    /// own flags, *not* the flags of the initiating request — so callers
    /// pass the *responding* ASAP for read responses.
    ///
    /// An object without an entry needs no security. The reserved
    /// combination (conf without auth) degrades to plaintext rather than
    /// to a level the receivers do not expect, as the receive-side check
    /// treats an absent entry.
    fn required_security_for_asap(&self, asap: u16) -> RequiredSecurity {
        match self.go_security_flags(asap) {
            Some(flags) if flags.auth() && flags.conf() => RequiredSecurity::AuthConf,
            Some(flags) if flags.auth() => RequiredSecurity::Auth,
            _ => RequiredSecurity::Plain,
        }
    }

    /// Required security for a P2P-addressed send to `peer_ia`.
    ///
    /// Per 03/03/07 §5.5.3.x: if the peer has an entry in the P2P Key
    /// Table, the spec mandates Auth+Conf (the table holds a single key
    /// without auth/conf granularity). Absent → plaintext.
    fn required_security_for_p2p(&self, _peer_ia: u16) -> zweidraehte_proto::messages::knx::RequiredSecurity {
        zweidraehte_proto::messages::knx::RequiredSecurity::Plain
    }

    /// Required security for a broadcast / system-broadcast send.
    ///
    /// Spontaneous broadcasts that the spec marks as plain (e.g.
    /// `A_NetworkParameter_InfoReport` security reports per 03/05/01
    /// §6.3.11.4) explicitly stamp [`RequiredSecurity::Plain`].
    /// Reactive broadcast responses (e.g. `IndividualAddressResponse`
    /// to a secure `IndividualAddressRead`) propagate the indication's
    /// stamp via `MessageBuilder::respond_to` or by chaining
    /// `.with_required_security(ind.required_security())` when the
    /// destination is broadcast (which precludes `respond_to`).
    ///
    /// [`RequiredSecurity::Plain`]: zweidraehte_proto::messages::knx::RequiredSecurity::Plain
    fn required_security_for_broadcast(&self) -> zweidraehte_proto::messages::knx::RequiredSecurity {
        zweidraehte_proto::messages::knx::RequiredSecurity::Plain
    }

    /// Required security for spontaneous tool-key-encrypted send.
    ///
    /// Tool access uses the configured Tool Key. When security mode is
    /// enabled the spec mandates Auth+Conf for tool-channel traffic; in
    /// factory state the tool key is zero and traffic is plain.
    fn required_security_for_tool_access(&self) -> zweidraehte_proto::messages::knx::RequiredSecurity {
        zweidraehte_proto::messages::knx::RequiredSecurity::Plain
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComObjectEvent {
    /// A communication object was updated remotely by a GroupValueWrite
    Updated,

    /// A communication object was updated locally
    LocallyUpdated,

    /// A remote device requested to read this communication object's value
    Read,

    /// A response to a read request was received
    ReadResponse,
}

#[cfg(test)]
mod tests {
    use super::ComObjectStatus;

    #[test]
    #[should_panic(expected = "T does not fit")]
    fn typed_storage_rejects_oversized_read() {
        super::ComObjectStorage::<1>::new().as_typed::<[u8; 2]>();
    }

    #[test]
    #[should_panic(expected = "T does not fit")]
    fn typed_storage_rejects_oversized_mutable_read() {
        super::ComObjectStorage::<1>::new().as_typed_mut::<[u8; 2]>();
    }

    #[test]
    #[should_panic(expected = "T does not fit")]
    fn typed_object_rejects_undersized_storage() {
        use zweidraehte_proto::dpt::DPT_Switch;
        super::TypedComObj::<DPT_Switch, 0>::new(&mut [], &mut ComObjectStatus::IdleOk);
    }

    /// `from_flags_byte` round-trips every variant except the three the
    /// BCU1 byte cannot represent distinctly (documented on the method).
    #[test]
    fn status_flags_byte_round_trip() {
        let cases = [
            (ComObjectStatus::IdleOk, ComObjectStatus::IdleOk),
            (ComObjectStatus::IdleError, ComObjectStatus::IdleError),
            (ComObjectStatus::ReadRequest, ComObjectStatus::ReadRequest),
            (ComObjectStatus::ReadRequestError, ComObjectStatus::ReadRequestError),
            (ComObjectStatus::ReadQueued, ComObjectStatus::ReadQueued),
            (ComObjectStatus::WriteRequest, ComObjectStatus::WriteRequest),
            (ComObjectStatus::Updated, ComObjectStatus::Updated),
            // Lossy by encoding: no distinct flag-bit pattern exists.
            (ComObjectStatus::Busy, ComObjectStatus::WriteRequest),
            (ComObjectStatus::WriteRequestError, ComObjectStatus::IdleError),
            (ComObjectStatus::Uninitialized, ComObjectStatus::IdleOk),
        ];
        for (status, expected) in cases {
            let parsed = ComObjectStatus::from_flags_byte(status.to_flags_byte());
            assert_eq!(parsed, expected, "round-trip of {:?} via 0x{:02X}", status, status.to_flags_byte());
        }
    }
}
