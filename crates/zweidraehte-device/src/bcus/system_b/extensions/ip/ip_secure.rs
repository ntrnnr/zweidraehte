//! KNX IP Secure extension state and augment (03/08/09 §2.3.1).
//!
//! Persists the IP Secure secrets and policy of the KNXnet/IP Parameter
//! Object — PIDs 91–97 — and exposes them to the link layer through
//! [`IpSecureStateView`]. The session crypto itself lives in the KNX/IP
//! link layer ([`session_handler`](crate::layers::linklayers::knxip));
//! this module is pure storage + property dispatch.
//!
//! The `ExtensionState` impl is hand-written instead of derived because
//! the Device Authentication Code factory default is the FDSK
//! (§2.3.1.3.3) — a resource-dependent seed the field-mapping derive
//! cannot express. The pattern mirrors `SecureExtensionState`'s tool-key
//! seeding.

use core::cell::{Cell, RefCell};

use crate::StackDefinition;
use crate::bcus::system_b::{Extension, ExtensionState};
use crate::ip::{HasIpSecureView, IpSecureStateView};
use crate::logging::warn;
use crate::objects::interface::{
    FullPropertyReadRequest, FullPropertyWriteRequest, FunctionPropertyRequest, FunctionPropertyResult, PropertyError,
    WriteResponse, interface_object_augment, pid,
};
use crate::restart::EraseCode;
use crate::sections::{
    ConfigRecord, ExtensionSections, RecordReader, RecordWriter, Section, SectionBytes, SectionError, SectionId,
    SectionKind, extension_sections_pair, ids,
};
use crate::security::{SecurityTable, read_table_with_count_probe, write_security_table};
use crate::service::ServiceCtx;
use zweidraehte_proto::access::AccessPolicy;
use zweidraehte_proto::dpt::{
    InterfaceObjectType, PDT_Function, PDT_Generic02, PDT_Generic16, PDT_Scaling, PDT_UnsignedInt,
};
use zweidraehte_proto::messages::apdu::property_ext::PropertyReturnCode;
use zweidraehte_proto::messages::knxip::substructs::ServiceFamily;
use zweidraehte_proto::security::GoSecurityFlags;

/// PBKDF2 hash of the empty password (§2.3.1.4.3) — the ex-factory
/// value of every PID_PASSWORD_HASHES entry:
/// `PBKDF2(HMAC-SHA256, "", "user-password.1.secure.ip.knx.org", 65536, 128)`.
pub const EMPTY_PASSWORD_HASH: [u8; 16] =
    [0xE9, 0xC3, 0x04, 0xB9, 0x14, 0xA3, 0x51, 0x75, 0xFD, 0x7D, 0x1C, 0x67, 0x3A, 0xB5, 0x2F, 0xE1];

/// Factory default multicast latency tolerance in ms (§2.3.1.6.3).
const DEFAULT_MULTICAST_LATENCY_TOLERANCE_MS: u16 = 2000;
/// Factory default sync latency fraction, 10.2 % (§2.3.1.7.3).
const DEFAULT_SYNC_LATENCY_FRACTION: u8 = 0x1A;

// ============================================================================
// Factory values
// ============================================================================

/// The scalar secrets and policy, persisted as one Record.
#[derive(Clone, Copy)]
struct IpSecureCore {
    /// PID 91 — secure backbone key; all-zero = not provisioned.
    backbone_key: [u8; 16],
    /// PID 92 — device authentication code.
    device_authentication_code: [u8; 16],
    /// PID 94 — required security version per family (0 = plain allowed).
    secured_device_management: u8,
    secured_tunnelling: u8,
    secured_routing: u8,
    /// PID 95.
    multicast_latency_tolerance_ms: u16,
    /// PID 96.
    sync_latency_fraction: u8,
}

impl IpSecureCore {
    /// Ex-factory: no backbone key, the FDSK as the DAC (§2.3.1.3.3), no
    /// family requiring security (§2.3.1.5.3), and the default timing
    /// (§2.3.1.6.3, §2.3.1.7.3).
    const fn factory(fdsk: [u8; 16]) -> Self {
        Self {
            backbone_key: [0; 16],
            device_authentication_code: fdsk,
            secured_device_management: 0,
            secured_tunnelling: 0,
            secured_routing: 0,
            multicast_latency_tolerance_ms: DEFAULT_MULTICAST_LATENCY_TOLERANCE_MS,
            sync_latency_fraction: DEFAULT_SYNC_LATENCY_FRACTION,
        }
    }
}

/// `[backbone key × 16][DAC × 16][secured device management][secured
/// tunnelling][secured routing][latency tolerance, BE × 2][sync fraction]`.
impl SectionBytes for IpSecureCore {
    const LEN: usize = 2 * <[u8; 16]>::LEN + 3 * u8::LEN + u16::LEN + u8::LEN;

    fn write(&self, out: &mut [u8]) {
        let mut record = RecordWriter::new(out);
        record
            .put(&self.backbone_key)
            .put(&self.device_authentication_code)
            .put(&self.secured_device_management)
            .put(&self.secured_tunnelling)
            .put(&self.secured_routing)
            .put(&self.multicast_latency_tolerance_ms)
            .put(&self.sync_latency_fraction);
        record.finish();
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let mut record = RecordReader::new(bytes);
        let core = Self {
            backbone_key: record.take()?,
            device_authentication_code: record.take()?,
            secured_device_management: record.take()?,
            secured_tunnelling: record.take()?,
            secured_routing: record.take()?,
            multicast_latency_tolerance_ms: record.take()?,
            sync_latency_fraction: record.take()?,
        };
        record.finish();
        Some(core)
    }
}

/// Ex-factory password hashes: every supported password is the empty
/// string, its fixed PBKDF2 hash (§2.3.1.4.3).
fn factory_password_hashes<const MAX_PW: usize>() -> SecurityTable<MAX_PW, 16> {
    let mut password_hashes = SecurityTable::new();
    for i in 0..MAX_PW {
        let _ = password_hashes.write_entries(i as u16, &EMPTY_PASSWORD_HASH);
    }
    password_hashes
}

// The 03/08/09 §2.2.4.2 multicast-timer persistence watermark is
// intentionally *not* among the sections. It advances far more often than
// the ETS-written configuration (potentially per received frame under an
// adversarial peer), so it lives with the sequence counters in the sequence
// store, which the KNX/IP Secure link layer reads and writes directly
// through the storage handle on its context — see the runtime state below.

// ============================================================================
// Runtime state
// ============================================================================

/// Non-serializable construction inputs for [`IpSecureExtensionState`].
pub struct IpSecureResources {
    /// Factory Default Setup Key — the ex-factory Device Authentication
    /// Code (§2.3.1.3.3), kept for factory reset re-seeding.
    pub fdsk: [u8; 16],
}

/// Runtime state for the KNX IP Secure PIDs, interior-mutable so the
/// augment writes through `&self`.
pub struct IpSecureExtensionState<const MAX_PW: usize, const MAX_TU: usize> {
    backbone_key: Cell<[u8; 16]>,
    device_authentication_code: Cell<[u8; 16]>,
    password_hashes: RefCell<SecurityTable<MAX_PW, 16>>,
    secured_device_management: Cell<u8>,
    secured_tunnelling: Cell<u8>,
    secured_routing: Cell<u8>,
    multicast_latency_tolerance_ms: Cell<u16>,
    sync_latency_fraction: Cell<u8>,
    tunnelling_users: RefCell<SecurityTable<MAX_TU, 2>>,
    persisted_mc_timer: Cell<u64>,
    /// Runtime-only: FDSK for DAC factory-reset re-seeding.
    fdsk: [u8; 16],
    /// Runtime-only: wakes the link-layer runtime when the backbone
    /// key or the Routing security version changes (timer sync events
    /// E11 / start-stop, §2.2.2.3.2.8). Mirrors the routing-multicast
    /// rebind channel plumbing.
    mc_sync_events: embassy_sync::channel::Channel<
        embassy_sync::blocking_mutex::raw::NoopRawMutex,
        crate::ip::IpSecureSyncEvent,
        2,
    >,
}

impl<const MAX_PW: usize, const MAX_TU: usize> ExtensionState for IpSecureExtensionState<MAX_PW, MAX_TU> {
    type Resources = IpSecureResources;

    fn new(resources: Self::Resources) -> Self {
        let core = IpSecureCore::factory(resources.fdsk);
        Self {
            backbone_key: Cell::new(core.backbone_key),
            device_authentication_code: Cell::new(core.device_authentication_code),
            password_hashes: RefCell::new(factory_password_hashes()),
            secured_device_management: Cell::new(core.secured_device_management),
            secured_tunnelling: Cell::new(core.secured_tunnelling),
            secured_routing: Cell::new(core.secured_routing),
            multicast_latency_tolerance_ms: Cell::new(core.multicast_latency_tolerance_ms),
            sync_latency_fraction: Cell::new(core.sync_latency_fraction),
            // §2.3.1.8.4: the tunnelling users table is empty ex-factory.
            tunnelling_users: RefCell::new(SecurityTable::new()),
            // Seeded to 0 here; the KNX/IP Secure link layer reads the
            // durable watermark from the sequence store (directly through
            // the storage handle) right before its first sync start. A
            // device without a sequence store (or a blank one) correctly starts
            // at 0 and re-acquires the timer from the multicast group
            // (03/08/09 §2.2.4.2).
            persisted_mc_timer: Cell::new(0),
            fdsk: resources.fdsk,
            mc_sync_events: embassy_sync::channel::Channel::new(),
        }
    }

    fn on_erase(&self, code: EraseCode) {
        if matches!(code, EraseCode::FactoryReset | EraseCode::FactoryResetKeepIA) {
            self.set_core(IpSecureCore::factory(self.fdsk));
            *self.password_hashes.borrow_mut() = factory_password_hashes();
            *self.tunnelling_users.borrow_mut() = SecurityTable::new();
            // The watermark belongs to the wiped backbone key (§2.2.4.2).
            self.persisted_mc_timer.set(0);
        }
    }
}

// ----------------------------------------------------------------------------
// Persistent sections
// ----------------------------------------------------------------------------
//
// A core record of the scalar secrets and policy, then the two tables as
// byte images (ETS writes them element by element). The multicast-timer
// watermark is not here: it lives in its own watermark store (see the
// factory values above).

const IPS_CORE: SectionId = ids::IP_SECURE_CORE;
const IPS_PASSWORD_HASHES: SectionId = ids::IP_SECURE_PASSWORD_HASHES;
const IPS_TUNNELLING_USERS: SectionId = ids::IP_SECURE_TUNNELLING_USERS;

const IPS_CORE_LEN: usize = IpSecureCore::LEN;

impl<const MAX_PW: usize, const MAX_TU: usize> IpSecureExtensionState<MAX_PW, MAX_TU> {
    fn core(&self) -> IpSecureCore {
        IpSecureCore {
            backbone_key: self.backbone_key.get(),
            device_authentication_code: self.device_authentication_code.get(),
            secured_device_management: self.secured_device_management.get(),
            secured_tunnelling: self.secured_tunnelling.get(),
            secured_routing: self.secured_routing.get(),
            multicast_latency_tolerance_ms: self.multicast_latency_tolerance_ms.get(),
            sync_latency_fraction: self.sync_latency_fraction.get(),
        }
    }

    fn set_core(&self, core: IpSecureCore) {
        self.backbone_key.set(core.backbone_key);
        self.device_authentication_code.set(core.device_authentication_code);
        self.secured_device_management.set(core.secured_device_management);
        self.secured_tunnelling.set(core.secured_tunnelling);
        self.secured_routing.set(core.secured_routing);
        self.multicast_latency_tolerance_ms.set(core.multicast_latency_tolerance_ms);
        self.sync_latency_fraction.set(core.sync_latency_fraction);
    }
}

impl<const MAX_PW: usize, const MAX_TU: usize> ExtensionSections for IpSecureExtensionState<MAX_PW, MAX_TU> {
    fn owns(id: SectionId) -> bool {
        matches!(id, IPS_CORE | IPS_PASSWORD_HASHES | IPS_TUNNELLING_USERS)
    }

    fn for_each_section(&self, f: &mut impl FnMut(Section)) {
        let core_len = const { crate::sections::checked_section_len(IPS_CORE_LEN) };
        let password_len = const { crate::sections::checked_section_len(SecurityTable::<MAX_PW, 16>::IMAGE_LEN) };
        let users_len = const { crate::sections::checked_section_len(SecurityTable::<MAX_TU, 2>::IMAGE_LEN) };

        f(Section { id: IPS_CORE, len: core_len, kind: SectionKind::Record });
        f(Section { id: IPS_PASSWORD_HASHES, len: password_len, kind: SectionKind::Image });
        f(Section { id: IPS_TUNNELLING_USERS, len: users_len, kind: SectionKind::Image });
    }

    fn read_section(&self, id: SectionId, offset: u16, buf: &mut [u8]) {
        match id {
            IPS_CORE => ConfigRecord::read::<_, IPS_CORE_LEN>(&self.core(), offset, buf),
            IPS_PASSWORD_HASHES => self.password_hashes.borrow().read_image(usize::from(offset), buf),
            IPS_TUNNELLING_USERS => self.tunnelling_users.borrow().read_image(usize::from(offset), buf),
            _ => panic!("IP Secure has no such section"),
        }
    }

    fn apply_section(&self, id: SectionId, offset: u16, bytes: &[u8]) -> Result<(), SectionError> {
        let malformed = |_| SectionError::Malformed;
        match id {
            IPS_CORE => {
                self.set_core(ConfigRecord::decode::<_, IPS_CORE_LEN>(offset, bytes)?);
                Ok(())
            }
            IPS_PASSWORD_HASHES => {
                self.password_hashes.borrow_mut().apply_image(usize::from(offset), bytes).map_err(malformed)
            }
            IPS_TUNNELLING_USERS => {
                self.tunnelling_users.borrow_mut().apply_image(usize::from(offset), bytes).map_err(malformed)
            }
            _ => Err(SectionError::UnknownSection),
        }
    }

    fn take_dirty_images(&self, f: &mut impl FnMut(SectionId, u16, u16)) {
        let ranges = [
            (IPS_PASSWORD_HASHES, self.password_hashes.borrow_mut().take_dirty()),
            (IPS_TUNNELLING_USERS, self.tunnelling_users.borrow_mut().take_dirty()),
        ];
        for (id, range) in ranges {
            if let Some((offset, len)) = range {
                f(id, offset, len);
            }
        }
    }

    /// Factory defaults, as a factory reset leaves them: the FDSK as the
    /// DAC (§2.3.1.3.3) and empty-password hashes (§2.3.1.4.3).
    fn reset_section(&self, id: SectionId) {
        match id {
            IPS_CORE => self.set_core(IpSecureCore::factory(self.fdsk)),
            IPS_PASSWORD_HASHES => *self.password_hashes.borrow_mut() = factory_password_hashes(),
            IPS_TUNNELLING_USERS => *self.tunnelling_users.borrow_mut() = SecurityTable::new(),
            _ => {}
        }
    }
}

// The IP interface (IP config + tunnelling) first, then IP Secure.
extension_sections_pair! {
    impl<[const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize]>
        for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
    {
        ip: IpInterfaceExtension<N, CAPS>,
        ip_secure: IpSecureExtensionState<MAX_PW, MAX_TU>,
    }
}

// The provisioning surface: the values ETS writes through the IP Parameter
// Object (03/08/09 §2.3.1), for a device or test fixture that provisions
// itself. The property handlers write through the same setters and add the
// link-layer events a change at run time needs; a caller that provisions
// before the stack runs needs none.
impl<const MAX_PW: usize, const MAX_TU: usize> IpSecureExtensionState<MAX_PW, MAX_TU> {
    /// Set the backbone key (PID 91). Returns whether it changed.
    pub fn set_backbone_key(&self, key: [u8; 16]) -> bool {
        self.backbone_key.replace(key) != key
    }

    /// Set the security version a service family requires (PID 94: 0 plain
    /// allowed, 1 secured). Returns whether it changed, or `None` for a
    /// family that has no setting.
    pub fn set_secured_service_family(&self, family: ServiceFamily, version: u8) -> Option<bool> {
        self.secured_version_cell(family).map(|cell| cell.replace(version) != version)
    }

    /// The password hashes (PID 93), indexed by user ID.
    pub fn password_hashes(&self) -> &RefCell<SecurityTable<MAX_PW, 16>> {
        &self.password_hashes
    }

    /// The tunnelling users (PID 97): `[user ID, tunnelling address index]`.
    pub fn tunnelling_users(&self) -> &RefCell<SecurityTable<MAX_TU, 2>> {
        &self.tunnelling_users
    }

    fn secured_version_cell(&self, family: ServiceFamily) -> Option<&Cell<u8>> {
        match family {
            ServiceFamily::DeviceManagement => Some(&self.secured_device_management),
            ServiceFamily::Tunneling => Some(&self.secured_tunnelling),
            ServiceFamily::Routing => Some(&self.secured_routing),
            _ => None,
        }
    }
}

// ============================================================================
// IpSecureStateView — the link layer's window into this state
// ============================================================================

impl<const MAX_PW: usize, const MAX_TU: usize> IpSecureStateView for IpSecureExtensionState<MAX_PW, MAX_TU> {
    fn backbone_key(&self) -> [u8; 16] {
        self.backbone_key.get()
    }

    fn device_authentication_code(&self) -> [u8; 16] {
        self.device_authentication_code.get()
    }

    fn password_hash(&self, user_id: u8) -> Option<[u8; 16]> {
        if user_id == 0 {
            return None;
        }
        let table = self.password_hashes.borrow();
        let index = (user_id - 1) as u16;
        if index >= table.count() {
            return None;
        }
        let mut hash = [0u8; 16];
        table.read_entries(index, 1, &mut hash).ok()?;
        // An all-zero entry marks a deliberately disabled user slot.
        (hash != [0u8; 16]).then_some(hash)
    }

    fn secured_service_family(&self, family: ServiceFamily) -> u8 {
        self.secured_version_cell(family).map(Cell::get).unwrap_or(0)
    }

    fn multicast_latency_tolerance_ms(&self) -> u16 {
        self.multicast_latency_tolerance_ms.get()
    }

    fn sync_latency_fraction(&self) -> u8 {
        self.sync_latency_fraction.get()
    }

    fn tunnelling_user_allowed(&self, user_id: u8, tunnelling_slot: u8) -> bool {
        // §2.3.1.8.3: the management user has implicit access to every
        // tunnelling address and never appears in the table.
        if user_id == crate::layers::linklayers::knxip::secure::user_id::MANAGEMENT {
            return true;
        }
        let table = self.tunnelling_users.borrow();
        (0..table.count()).any(|i| {
            let mut entry = [0u8; 2];
            table.read_entries(i, 1, &mut entry).is_ok() && entry == [user_id, tunnelling_slot]
        })
    }

    fn persisted_mc_timer(&self) -> u64 {
        self.persisted_mc_timer.get()
    }

    fn set_persisted_mc_timer(&self, value: u64) {
        // Only updates the in-memory mirror; the 03/08/09 §2.2.4.2
        // durability lives in the runtime's `drain_mc_persist`, which
        // writes the flagged value straight to the sequence store before
        // the frame goes out.
        self.persisted_mc_timer.set(value);
    }

    fn mc_sync_event_channel(
        &self,
    ) -> &embassy_sync::channel::Channel<embassy_sync::blocking_mutex::raw::NoopRawMutex, crate::ip::IpSecureSyncEvent, 2>
    {
        &self.mc_sync_events
    }
}

impl<const MAX_PW: usize, const MAX_TU: usize> HasIpSecureView for IpSecureExtensionState<MAX_PW, MAX_TU> {
    type SecureState = Self;

    fn ip_secure_view(&self) -> Option<&Self::SecureState> {
        Some(self)
    }
}

// ============================================================================
// IpSecureAugment — PIDs 91–97 on the KNXnet/IP Parameter Object
// ============================================================================

/// Property dispatch for the IP Secure PIDs.
///
/// A peer of [`IpAugment`](super::IpAugment) / [`TunnellingAugment`](super::TunnellingAugment)
/// on Object Type 11 — the three own disjoint PID ranges, so chain
/// order is irrelevant for correctness.
///
/// Access policies follow §2.3.1: the key material (91–93) is
/// write-only with Tool-Key-secured confidential writes (`008/008`);
/// PIDs 94–96 read openly but write Tool-only (`15D/15D`); the
/// tunnelling-users table (97) is Tool-only both ways (`00C/00C`).
#[interface_object_augment(target_objects = [InterfaceObjectType::IPParameter])]
pub struct IpSecureAugment<'a, const MAX_PW: usize, const MAX_TU: usize> {
    /// Borrowed persisted IP Secure state.
    pub state: &'a IpSecureExtensionState<MAX_PW, MAX_TU>,

    // PID 91 BACKBONE_KEY — write-only 16-byte key.
    #[io(
        pid = pid::ip::BACKBONE_KEY,
        pdt = PDT_Generic16,
        access = WO,
        policy = AccessPolicy::TOOL_ONLY_CONFIDENTIAL, // 008/008
        rl = SystemManufacturer, wl = Configuration,
        write = |this: &Self, data: &[u8]| -> Result<WriteResponse, PropertyError> {
            if data.len() < 16 {
                return Err(PropertyError::BufferTooSmall);
            }
            let mut key = [0u8; 16];
            key.copy_from_slice(&data[..16]);
            // §2.2.2.2.2: writing a *different* key resets the
            // multicast timer and restarts the sync (event E11);
            // rewriting the identical key is event E12 — no action.
            // The reset itself runs in the link-layer task, woken
            // through the sync-event channel.
            if this.state.set_backbone_key(key) {
                let _ = this.state.mc_sync_events.try_send(crate::ip::IpSecureSyncEvent::BackboneKeyChanged);
            }
            Ok(WriteResponse::Echo)
        },
    )]
    _backbone_key_io: (),

    // PID 92 DEVICE_AUTHENTICATION_CODE — write-only 16-byte key.
    #[io(
        pid = pid::ip::DEVICE_AUTHENTICATION_CODE,
        pdt = PDT_Generic16,
        access = WO,
        policy = AccessPolicy::TOOL_ONLY_CONFIDENTIAL, // 008/008
        rl = SystemManufacturer, wl = Configuration,
        write = |this: &Self, data: &[u8]| -> Result<WriteResponse, PropertyError> {
            if data.len() < 16 {
                return Err(PropertyError::BufferTooSmall);
            }
            let mut key = [0u8; 16];
            key.copy_from_slice(&data[..16]);
            this.state.device_authentication_code.set(key);
            Ok(WriteResponse::Echo)
        },
    )]
    _device_authentication_code_io: (),

    // PID 93 PASSWORD_HASHES — write-only PDT_GENERIC_16 array,
    // indexed by User ID.
    #[io(
        pid = pid::ip::PASSWORD_HASHES,
        pdt = PDT_Generic16,
        access = WO,
        policy = AccessPolicy::TOOL_ONLY_CONFIDENTIAL, // 008/008
        rl = SystemManufacturer, wl = Configuration,
        array(max = MAX_PW as u16),
        manual,
    )]
    _password_hashes_io: (),

    // PIDs 94–97 take their Access Policies from the KNX IP Secure
    // specification (03/08/09 §2.3.1.5–§2.3.1.8): 15D/15D for 94–96 and
    // 00C/00C for 97. AN193 v04 §2.2.4.6 and the example table of 03/04/01
    // §6.2 list 15F/04C for all four instead. The documents contradict each
    // other; we follow the one that specifies the properties.
    //
    // PID 94 SECURED_SERVICE_FAMILIES — PDT_FUNCTION, dispatched via
    // FunctionPropertyCommand / FunctionPropertyStateRead.
    #[io(
        pid = pid::ip::SECURED_SERVICE_FAMILIES,
        pdt = PDT_Function,
        access = RW,
        policy = AccessPolicy::new(0x15D, 0x15D),
        rl = Runtime, wl = Configuration,
        manual,
    )]
    _secured_service_families_io: (),

    // PID 95 MULTICAST_LATENCY_TOLERANCE — u16 milliseconds.
    #[io(
        pid = pid::ip::MULTICAST_LATENCY_TOLERANCE,
        pdt = PDT_UnsignedInt,
        access = RW,
        policy = AccessPolicy::new(0x15D, 0x15D),
        rl = Runtime, wl = Configuration,
        read = |this: &Self| -> [u8; 2] { this.state.multicast_latency_tolerance_ms.get().to_be_bytes() },
        write = |this: &Self, data: &[u8]| -> Result<WriteResponse, PropertyError> {
            if data.len() < 2 {
                return Err(PropertyError::BufferTooSmall);
            }
            this.state.multicast_latency_tolerance_ms.set(u16::from_be_bytes([data[0], data[1]]));
            Ok(WriteResponse::Echo)
        },
    )]
    _multicast_latency_tolerance_io: (),

    // PID 96 SYNC_LATENCY_FRACTION — PDT_SCALING.
    #[io(
        pid = pid::ip::SYNC_LATENCY_FRACTION,
        pdt = PDT_Scaling,
        access = RW,
        policy = AccessPolicy::new(0x15D, 0x15D),
        rl = Runtime, wl = Configuration,
        read = |this: &Self| -> [u8; 1] { [this.state.sync_latency_fraction.get()] },
        write = |this: &Self, data: &[u8]| -> Result<WriteResponse, PropertyError> {
            if data.is_empty() {
                return Err(PropertyError::BufferTooSmall);
            }
            this.state.sync_latency_fraction.set(data[0]);
            Ok(WriteResponse::Echo)
        },
    )]
    _sync_latency_fraction_io: (),

    // PID 97 TUNNELING_USERS — PDT_GENERIC_02 array of
    // (user id, tunnelling address index) pairs.
    #[io(
        pid = pid::ip::TUNNELING_USERS,
        pdt = PDT_Generic02,
        access = RW,
        policy = AccessPolicy::TOOL_ONLY, // 00C/00C
        rl = Configuration, wl = Configuration,
        array(max = MAX_TU as u16),
        manual,
    )]
    _tunneling_users_io: (),
}

impl<'a, const MAX_PW: usize, const MAX_TU: usize> IpSecureAugment<'a, MAX_PW, MAX_TU> {
    pub fn new(state: &'a IpSecureExtensionState<MAX_PW, MAX_TU>) -> Self {
        Self { state }
    }
}

// ============================================================================
// Manual fallback methods invoked by the macro-generated dispatch arms.
// ============================================================================

impl<'a, const MAX_PW: usize, const MAX_TU: usize> IpSecureAugment<'a, MAX_PW, MAX_TU> {
    /// All IP Secure PIDs are statically known.
    pub fn handle_extra_pid_descriptor(
        &self,
        _object_type: InterfaceObjectType,
        _prop_id: u16,
    ) -> Option<zweidraehte_proto::properties::PropertyDescriptor> {
        None
    }

    pub fn handle_extra_pid_read<D: StackDefinition>(
        &self,
        _ctx: &ServiceCtx<'_, D>,
        _object_type: InterfaceObjectType,
        req: &FullPropertyReadRequest,
        buf: &mut [u8],
    ) -> Option<Result<usize, PropertyError>> {
        Some(match req.pid {
            // PID 93 is write-only (§2.3.1.4.2); a count probe at
            // start_idx 0 is still answered so ETS can size its writes.
            pid::ip::PASSWORD_HASHES => {
                if req.start_idx == 0 {
                    if buf.len() < 2 {
                        return Some(Err(PropertyError::BufferTooSmall));
                    }
                    buf[..2].copy_from_slice(&self.state.password_hashes.borrow().count().to_be_bytes());
                    Ok(2)
                } else {
                    Err(PropertyError::AccessDenied)
                }
            }
            pid::ip::TUNNELING_USERS => read_table_with_count_probe(&self.state.tunnelling_users.borrow(), req, buf),
            // PID 94 is a function property — value-level reads are invalid.
            pid::ip::SECURED_SERVICE_FAMILIES => Err(PropertyError::InvalidPropertyId),
            _ => return None,
        })
    }

    pub fn handle_extra_pid_write<D: StackDefinition>(
        &self,
        _ctx: &ServiceCtx<'_, D>,
        _object_type: InterfaceObjectType,
        req: &FullPropertyWriteRequest<'_>,
    ) -> Option<Result<WriteResponse, PropertyError>> {
        Some(match req.pid {
            pid::ip::PASSWORD_HASHES => {
                let mut table = self.state.password_hashes.borrow_mut();
                write_security_table(&mut table, req)
            }
            pid::ip::TUNNELING_USERS => {
                let mut table = self.state.tunnelling_users.borrow_mut();
                write_security_table(&mut table, req)
            }
            _ => return None,
        })
    }

    /// PID 94 WriteServiceID 00h (§2.3.1.5.4): set the required
    /// security version for one service family.
    pub fn handle_extra_pid_function_command<D: StackDefinition>(
        &self,
        _ctx: &ServiceCtx<'_, D>,
        _object_type: InterfaceObjectType,
        req: &FunctionPropertyRequest<'_>,
    ) -> Option<FunctionPropertyResult> {
        if req.prop_id != pid::ip::SECURED_SERVICE_FAMILIES {
            return None;
        }

        // §2.3.1.5.4.1 Figure 23 — octets 10..13, which is what `service_data`
        // spans here:
        //   [0] reserved (00h)   [1] ServiceID   [2] Service Family ID
        //   [3] Security Version
        //
        // The leading reserved octet is real on this property: ETS's
        // `Command=00000301` arrives as a 4-byte `service_data`. Note that the
        // Security object's function properties (e.g. PID 51, 03/05/01) have
        // no such octet and start at ServiceID — the layout is per-property,
        // not a shared framing rule, so the two handlers legitimately differ.
        let Some(&service_id) = req.service_data.get(1) else {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[]));
        };
        if service_id != 0x00 {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::CommandInvalid, &[service_id]));
        }
        let (Some(&family_id), Some(&version)) = (req.service_data.get(2), req.service_data.get(3)) else {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[service_id]));
        };

        // Only versions 0 (plain allowed) and 1 (this spec) are defined.
        if version > 1 {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[service_id]));
        }
        let family = ServiceFamily::from(family_id);
        let Some(changed) = self.state.set_secured_service_family(family, version) else {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[service_id]));
        };
        // Flipping the Routing family starts or stops the multicast
        // timer sync in the link layer (§2.2.2.3.2.8).
        if changed && family == ServiceFamily::Routing {
            let _ = self.state.mc_sync_events.try_send(crate::ip::IpSecureSyncEvent::RoutingConfigChanged);
        }
        Some(FunctionPropertyResult::success_with_data(&[service_id]))
    }

    /// PID 94 ReadServiceID 00h (§2.3.1.5.5): read the required
    /// security version for one service family.
    pub fn handle_extra_pid_function_state_read<D: StackDefinition>(
        &self,
        _ctx: &ServiceCtx<'_, D>,
        _object_type: InterfaceObjectType,
        req: &FunctionPropertyRequest<'_>,
    ) -> Option<FunctionPropertyResult> {
        if req.prop_id != pid::ip::SECURED_SERVICE_FAMILIES {
            return None;
        }

        // §2.3.1.5.5.1 Figure 26 — same leading reserved octet as the write:
        //   [0] reserved (00h)   [1] ServiceID   [2] Service Family ID
        let Some(&service_id) = req.service_data.get(1) else {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[]));
        };
        if service_id != 0x00 {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::CommandInvalid, &[service_id]));
        }
        let Some(&family_id) = req.service_data.get(2) else {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[service_id]));
        };

        let family = ServiceFamily::from(family_id);
        let Some(cell) = self.state.secured_version_cell(family) else {
            return Some(FunctionPropertyResult::with_code(PropertyReturnCode::DataVoid, &[service_id]));
        };
        Some(FunctionPropertyResult::success_with_data(&[service_id, family_id, cell.get()]))
    }
}

// ============================================================================
// IpSecureInterfaceExtension — IP + tunnelling + IP Secure aggregator
// ============================================================================

use super::{IpInterfaceAugmentBundle, IpInterfaceExtension};
use crate::IpPlatform;
use crate::ip::HasIpExtensionState;
use crate::objects::comm::HasGoSecurityView;
use crate::objects::interface::{HasDomainAddress, SECURE_DOMAIN_ADDRESS_LENGTH};
use crate::{HasRoutingMulticastRebind, HasSecurityMode};
use zweidraehte_proto::address::IndividualAddress;

/// Extension state for KNX IP Secure tunnelling interfaces: the plain
/// [`IpInterfaceExtension`] (IP config + tunnelling slots) plus the IP
/// Secure secrets. Same composition pattern as `IpInterfaceExtension`
/// itself — *not* a `SecureExtensionState`-style wrapper, because PIDs
/// 91–97 live in the same KNXnet/IP Parameter Object as the other IP
/// PIDs. KNX Data Secure stacks on the outside:
/// `SecureExtensionState<IpSecureInterfaceExtension<...>, SEQ, ...>`.
pub struct IpSecureInterfaceExtension<const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize> {
    /// IP config + tunnelling slots.
    pub ip: IpInterfaceExtension<N, CAPS>,
    /// IP Secure secrets and policy (PIDs 91–97).
    pub ip_secure: IpSecureExtensionState<MAX_PW, MAX_TU>,
}

impl<const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize> ExtensionState
    for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
{
    type Resources = IpSecureResources;

    fn new(resources: Self::Resources) -> Self {
        Self { ip: IpInterfaceExtension::new(()), ip_secure: IpSecureExtensionState::new(resources) }
    }

    fn on_erase(&self, code: EraseCode) {
        self.ip.on_erase(code);
        self.ip_secure.on_erase(code);
    }
}

// Forwarding: the aggregator presents the same trait surface as
// `IpInterfaceExtension`, plus the IP Secure view.

forward_to_field! {
    impl<[const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize]> HasGoSecurityView
        for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
    {
        get fn go_security_flags(&self, asap: u16) -> Option<GoSecurityFlags>;
        get fn required_security_for_p2p(&self, peer_ia: u16) -> zweidraehte_proto::messages::knx::RequiredSecurity;
        get fn required_security_for_broadcast(&self) -> zweidraehte_proto::messages::knx::RequiredSecurity;
        get fn required_security_for_tool_access(&self) -> zweidraehte_proto::messages::knx::RequiredSecurity;
    } => self.ip
}

forward_to_field! {
    impl<[const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize]> HasSecurityMode
        for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
    {
        get fn security_mode_enabled(&self) -> bool;
        out fn log_access_denied(&self, source_addr: u16);
        get fn has_group_key(&self, tsap: u16) -> bool;
    } => self.ip
}

forward_to_field! {
    impl<[
        const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize,
    ]> HasRoutingMulticastRebind for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU> {
        ref fn routing_multicast_rebind_channel(&self) -> &super::RoutingMulticastRebindChannel;
    } => self.ip
}

impl<const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize> HasIpExtensionState
    for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
{
    type IpState = <IpInterfaceExtension<N, CAPS> as HasIpExtensionState>::IpState;

    fn ip_state(&self) -> &Self::IpState {
        self.ip.ip_state()
    }
}

impl<const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize> crate::ip::HasAdditionalIas
    for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
{
    fn write_additional_ias_into(&self, buf: &mut [IndividualAddress]) -> usize {
        crate::ip::HasAdditionalIas::write_additional_ias_into(&self.ip, buf)
    }

    fn additional_ia_is_assigned(&self, addr: IndividualAddress) -> bool {
        crate::ip::HasAdditionalIas::additional_ia_is_assigned(&self.ip, addr)
    }
}

impl<const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize> HasIpSecureView
    for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
{
    type SecureState = IpSecureExtensionState<MAX_PW, MAX_TU>;

    fn ip_secure_view(&self) -> Option<&Self::SecureState> {
        Some(&self.ip_secure)
    }
}

impl<const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize> HasDomainAddress
    for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
{
    const DOMAIN_ADDRESS_LENGTH: usize = IpInterfaceExtension::<N, CAPS>::DOMAIN_ADDRESS_LENGTH;

    fn domain_address(&self, buf: &mut [u8]) {
        self.ip.domain_address(buf);
    }

    /// The 4-octet form sets the routing multicast address; the 21-octet
    /// form is the whole KNX/IP domain configuration. ETS commissions a
    /// factory-new device for a secure backbone with the latter, before it
    /// can reach the device over secure routing at all.
    ///
    /// Each part goes through the same setter and link-layer event as its
    /// property (03/08/09 §2.3.1.2.3, §2.3.1.5.4): the multicast address
    /// rebinds the routing socket (PID 66), a different backbone key resets
    /// the multicast timer (PID 91, event E11), and a changed Routing
    /// security version starts or stops the timer synchronization (PID 94).
    fn set_domain_address(&self, addr: &[u8]) {
        let Ok(doa) = <&[u8; SECURE_DOMAIN_ADDRESS_LENGTH]>::try_from(addr) else {
            self.ip.set_domain_address(addr);
            return;
        };

        let (multicast, rest) = doa.split_at(4);
        let (version, key) = (rest[0], &rest[1..]);

        // 00h plain allowed, 01h secured, above reserved (§2.3.1.5.4):
        // reject the whole write rather than apply part of a domain.
        if version > 1 {
            warn!("IP Secure domain address with reserved routing security version {}, ignored", version);
            return;
        }

        self.ip.set_domain_address(multicast);

        let key: [u8; 16] = key.try_into().expect("21 = 4 + 1 + 16");

        if self.ip_secure.set_backbone_key(key) {
            let _ = self.ip_secure.mc_sync_events.try_send(crate::ip::IpSecureSyncEvent::BackboneKeyChanged);
        }

        if self.ip_secure.set_secured_service_family(ServiceFamily::Routing, version) == Some(true) {
            let _ = self.ip_secure.mc_sync_events.try_send(crate::ip::IpSecureSyncEvent::RoutingConfigChanged);
        }
    }
}

/// `Augment<D>` bundle: the plain IP-interface bundle (tunnelling + IP
/// PIDs) chained with [`IpSecureAugment`] (PIDs 91–97). All three peers
/// target Object Type 11 with disjoint PIDs.
#[derive(crate::service::ServiceRegistry)]
pub struct IpSecureInterfaceAugmentBundle<
    'a,
    P: IpPlatform,
    const N: usize,
    const CAPS: u16,
    const MAX_PW: usize,
    const MAX_TU: usize,
> {
    #[service(flatten)]
    pub ip: IpInterfaceAugmentBundle<'a, P, N, CAPS>,
    #[service(augment)]
    pub ip_secure: IpSecureAugment<'a, MAX_PW, MAX_TU>,
}

impl<P: IpPlatform, const N: usize, const CAPS: u16, const MAX_PW: usize, const MAX_TU: usize> Extension<P>
    for IpSecureInterfaceExtension<N, CAPS, MAX_PW, MAX_TU>
{
    type Augment<'a, D: StackDefinition>
        = IpSecureInterfaceAugmentBundle<'a, P, N, CAPS, MAX_PW, MAX_TU>
    where
        Self: 'a,
        P: 'a;

    fn create_augment<'a, D: StackDefinition>(&'a self, platform: &'a P) -> Self::Augment<'a, D>
    where
        P: 'a,
    {
        IpSecureInterfaceAugmentBundle {
            ip: self.ip.create_augment::<D>(platform),
            ip_secure: IpSecureAugment::new(&self.ip_secure),
        }
    }
}

// ============================================================================
// FeatureSet-derived aliases
// ============================================================================

use crate::bcus::system_b::SystemBDeviceState;
use crate::layers::linklayers::knxip::features::{FeatureSet, TunnelingFeature};

/// [`IpSecureInterfaceExtension`] with `N` and `CAPS` derived from a
/// [`FeatureSet`] — mirror of
/// [`IpInterfaceExtensionFor`](super::IpInterfaceExtensionFor).
///
/// ```rust,ignore
/// type ES = IpSecureInterfaceExtensionFor<KnxIpSecureInterfaceTcp<4>, 2, 8>;
/// ```
pub type IpSecureInterfaceExtensionFor<F: FeatureSet, const MAX_PW: usize, const MAX_TU: usize> =
    IpSecureInterfaceExtension<
        { <<F as FeatureSet>::Tunneling as TunnelingFeature>::CAPACITY },
        { <F as FeatureSet>::KNXNETIP_DEVICE_CAPABILITIES },
        MAX_PW,
        MAX_TU,
    >;

/// Like [`IpInterfaceDeviceState`](super::IpInterfaceDeviceState), but
/// with the IP Secure extension state.
pub type IpSecureInterfaceDeviceState<
    const ADT_SIZE: usize,
    const AST_SIZE: usize,
    const COT_SIZE: usize,
    D: StackDefinition,
    F: FeatureSet,
    const MAX_PW: usize,
    const MAX_TU: usize,
> = SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, IpSecureInterfaceExtensionFor<F, MAX_PW, MAX_TU>>;

/// Every persistent field survives a reboot through its section. The
/// fields have no setters; the property handlers write them as these
/// tests do.
#[cfg(test)]
mod persistence {
    use super::*;
    use crate::sections::test_support::assert_field_persists;

    type State = IpSecureExtensionState<4, 4>;

    fn fresh() -> State {
        State::new(IpSecureResources { fdsk: [0xF0; 16] })
    }

    #[test]
    fn backbone_key() {
        assert_field_persists(fresh, |s| s.backbone_key.set([0x11; 16]), |s| s.backbone_key.get());
    }

    #[test]
    fn device_authentication_code() {
        assert_field_persists(
            fresh,
            |s| s.device_authentication_code.set([0x22; 16]),
            |s| s.device_authentication_code.get(),
        );
    }

    #[test]
    fn password_hashes() {
        assert_field_persists(
            fresh,
            |s| s.password_hashes.borrow_mut().write_entries(1, &[0x33; 16]).expect("fits"),
            |s| s.password_hashes.borrow().clone(),
        );
    }

    #[test]
    fn secured_device_management() {
        assert_field_persists(
            fresh,
            |s| s.secured_device_management.set(s.secured_device_management.get() ^ 1),
            |s| s.secured_device_management.get(),
        );
    }

    #[test]
    fn secured_tunnelling() {
        assert_field_persists(
            fresh,
            |s| s.secured_tunnelling.set(s.secured_tunnelling.get() ^ 1),
            |s| s.secured_tunnelling.get(),
        );
    }

    #[test]
    fn secured_routing() {
        assert_field_persists(
            fresh,
            |s| s.secured_routing.set(s.secured_routing.get() ^ 1),
            |s| s.secured_routing.get(),
        );
    }

    #[test]
    fn multicast_latency_tolerance_ms() {
        assert_field_persists(
            fresh,
            |s| s.multicast_latency_tolerance_ms.set(s.multicast_latency_tolerance_ms.get() + 250),
            |s| s.multicast_latency_tolerance_ms.get(),
        );
    }

    #[test]
    fn sync_latency_fraction() {
        assert_field_persists(
            fresh,
            |s| s.sync_latency_fraction.set(s.sync_latency_fraction.get() + 5),
            |s| s.sync_latency_fraction.get(),
        );
    }

    #[test]
    fn tunnelling_users() {
        assert_field_persists(
            fresh,
            |s| s.tunnelling_users.borrow_mut().write_entries(0, &[1, 1]).expect("fits"),
            |s| s.tunnelling_users.borrow().clone(),
        );
    }
}

#[cfg(test)]
mod secure_domain_address {
    use super::*;
    use crate::ip::{IpSecureStateView, IpSecureSyncEvent};

    type Extension = IpSecureInterfaceExtension<1, 0, 4, 4>;

    /// `A_DomainAddressSerialNumber_Write` with the 21-octet domain address
    /// as ETS sends it to a factory-new device: multicast address, routing
    /// security version 1 and the backbone key.
    fn doa(multicast: [u8; 4], version: u8, key: [u8; 16]) -> [u8; SECURE_DOMAIN_ADDRESS_LENGTH] {
        let mut doa = [0u8; SECURE_DOMAIN_ADDRESS_LENGTH];
        doa[..4].copy_from_slice(&multicast);
        doa[4] = version;
        doa[5..].copy_from_slice(&key);
        doa
    }

    fn events(extension: &Extension) -> Vec<IpSecureSyncEvent> {
        core::iter::from_fn(|| extension.ip_secure.mc_sync_events.try_receive().ok()).collect()
    }

    #[test]
    fn provisions_the_secure_domain_like_the_properties() {
        let extension = Extension::new(IpSecureResources { fdsk: [0xF0; 16] });
        assert_eq!(extension.ip_secure.backbone_key(), [0; 16], "factory state");

        extension.set_domain_address(&doa([224, 0, 23, 13], 1, [0x5A; 16]));

        let mut multicast = [0u8; 4];
        extension.domain_address(&mut multicast);
        assert_eq!(multicast, [224, 0, 23, 13]);
        assert_eq!(extension.ip_secure.backbone_key(), [0x5A; 16]);
        assert_eq!(extension.ip_secure.secured_service_family(ServiceFamily::Routing), 1);
        assert_eq!(
            events(&extension),
            [IpSecureSyncEvent::BackboneKeyChanged, IpSecureSyncEvent::RoutingConfigChanged],
            "the link layer restarts the timer synchronization (03/08/09 §2.3.1.2.3)"
        );

        // Rewriting the same domain is event E12: no restart.
        extension.set_domain_address(&doa([224, 0, 23, 13], 1, [0x5A; 16]));
        assert!(events(&extension).is_empty());

        // A reserved version changes nothing, not even the multicast address.
        extension.set_domain_address(&doa([224, 0, 23, 99], 2, [0x77; 16]));
        let mut multicast = [0u8; 4];
        extension.domain_address(&mut multicast);
        assert_eq!(multicast, [224, 0, 23, 13]);
        assert_eq!(extension.ip_secure.backbone_key(), [0x5A; 16]);
        assert!(events(&extension).is_empty());

        // Version 0 makes routing plain again and stops the synchronization.
        extension.set_domain_address(&doa([224, 0, 23, 13], 0, [0x5A; 16]));
        assert_eq!(extension.ip_secure.secured_service_family(ServiceFamily::Routing), 0);
        assert_eq!(events(&extension), [IpSecureSyncEvent::RoutingConfigChanged]);
    }
}
