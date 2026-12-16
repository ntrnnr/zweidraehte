//! Unified device state for System B devices.
//!
//! This module provides [`SystemBDeviceState`], which combines:
//! - Runtime state (individual address, auth keys)
//! - ETS-loaded tables (ADT, AST, COT, APP)
//! - Configuration (routing count)
//! - Dirty tracking (the binary owns storage separately)
//! - Extension state (IP config, augment state, or `()` for plain TP1)
//!
//! This is the single source of truth for all device state.

use core::cell::{Cell, RefCell};

use const_default::ConstDefault;

use crate::{
    HasAuthorization, HasPersistence, StackDefinition, StackState,
    device_model::{DeviceModelEvent, DeviceModelNotifier, DmNotificationSlot},
    objects::{
        comm::{ComObjects, HasCommObjects, HasGoSecurityView},
        interface::{
            HasDomainAddress, HasHardwareType, HasMaxRetryCount, HasRfDomainAddress, HasRfRetransmitter,
            HasRoutingCount,
        },
        tables::{
            HasAddressTable, HasApplication, HasAssociationTable, HasCommunicationObjectTable, HasLoadStateMachine,
            HasPeiApplication, HasRunStateMachine, Table,
            addr7::AddrTab7Impl,
            app::{Application, PeiApplication},
            asso6::AssoTab6Impl,
            co7::CoTab7Impl,
        },
    },
    restart::EraseCode,
};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::security::GoSecurityFlags;
use zweidraehte_proto::{AccessContext, HasConnectionAuth};

use crate::{HasDiagnosticsContext, HasExtensionState, HasSecurityMode};

use super::{ExtensionState, OperationModeState, SYSTEMB_MAX_ACCESS_LEVELS, SYSTEMB_NUM_AUTH_KEYS, SystemBStateInit};

mod sections;
use sections::DeviceRecord;
pub use sections::*;

use crate::objects::tables::sections::ProgramVersions;

// ============================================================================
// Unified Device State
// ============================================================================

/// Unified device state for System B devices.
///
/// Combines runtime state, ETS-loaded tables, and link-layer-specific
/// persistent state into a single type that implements both [`StackState`]
/// and the `Has*Table` traits.
///
/// # Contents
///
/// **Runtime State:**
/// - Individual address
/// - Authorization keys (levels 0-2)
/// - Routing count
///
/// **ETS-Loaded Tables:**
/// - Address Table (ADT): Maps TSAP → Group Address
/// - Association Table (AST): Maps TSAP → ASAP
/// - Group Object Table (COT): Communication object type + flags
/// - Application Program (APP): Application data + Load/Run state machines
///
/// **Link-Layer State:**
/// - For KNX/IP devices: IP configuration (friendly name, configured IP, etc.)
/// - For TP1 devices: [`Tp1ExtensionState`](crate::bcus::system_b::Tp1ExtensionState) (PID_MAX_RETRY_COUNT)
///
/// # Persistence
///
/// The state persists itself as numbered sections (see the `sections`
/// module): [`new`](Self::new) builds a factory-fresh state, and the stack
/// applies the stored sections over it at boot.
///
/// # Generic Parameters
///
/// - `ADT_SIZE`: Address table size in bytes (2 + MAX_ADDR * 2)
/// - `AST_SIZE`: Association table size in bytes (2 + MAX_ASSO * 4)
/// - `COT_SIZE`: Group object table size in bytes (2 + MAX_CO * 2)
/// - `D`: Stack definition — provides `D::P` (parameters) and `D::CO`
///   (communication objects) as well as mutex types for channels
/// - `ES`: Extension state — link-layer config and/or augment state (e.g.,
///   `IpExtensionState` (feature `knxip`) for KNX/IP,
///   [`Tp1ExtensionState`](crate::bcus::system_b::Tp1ExtensionState) for TP1, `()` for plain TP1)
pub struct SystemBDeviceState<
    const ADT_SIZE: usize,
    const AST_SIZE: usize,
    const COT_SIZE: usize,
    D: StackDefinition,
    ES: ExtensionState = (),
    const MAX_CONN: usize = 1,
> {
    // ========================================================================
    // Runtime State
    // ========================================================================
    /// Individual address.
    individual_address: Cell<IndividualAddress>,

    /// Factory-programmed device identity.
    ///
    /// Owns the serial number and, for Data Secure devices, the FDSK —
    /// the latter is accessed via the
    /// [`SecureDeviceIdentity`](crate::storage::SecureDeviceIdentity)
    /// extension trait when `D::Identity` implements it.
    identity: D::Identity,

    /// Authorization keys for levels 0-2.
    auth_keys: RefCell<[[u8; 4]; SYSTEMB_NUM_AUTH_KEYS]>,

    /// Routing count (hop count) for outgoing messages.
    routing_count: Cell<u8>,

    /// Hardware type (PID 78): the descriptor's value until production
    /// writes another. Persisted in its own section; no erase code clears it.
    hardware_type: Cell<[u8; 6]>,

    /// Programming mode flag (volatile — does not survive restarts).
    programming_mode: Cell<bool>,

    /// Runtime maximum APDU length. Read by PID 56 (MAX_APDU_LENGTH) on the
    /// Device Object.
    ///
    /// Initialised to the compile-time [`StackDefinition::MAX_APDU_LENGTH`] —
    /// the same value the pre-allocated buffers are sized from, so a device that
    /// configures a medium-appropriate ceiling (e.g. `MAX_APDU_LENGTH_RF` for
    /// KNX-RF) reports it without any link-layer action. Link layers that detect
    /// a *lower* hardware limit (a TP-UART without Extended Frame Format, a USB
    /// interface's descriptor) clamp it down further via
    /// [`set_max_apdu_length`](StackState::set_max_apdu_length); the value can
    /// never exceed the compile-time ceiling, since the buffers could not hold a
    /// larger frame.
    max_apdu_length: Cell<u16>,

    // ========================================================================
    // ETS-Loaded Tables
    // ========================================================================
    /// Address table (TSAP → Group Address mapping).
    adt: RefCell<Table<AddrTab7Impl<ADT_SIZE>>>,

    /// Association table (TSAP → ASAP mapping).
    ast: RefCell<Table<AssoTab6Impl<AST_SIZE>>>,

    /// Group object table (CO type + flags).
    cot: RefCell<Table<CoTab7Impl<COT_SIZE>>>,

    /// Application program (data + Load/Run state machines).
    app: RefCell<Application<D::P>>,

    /// PEI (Physical External Interface) program (Load/Run state machines).
    ///
    /// Required Application Program 2 object for the fixed System B layout. This
    /// stack currently supplies no AP2 data, so no device behavior depends on its
    /// state and it is intentionally initialized to halted. See [`PeiApplication`]
    /// for details.
    pei: RefCell<PeiApplication>,

    /// Application program version (written by ETS).
    program_version: RefCell<[u8; 5]>,

    /// PEI type the application program requires (PID_PEI_TYPE).
    pei_type: Cell<u8>,

    /// PEI program version (written by ETS).
    ///
    /// The factory value is `[0; 5]` because this stack supplies no
    /// Application Program 2.
    pei_program_version: RefCell<[u8; 5]>,

    // ========================================================================
    // Communication Objects
    // ========================================================================
    /// Group object values and runtime status.
    ///
    /// Holds the actual data values for each communication object plus
    /// their transmission status. Bus-inbound hooks (`prepare_read` /
    /// `handle_write`) are implemented on the concrete `D::CO` type via
    /// the [`ComObjectBusHook`](crate::objects::comm::ComObjectBusHook) trait — any context the hook needs must
    /// be held inside `D::CO` itself.
    pub comm_objs: RefCell<D::CO>,

    // ========================================================================
    // Diagnostics
    // ========================================================================
    /// Operation mode state for diagnostic mode support.
    ///
    /// Controls normal vs. diagnostic mode switching, timeout management,
    /// and the source address filter for incoming GO updates. Always present
    /// on every device — inactive devices just never switch to diagnostic mode.
    pub operation_mode: OperationModeState,

    // ========================================================================
    // Extension State
    // ========================================================================
    /// Extension state: link-layer config and/or augment state.
    ///
    /// For KNX/IP devices this is [`IpExtensionState`]. For TP1 devices
    /// this is [`Tp1ExtensionState`] (PID_MAX_RETRY_COUNT is mandatory
    /// on TP1). Defaults to `()` for test/mock scenarios without extensions.
    extension_state: ES,

    // ========================================================================
    // Access Control
    // ========================================================================
    /// Per-connection access levels. Written by the AL (authorize), read by
    /// both AL and TL. Not persisted — resets to `MIN_ACCESS` on each
    /// connection open.
    access_store: zweidraehte_proto::ConnectionAuthLevels<MAX_CONN>,

    // ========================================================================
    // Dirty Tracking
    // ========================================================================
    /// Dirty flag indicating unsaved changes.
    ///
    /// Set by `mark_dirty()` whenever persistent state changes.
    /// The binary is responsible for checking `is_dirty()` and saving
    /// state via its own storage backend.
    dirty: Cell<bool>,

    // ========================================================================
    // DeviceModel Notification
    // ========================================================================
    /// Single-slot notification buffer for [`DeviceModelEvent`]s.
    ///
    /// Interface objects post events here during property writes; the
    /// [`DeviceModel`](crate::device_model::DeviceModel) drains them
    /// after each dispatch cycle.
    dm_slot: DmNotificationSlot,
}

impl<
    const ADT_SIZE: usize,
    const AST_SIZE: usize,
    const COT_SIZE: usize,
    D: StackDefinition,
    ES: ExtensionState,
    const MAX_CONN: usize,
> SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES, MAX_CONN>
{
    /// Create a factory-fresh device state.
    ///
    /// - IA, routing count and auth keys: the factory device record
    /// - Program versions: the application the device was built with
    /// - All tables: Unloaded
    /// - Extension state: [`ExtensionState::new`]
    ///
    /// # Arguments
    ///
    /// - `identity`: Factory-programmed device identity (serial number is
    ///   copied out; the FDSK, if present, travels separately through
    ///   `extension_resources`).
    /// - `comm_objs`: Communication objects (group object values + status).
    ///   Any bus-inbound hook state (e.g. `CoTab` references used by
    ///   conformance-style shadow objects) must live inside `comm_objs`
    ///   itself — see [`ComObjectBusHook`](crate::objects::comm::ComObjectBusHook).
    /// - `extension_resources`: Non-serialisable resources required by
    ///   the extension state. `()` for non-secure devices;
    ///   [`SecureResources`] for Data Secure devices — the FDSK lives in
    ///   there and the secure extension seeds the initial tool key from
    ///   it.
    ///
    /// [`SecureResources`]: crate::bcus::system_b::extensions::security::SecureResources
    pub fn new(identity: D::Identity, comm_objs: D::CO, extension_resources: ES::Resources) -> Self {
        // Extension is fully initialised in a single call — the FDSK (if
        // any) lives in `extension_resources` and gets baked into the
        // initial tool key by the secure extension.
        let extension_state = ES::new(extension_resources);
        let device = DeviceRecord::FACTORY;
        let versions = ProgramVersions::built_in(D::DEVICE);
        Self {
            individual_address: Cell::new(device.individual_address),
            identity,
            auth_keys: RefCell::new(device.auth_keys),
            routing_count: Cell::new(device.routing_count),
            hardware_type: Cell::new(D::DEVICE.hardware_type),
            programming_mode: Cell::new(false),
            max_apdu_length: Cell::new(D::MAX_APDU_LENGTH),
            adt: RefCell::new(Table::new()),
            ast: RefCell::new(Table::new()),
            cot: RefCell::new(Table::new()),
            app: RefCell::new(Application::new()),
            pei: RefCell::new(PeiApplication::new()),
            program_version: RefCell::new(versions.program),
            pei_type: Cell::new(versions.pei_type),
            pei_program_version: RefCell::new(versions.program2),
            comm_objs: RefCell::new(comm_objs),
            operation_mode: OperationModeState::new(),
            access_store: zweidraehte_proto::ConnectionAuthLevels::new(),
            extension_state,
            dirty: Cell::new(false),
            dm_slot: DmNotificationSlot::new(),
        }
    }

    /// Get the extension state (link-layer config and/or augment state).
    pub fn extension_state(&self) -> &ES {
        &self.extension_state
    }

    /// Check if there are unsaved changes.
    pub fn is_dirty(&self) -> bool {
        self.dirty.get()
    }

    /// Mark state as dirty (needs save).
    pub fn mark_dirty(&self) {
        self.dirty.set(true);
    }

    /// Clear the dirty flag.
    pub fn clear_dirty(&self) {
        self.dirty.set(false);
    }

    /// Get the current individual address.
    pub fn get_individual_address(&self) -> IndividualAddress {
        self.individual_address.get()
    }

    /// Get a copy of the auth keys.
    pub fn get_auth_keys(&self) -> [[u8; 4]; SYSTEMB_NUM_AUTH_KEYS] {
        *self.auth_keys.borrow()
    }

    /// Get the routing count.
    pub fn get_routing_count(&self) -> u8 {
        self.routing_count.get()
    }

    /// Set the routing count.
    pub fn set_routing_count(&self, count: u8) {
        self.routing_count.set(count);
        self.mark_dirty();
    }

    /// Check if all tables are loaded.
    pub fn all_loaded(&self) -> bool {
        self.adt.borrow().is_loaded()
            && self.ast.borrow().is_loaded()
            && self.cot.borrow().is_loaded()
            && self.app.borrow().is_loaded()
    }

    /// Check if the application is running.
    pub fn is_running(&self) -> bool {
        self.app.borrow().is_running()
    }

    // ========================================================================
    // Reset Methods (erase-code handling for restart requests)
    // ========================================================================

    /// Reset individual address to factory default (15.15.255).
    pub fn reset_individual_address(&self) {
        self.individual_address.set(DeviceRecord::FACTORY.individual_address);
        self.mark_dirty();
    }

    /// Reset address table to unloaded state.
    pub fn reset_address_table(&self) {
        self.adt.borrow_mut().reset();
        self.mark_dirty();
    }

    /// Reset association table to unloaded state.
    pub fn reset_association_table(&self) {
        self.ast.borrow_mut().reset();
        self.mark_dirty();
    }

    /// Reset group object table to unloaded state.
    pub fn reset_group_object_table(&self) {
        self.cot.borrow_mut().reset();
        self.mark_dirty();
    }

    /// Reset application program to unloaded state.
    pub fn reset_application(&self) {
        self.app.borrow_mut().reset();
        *self.program_version.borrow_mut() = ProgramVersions::ERASED.program;
        self.pei_type.set(ProgramVersions::ERASED.pei_type);
        self.mark_dirty();
    }

    /// Reset parameters to defaults.
    ///
    /// Resets the application parameters to their default values while keeping
    /// the load state of the application program intact.
    pub fn reset_parameters(&self) {
        // Reset application parameters but keep program load state
        let mut app = self.app.borrow_mut();
        app.set_params(D::P::DEFAULT);
        self.mark_dirty();
    }

    /// Reset all tables (ADT, AST, COT) to unloaded state.
    pub fn reset_all_tables(&self) {
        self.reset_address_table();
        self.reset_association_table();
        self.reset_group_object_table();
    }

    /// Reset auth keys to factory default (all 0xFF).
    pub fn reset_auth_keys(&self) {
        *self.auth_keys.borrow_mut() = DeviceRecord::FACTORY.auth_keys;
        self.mark_dirty();
    }

    /// Perform a full factory reset (everything except serial number).
    ///
    /// Also resets the link-layer state to factory defaults. For Data
    /// Secure devices the extension's `on_erase(FactoryReset)` both
    /// wipes the negotiated tool key and re-seeds it from the FDSK the
    /// extension owns (03/05/01 §6.1.4); non-secure extensions just
    /// reset their own state and ignore the security concern entirely.
    pub fn factory_reset(&self) {
        self.factory_reset_with(EraseCode::FactoryReset);
    }

    /// Perform factory reset but keep the individual address.
    ///
    /// The two codes are *not* interchangeable for the extension state: a
    /// Data Secure extension keeps its tool key and Security Mode across
    /// `FactoryResetKeepIA` (07h) and clears both on `FactoryReset` (02h)
    /// — 03/05/01 §6.3.10 and §6.3.5.4 — so the code has to reach
    /// `on_erase` as sent.
    pub fn factory_reset_keep_ia(&self) {
        let ia = self.individual_address.get();
        self.factory_reset_with(EraseCode::FactoryResetKeepIA);
        self.individual_address.set(ia);
    }

    /// The body both factory resets share, told which erase code it is
    /// acting for so the extension state can honour the per-code rules.
    fn factory_reset_with(&self, code: EraseCode) {
        self.reset_individual_address();
        self.reset_all_tables();
        self.reset_application();
        self.reset_auth_keys();
        self.routing_count.set(DeviceRecord::FACTORY.routing_count);
        self.programming_mode.set(false);
        self.pei.borrow_mut().reset();
        *self.pei_program_version.borrow_mut() = ProgramVersions::ERASED.program2;
        self.extension_state.on_erase(code);
        self.mark_dirty();
    }

    /// Apply an A_Restart master-reset erase code to this state.
    ///
    /// This is the canonical per-code dispatch for restart handling —
    /// call it from the storage task with the erase code of the master
    /// reset in [`RestartRequest::restart`](crate::restart::RestartRequest::restart).
    /// Beyond the individual `reset_*` methods it also notifies the
    /// extension state where the spec requires it:
    /// `ResetLinks` raises `extension_state.on_erase(ResetLinks)` so a
    /// Data Secure extension can clear its security report
    /// (03/05/01 §6.3.11-§6.3.12), and the factory-reset variants
    /// notify via [`factory_reset()`](Self::factory_reset).
    ///
    /// `Confirmed` resets nothing (the restart itself is the user code's
    /// job, after flushing storage and replying), and neither does a
    /// basic restart, which carries no erase code and never gets here.
    /// `Other(_)` codes are ignored — the application layer already
    /// rejects them before the request reaches user code.
    pub fn apply_erase_code(&self, code: EraseCode) {
        match code {
            EraseCode::Confirmed => {}
            EraseCode::FactoryReset => self.factory_reset(),
            EraseCode::ResetIA => self.reset_individual_address(),
            EraseCode::ResetAP => self.reset_application(),
            EraseCode::ResetParam => self.reset_parameters(),
            // Standard erase code per 03/05/02 §3.7.1.2 Table 4 — resets
            // Group Address Table and Group Object Association Table.
            // Also notifies extensions (security clears PID 57/58 per
            // spec 03/05/01 sections 6.3.11-6.3.12).
            EraseCode::ResetLinks => {
                self.reset_address_table();
                self.reset_association_table();
                self.extension_state.on_erase(code);
            }
            EraseCode::FactoryResetKeepIA => self.factory_reset_keep_ia(),
            EraseCode::Other(_) => {}
        }
    }
}

impl<
    const ADT_SIZE: usize,
    const AST_SIZE: usize,
    const COT_SIZE: usize,
    D: StackDefinition,
    ES: ExtensionState,
    const MAX_CONN: usize,
> SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES, MAX_CONN>
{
    /// Build a factory-fresh state, with factory-fresh comm objects, from a
    /// [`SystemBStateInit`] envelope. The stored configuration is applied
    /// over it when the stack is built.
    pub fn from_init(init: SystemBStateInit<D::Identity, ES::Resources>) -> Self {
        Self::new(init.identity, D::CO::new(), init.resources)
    }
}

// ============================================================================
// StackState Implementation
// ============================================================================

impl<
    const ADT_SIZE: usize,
    const AST_SIZE: usize,
    const COT_SIZE: usize,
    D: StackDefinition,
    ES: ExtensionState + HasSecurityMode,
> StackState for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    type Identity = D::Identity;

    fn individual_address(&self) -> IndividualAddress {
        self.individual_address.get()
    }

    fn set_individual_address(&self, addr: IndividualAddress) {
        self.individual_address.set(addr);
        self.mark_dirty();
    }

    fn identity(&self) -> &Self::Identity {
        &self.identity
    }

    fn manufacturer_id(&self) -> u16 {
        D::DEVICE.manufacturer_id
    }

    fn is_programming_mode(&self) -> bool {
        self.programming_mode.get()
    }

    fn set_programming_mode(&self, enabled: bool) {
        self.programming_mode.set(enabled);
    }

    fn max_apdu_length(&self) -> u16 {
        self.max_apdu_length.get()
    }

    fn set_max_apdu_length(&self, length: u16) {
        self.max_apdu_length.set(length);
    }
}

// ============================================================================
// HasSecurityMode Implementation
// ============================================================================

// Security Mode, access-denial logging, and group-key presence are a security
// concern, so they live on `HasSecurityMode` (not `StackState`). The device
// state forwards them to its extension state, which is where the real policy
// lives — `()` / TP1 / RF give the plain defaults, `SecureExtensionState`
// delegates to the Security IO. `CoreDeviceState` bounds `HasSecurityMode`, so
// generic code still reaches these through `D::State`.
forward_to_field! {
    impl<[
        const ADT_SIZE: usize,
        const AST_SIZE: usize,
        const COT_SIZE: usize,
        D: StackDefinition,
        ES: ExtensionState + HasSecurityMode,
    ]> HasSecurityMode for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES> {
        get fn security_mode_enabled(&self) -> bool;
        out fn log_access_denied(&self, source_addr: u16);
        get fn has_group_key(&self, tsap: u16) -> bool;
    } => self.extension_state
}

// ============================================================================
// HasPersistence Implementation
// ============================================================================

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasPersistence for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    fn mark_dirty(&self) {
        SystemBDeviceState::mark_dirty(self);
    }

    fn is_dirty(&self) -> bool {
        SystemBDeviceState::is_dirty(self)
    }

    fn clear_dirty(&self) {
        SystemBDeviceState::clear_dirty(self);
    }

    fn apply_erase_code(&self, code: crate::restart::EraseCode) {
        SystemBDeviceState::apply_erase_code(self, code);
    }
}

// ============================================================================
// HasAuthorization Implementation
// ============================================================================

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasAuthorization for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    const MAX_ACCESS_LEVELS: u8 = SYSTEMB_MAX_ACCESS_LEVELS as u8;

    fn default_access_level(&self) -> u8 {
        self.authorize(&[0xFF, 0xFF, 0xFF, 0xFF])
    }

    fn authorize(&self, key: &[u8; 4]) -> u8 {
        let keys = self.auth_keys.borrow();

        crate::state::constant_time_authorize(&keys[..], key, (SYSTEMB_MAX_ACCESS_LEVELS - 1) as u8)
    }

    fn key_write(&self, level: u8, key: &[u8; 4], ctx: AccessContext) -> u8 {
        if level as usize >= SYSTEMB_NUM_AUTH_KEYS {
            return 0xFF;
        }

        if ctx.access_level > level {
            return 0xFF;
        }

        self.auth_keys.borrow_mut()[level as usize] = *key;
        self.mark_dirty();

        level
    }
}

// ============================================================================
// DeviceModelNotifier Implementation
// ============================================================================

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    DeviceModelNotifier for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    fn notify(&self, event: DeviceModelEvent) {
        self.dm_slot.notify(event);
    }

    fn take_event(&self) -> Option<DeviceModelEvent> {
        self.dm_slot.take_event()
    }
}

// ============================================================================
// Table Accessor Trait Implementations
// ============================================================================

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasAddressTable for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    type ADT = Table<AddrTab7Impl<ADT_SIZE>>;

    fn adt(&self) -> &RefCell<Self::ADT> {
        &self.adt
    }
}

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasAssociationTable for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    type AST = Table<AssoTab6Impl<AST_SIZE>>;

    fn ast(&self) -> &RefCell<Self::AST> {
        &self.ast
    }
}

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasCommunicationObjectTable for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    type COT = Table<CoTab7Impl<COT_SIZE>>;

    fn cot(&self) -> &RefCell<Self::COT> {
        &self.cot
    }
}

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasApplication for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    type APP = Application<D::P>;

    fn app(&self) -> &RefCell<Self::APP> {
        &self.app
    }

    fn program_version(&self) -> &RefCell<[u8; 5]> {
        &self.program_version
    }

    fn program_pei_type(&self) -> &Cell<u8> {
        &self.pei_type
    }
}

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasPeiApplication for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    type PEI = PeiApplication;

    fn pei(&self) -> &RefCell<Self::PEI> {
        &self.pei
    }

    fn pei_program_version(&self) -> &RefCell<[u8; 5]> {
        &self.pei_program_version
    }
}

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasCommObjects for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    type CO = D::CO;

    fn comm_objects(&self) -> &RefCell<Self::CO> {
        &self.comm_objs
    }
}

// Per-destination security policy is provided by the extension state.
// Plain (non-secure) extensions inherit the trait's default `Plain` body;
// `SecureExtensionState` overrides each method to consult Security IO state
// (`PID_GO_SECURITY_FLAGS`, P2P key table, security mode flag).
//
// Delegating here keeps the security policy lookup a property of the
// extension stack rather than the device-state shell, mirroring how
// `HasMaxRetryCount` / `HasDomainAddress` already delegate.
impl<
    const ADT_SIZE: usize,
    const AST_SIZE: usize,
    const COT_SIZE: usize,
    D: StackDefinition,
    ES: ExtensionState + HasGoSecurityView,
> HasGoSecurityView for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    fn go_security_flags(&self, asap: u16) -> Option<GoSecurityFlags> {
        // The GO security flags table is positional; the wire ASAP is
        // numbered from `FIRST_ASAP` (1 on System B, 0 on System 7).
        // This is the one place that translation happens — the extension
        // state below is family-blind and stores by slot.
        self.extension_state.go_security_flags(asap.checked_sub(D::FIRST_ASAP)?)
    }

    fn required_security_for_p2p(&self, peer_ia: u16) -> zweidraehte_proto::messages::knx::RequiredSecurity {
        self.extension_state.required_security_for_p2p(peer_ia)
    }

    fn required_security_for_broadcast(&self) -> zweidraehte_proto::messages::knx::RequiredSecurity {
        self.extension_state.required_security_for_broadcast()
    }

    fn required_security_for_tool_access(&self) -> zweidraehte_proto::messages::knx::RequiredSecurity {
        self.extension_state.required_security_for_tool_access()
    }
}

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasDiagnosticsContext for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    type Diagnostics = OperationModeState;

    fn diagnostics(&self) -> &Self::Diagnostics {
        &self.operation_mode
    }
}

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasRoutingCount for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    fn routing_count(&self) -> u8 {
        self.routing_count.get()
    }

    fn set_routing_count(&self, value: u8) {
        self.routing_count.set(value);
        self.mark_dirty();
    }
}

impl<const ADT_SIZE: usize, const AST_SIZE: usize, const COT_SIZE: usize, D: StackDefinition, ES: ExtensionState>
    HasHardwareType for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES>
{
    fn hardware_type(&self) -> [u8; 6] {
        self.hardware_type.get()
    }

    fn set_hardware_type(&self, value: [u8; 6]) {
        self.hardware_type.set(value);
        self.mark_dirty();
    }
}

// The medium-specific accessor traits (`HasMaxRetryCount`,
// `HasRfRetransmitter`, …) live on the extension state but must be
// re-exposed on `SystemBDeviceState` so the router and link layers can
// reach them through `D::State` without knowing the concrete `ES`. Each
// such impl is the same shape: gate on `ES: ExtensionState + Trait`,
// forward every getter to `self.extension_state`, and forward every
// setter to `self.extension_state` followed by `self.mark_dirty()` so the
// runtime change is persisted. `forward_to_field!` (shared with the
// wrapper extensions, which forward to `inner` instead) factors out that
// shape — the call site declares only the trait, its methods, and that
// setters mark dirty. The `get` / `set` / `out` keyword on each method
// keeps the otherwise-common `fn name(&self` prefix unambiguous and
// selects the body (plain forward, forward + `mark_dirty`, or
// output-buffer forward).
forward_to_field! {
    impl<[
        const ADT_SIZE: usize,
        const AST_SIZE: usize,
        const COT_SIZE: usize,
        D: StackDefinition,
        ES: ExtensionState + HasMaxRetryCount,
    ]> HasMaxRetryCount for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES> {
        get fn max_retry_count(&self) -> u8;
        set fn set_max_retry_count(&self, value: u8);
    } => self.extension_state, mark_dirty
}

forward_to_field! {
    impl<[
        const ADT_SIZE: usize,
        const AST_SIZE: usize,
        const COT_SIZE: usize,
        D: StackDefinition,
        ES: ExtensionState + HasDomainAddress,
    ]> HasDomainAddress for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES> {
        const DOMAIN_ADDRESS_LENGTH: usize = ES::DOMAIN_ADDRESS_LENGTH;
        out fn domain_address(&self, buf: &mut [u8]);
        set fn set_domain_address(&self, addr: &[u8]);
    } => self.extension_state, mark_dirty
}

forward_to_field! {
    impl<[
        const ADT_SIZE: usize,
        const AST_SIZE: usize,
        const COT_SIZE: usize,
        D: StackDefinition,
        ES: ExtensionState + HasRfDomainAddress,
    ]> HasRfDomainAddress for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES> {
        get fn rf_domain_address(&self) -> [u8; 6];
        set fn set_rf_domain_address(&self, addr: &[u8; 6]);
    } => self.extension_state, mark_dirty
}

// Forwarded only when the composed extension carries the retransmitter role,
// so `D::State: HasRfRetransmitter` (and hence the `RetransmitEnabled` KNX-RF
// link layer) is available exactly for retransmitter devices. Writes mark the
// device dirty to persist the runtime flag / RC limit.
forward_to_field! {
    impl<[
        const ADT_SIZE: usize,
        const AST_SIZE: usize,
        const COT_SIZE: usize,
        D: StackDefinition,
        ES: ExtensionState + HasRfRetransmitter,
    ]> HasRfRetransmitter for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES> {
        get fn rf_retransmit_enabled(&self) -> bool;
        set fn set_rf_retransmit_enabled(&self, value: bool);
        get fn rf_repeat_counter_limit(&self) -> u8;
        set fn set_rf_repeat_counter_limit(&self, value: u8);
    } => self.extension_state, mark_dirty
}

impl<
    const ADT_SIZE: usize,
    const AST_SIZE: usize,
    const COT_SIZE: usize,
    D: StackDefinition,
    ES: ExtensionState,
    const MAX_CONN: usize,
> HasConnectionAuth for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES, MAX_CONN>
{
    fn connection_access(&self, slot: u8) -> AccessContext {
        self.access_store.get(slot)
    }

    fn set_connection_access(&self, slot: u8, ctx: AccessContext) {
        self.access_store.set(slot, ctx);
    }

    fn reset_connection_access(&self, slot: u8, default_level: u8) {
        self.access_store.reset(slot, default_level);
    }
}

impl<
    const ADT_SIZE: usize,
    const AST_SIZE: usize,
    const COT_SIZE: usize,
    D: StackDefinition,
    ES: ExtensionState,
    const MAX_CONN: usize,
> HasExtensionState for SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, D, ES, MAX_CONN>
{
    type ES = ES;

    fn extension_state(&self) -> &ES {
        &self.extension_state
    }
}
