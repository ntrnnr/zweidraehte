//! Application Program Object table implementation.
//!
//! The Application Program Object (Object Type 3) is unique among table objects
//! because it has both a Load State Machine and a Run State Machine:
//!
//! - **Load State Machine**: Controls loading/unloading of application data
//!   (same as Address Table, Association Table, etc.)
//! - **Run State Machine**: Controls execution state of the application
//!   (HALTED, RUNNING, READY, TERMINATED)
//!
//! # Type Structure
//!
//! The types compose as follows:
//! - `ApplicationImpl<D>` - Raw memory storage (implements `TableMemory`)
//! - `Table<ApplicationImpl<D>>` - Adds load state machine (implements `HasLoadStateMachine`)
//! - `RunnableApplication<Table<ApplicationImpl<D>>>` - Adds run state machine (implements `HasRunStateMachine`)
//!
//! The type alias `Application<D>` provides the complete stack.
//!
//! # The parameter image
//!
//! A download writes the application's parameter block in pieces, and a
//! tool reads it back the same way. Those bytes need not be a valid `D`
//! at every moment, nor at the end: a piece may end inside a field, and
//! an enum field may hold a value no variant has. Reading such bytes as a
//! `D` would be undefined behaviour.
//!
//! So the table holds the block once, as an image of bytes, and remembers
//! whether those bytes were last checked to be a valid `D`
//! ([`zerocopy::TryFromBytes`]). [`ApplicationImpl::params`] reads the
//! image while it is valid and gives `None` while it is not: the device
//! is then unconfigured. Any write to the image clears the mark, and
//! [`TableMemory::commit_image`] checks the image again:
//!
//! - when a load completes. An image that is no valid `D` then puts the
//!   load state machine in its error state with a configuration fault;
//! - after a write outside a load, such as a tool changing one parameter
//!   of a loaded application;
//! - after each restored piece of the persisted image.
//!
//! While a load is in progress, and after one that failed, the
//! application therefore has no parameters. The check reads the image in
//! place, so it costs one flag and no copy of the block.
//!
//! # Requirements on `D`
//!
//! - [`zerocopy::IntoBytes`]: no padding bytes, so every byte of a `D` is
//!   initialised and the image built from one is all initialised bytes.
//! - [`zerocopy::TryFromBytes`]: the check an image passes before it is
//!   read as a `D`.
//! - [`zerocopy::KnownLayout`] and [`zerocopy::Immutable`]: no interior
//!   mutability, required for byte-level access.
//!
//! All are derived; `#[ets_params]` and `#[ets_union]` derive
//! all but `TryFromBytes`, which a parameter struct and its unions derive
//! themselves.

use core::mem::MaybeUninit;

use const_default::ConstDefault;
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use super::{LoadControlPolicy, RelativeAlloc, RunnableApplication, Table, TableMemory};

/// The bounds every application parameter type meets; see the module
/// documentation.
pub trait ApplicationParameters: ConstDefault + IntoBytes + TryFromBytes + KnownLayout + Immutable {}

impl<D: ConstDefault + IntoBytes + TryFromBytes + KnownLayout + Immutable> ApplicationParameters for D {}

/// Inner implementation for application data storage: the parameter image
/// and whether it is a valid `D`.
///
/// Generic over `D`, the application-specific parameter struct stored inside
/// the application program object. Derive its bounds; never hand-write
/// `unsafe impl IntoBytes`. A hand-written impl only asserts the invariant,
/// and historically asserted it falsely, putting uninitialized bytes on the
/// bus.
///
/// # Compile-fail example
///
/// A type with niche-carrying fields or interior mutability is rejected:
///
/// ```compile_fail
/// # use zweidraehte_device::objects::tables::app::ApplicationImpl;
/// # use const_default::ConstDefault;
/// use core::cell::Cell;
///
/// // Cell<u8> is not Immutable — ApplicationImpl<D> must reject it.
/// #[derive(ConstDefault)]
/// struct BadParams {
///     value: Cell<u8>,
/// }
///
/// // This must not compile: Cell<u8> violates the Immutable bound.
/// fn _check(_: ApplicationImpl<BadParams>) {}
/// ```
pub struct ApplicationImpl<D: ApplicationParameters> {
    /// The parameter block as the table's memory shows it. Always fully
    /// initialised: it is built from a `D`, which has no padding, and is
    /// written only as bytes. It is a valid `D` only while `valid` is set.
    image: MaybeUninit<D>,
    /// Whether `image` passed the `TryFromBytes` check and has not been
    /// written as bytes since.
    valid: bool,
}

impl<D: ApplicationParameters> ConstDefault for ApplicationImpl<D> {
    const DEFAULT: Self = Self { image: MaybeUninit::new(D::DEFAULT), valid: true };
}

impl<D: ApplicationParameters> Clone for ApplicationImpl<D> {
    fn clone(&self) -> Self {
        let mut image = MaybeUninit::<D>::uninit();
        // SAFETY: both pointers come from distinct `MaybeUninit<D>`s. A `D`
        // is plain bytes (`IntoBytes` and `TryFromBytes`), so a bitwise copy
        // duplicates nothing it owns.
        unsafe { core::ptr::copy_nonoverlapping(self.image.as_ptr(), image.as_mut_ptr(), 1) };
        Self { image, valid: self.valid }
    }
}

impl<D: ApplicationParameters> PartialEq for ApplicationImpl<D> {
    fn eq(&self, other: &Self) -> bool {
        self.valid == other.valid && self.image_bytes() == other.image_bytes()
    }
}

impl<D: ApplicationParameters> core::fmt::Debug for ApplicationImpl<D> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ApplicationImpl")
            .field("valid", &self.valid)
            .field("image", &self.image_bytes())
            .finish()
    }
}

impl<D: ApplicationParameters> ApplicationImpl<D> {
    /// The parameters the application runs with, or `None` while the
    /// image is not a valid `D`: the device is unconfigured.
    pub fn params(&self) -> Option<&D> {
        // SAFETY: `valid` is set only after the image passed the
        // `TryFromBytes` check, and cleared by every byte-level write.
        self.valid.then(|| unsafe { self.image.assume_init_ref() })
    }

    /// Change the parameters in place, or `None` while the image is not a
    /// valid `D`. A `D` written through the reference stays valid.
    pub fn params_mut(&mut self) -> Option<&mut D> {
        // SAFETY: as for `params`.
        self.valid.then(|| unsafe { self.image.assume_init_mut() })
    }

    /// Replace the whole image by `params`, which makes it valid.
    pub fn set_params(&mut self, params: D) {
        self.image.write(params);
        self.valid = true;
    }

    fn image_bytes(&self) -> &[u8] {
        // SAFETY: the image has the size of a `D` and is fully initialised
        // (see the field), and a `u8` may hold any initialised byte.
        unsafe { core::slice::from_raw_parts(self.image.as_ptr().cast::<u8>(), core::mem::size_of::<D>()) }
    }
}

impl<D: ApplicationParameters> TableMemory for ApplicationImpl<D> {
    fn data_ref(&self) -> &[u8] {
        self.image_bytes()
    }

    /// Raw byte access invalidates the image until it is committed again.
    fn data_ref_mut(&mut self) -> &mut [u8] {
        self.valid = false;
        // SAFETY: as for `image_bytes`. With `valid` cleared, the bytes
        // written here are not read as a `D` before they are checked.
        unsafe { core::slice::from_raw_parts_mut(self.image.as_mut_ptr().cast::<u8>(), core::mem::size_of::<D>()) }
    }

    const MAX_SIZE: usize = core::mem::size_of::<D>();

    /// The application program's load state machine owns every segment
    /// of the application — on System 7 that is the group object table
    /// *and* the parameter block, each larger than or unrelated to the
    /// params struct backing this table. The allocation records are
    /// acknowledgements of the product database's fixed layout; each
    /// region is bounds-checked by its own memory window when the
    /// bytes arrive.
    fn accepts_segment(_len: usize) -> bool {
        true
    }

    fn read(&self, offset: usize, data: &mut [u8]) {
        let src = self.data_ref();
        let end = (offset + data.len()).min(src.len());
        if offset < src.len() {
            let copy_len = end - offset;
            data[..copy_len].copy_from_slice(&src[offset..end]);
        }
    }

    fn write(&mut self, offset: usize, data: &[u8]) {
        let dst = self.data_ref_mut();
        let end = (offset + data.len()).min(dst.len());
        if offset < dst.len() {
            let copy_len = end - offset;
            dst[offset..end].copy_from_slice(&data[..copy_len]);
        }
    }

    /// Check the image in place; see the module documentation.
    fn commit_image(&mut self) -> bool {
        self.valid = D::try_ref_from_bytes(self.image_bytes()).is_ok();
        self.valid
    }
}

/// Application Program table with both Load and Run state machines.
///
/// This type composes:
/// - `ApplicationImpl<D>` for memory storage
/// - `Table<_>` wrapper for load state machine
/// - `RunnableApplication<_>` wrapper for run state machine
///
/// # Example
///
/// ```rust,ignore
/// use zweidraehte_device::objects::tables::app::Application;
///
/// // Create an application with no extra data
/// let mut app: Application<()> = Application::new();
///
/// // Load the application
/// app.write_lsm(&[LoadEvent::StartLoading.into()], None);
/// app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
/// assert!(app.is_loaded());
///
/// // Start running
/// app.write_rsm(&[RunEvent::Restart.into()], RunConditions::Fulfilled);
/// assert!(app.is_running());
/// ```
pub type Application<D, P = RelativeAlloc> = RunnableApplication<Table<ApplicationImpl<D>, P>>;

impl<D: ApplicationParameters, P: LoadControlPolicy> Application<D, P> {
    /// The application parameters, or `None` while the device is
    /// unconfigured; see the module documentation.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let app: Application<MyAppParams> = Application::new();
    /// if let Some(params) = app.params() {
    ///     let value = params.some_field;
    /// }
    /// ```
    pub fn params(&self) -> Option<&D> {
        self.inner().table.params()
    }

    /// Change the application parameters in place, or `None` while the
    /// device is unconfigured.
    ///
    /// The whole parameter image counts as changed, so a write-through store
    /// persists it.
    pub fn params_mut(&mut self) -> Option<&mut D> {
        let table = self.inner_mut();
        table.mark_all_dirty();
        table.table.params_mut()
    }

    /// Replace the application parameters, configured or not.
    ///
    /// The whole parameter image counts as changed, so a write-through store
    /// persists it.
    pub fn set_params(&mut self, params: D) {
        let table = self.inner_mut();
        table.mark_all_dirty();
        table.table.set_params(params);
    }
}

/// PEI (Physical External Interface) Program Object with Load and Run state machines.
///
/// System B calls this Application Program 2 and reserves interface-object index 5
/// for it. A product may supply a separately loadable AP2, but the object remains
/// present in state `Unloaded` when it does not. The profiles implemented by this
/// stack currently do not supply AP2 data, so this concrete alias represents that
/// required empty object.
///
/// This type is instantiated with empty data `()` because these profiles have no
/// AP2 to store. The load and run state machines transition normally when a client
/// writes to them, but **no stack behavior depends on AP2's state** — unlike the
/// application program object, whose run state gates access to group objects and
/// communication services.
///
/// # KNX Object Structure
///
/// ```text
/// Object 0: Device Object
/// Object 1: Address Table Object
/// Object 2: Association Table Object
/// Object 3: Group Object Table Object
/// Object 4: Application Program Object
/// Object 5: PEI Program Object (this type)
/// Object 6: IP Parameter Object (if KNX/IP)
/// ```
pub type PeiApplication = RunnableApplication<Table<ApplicationImpl<()>>>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::tables::{
        AbsoluteAlloc, HasLoadStateMachine, HasRunStateMachine, LoadError, LoadEvent, LoadState, RunConditions,
        RunEvent, RunState,
    };

    #[test]
    fn test_initial_state() {
        let app: Application<()> = Application::new();
        assert_eq!(app.read_lsm()[0], u8::from(LoadState::Unloaded));
        assert_eq!(app.run_state(), RunState::Halted);
    }

    #[test]
    fn partial_relative_download_preserves_untouched_parameters() {
        let mut app = Application::<[u8; 4]>::new();
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write(0, &[50, 70, 1, 90]);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);

        app.write_lsm(&[LoadEvent::Unload.into()], None);

        assert!(!app.is_loaded());
        assert_eq!(app.params(), Some(&[50, 70, 1, 90]));

        app.write_lsm(&[LoadEvent::StartLoading.into()], None);

        // RelativeData: four bytes, Mode=0 leaves existing memory intact.
        app.write_lsm(&[LoadEvent::AdditionalLoadControls.into(), 0x0b, 0, 0, 0, 4, 0, 0, 0xff, 0xff], Some(0x4300));
        app.write(2, &[0]);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);

        assert!(app.is_loaded());
        assert_eq!(app.params(), Some(&[50, 70, 0, 90]));
    }

    #[test]
    fn full_relative_download_still_honors_explicit_fill() {
        let mut app = Application::<[u8; 4]>::new();
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write(0, &[50, 70, 1, 90]);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);

        app.write_lsm(&[LoadEvent::Unload.into()], None);
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);

        // Mode=1 fills only the allocated region, even after preserving unload.
        app.write_lsm(&[LoadEvent::AdditionalLoadControls.into(), 0x0b, 0, 0, 0, 3, 1, 0xa5, 0xff, 0xff], Some(0x4300));
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);

        assert_eq!(app.params(), Some(&[0xa5, 0xa5, 0xa5, 90]));
    }

    #[test]
    fn partial_absolute_download_preserves_untouched_parameters() {
        let mut app = Application::<[u8; 4], AbsoluteAlloc>::new();
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write(0, &[50, 70, 1, 90]);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);

        app.write_lsm(&[LoadEvent::Unload.into()], None);

        assert!(!app.is_loaded());

        app.write_lsm(&[LoadEvent::StartLoading.into()], None);

        // System 7's fixed parameter segment at 4300h does not request a fill.
        app.write_lsm(&[LoadEvent::AdditionalLoadControls.into(), 0x00, 0x43, 0, 0, 4, 0xff, 3, 0x80, 0], None);
        app.write(2, &[0]);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);

        assert!(app.is_loaded());
        assert_eq!(app.params(), Some(&[50, 70, 0, 90]));
    }

    /// A parameter block with a field that not every byte is a value of,
    /// as an ETS enumeration parameter is.
    #[derive(Debug, Clone, Copy, PartialEq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
    #[repr(u8)]
    enum Mode {
        Off = 0,
        On = 1,
    }

    #[derive(Debug, Clone, Copy, PartialEq, TryFromBytes, IntoBytes, KnownLayout, Immutable)]
    #[repr(C)]
    struct ModeParams {
        mode: Mode,
        level: u8,
    }

    impl ConstDefault for ModeParams {
        const DEFAULT: Self = Self { mode: Mode::Off, level: 0 };
    }

    fn load(app: &mut Application<ModeParams>, image: &[u8]) -> LoadAction {
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write(0, image);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None)
    }

    #[test]
    fn a_completed_load_becomes_the_parameters() {
        let mut app = Application::<ModeParams>::new();
        load(&mut app, &[1, 80]);

        assert!(app.is_loaded());
        assert_eq!(app.params(), Some(&ModeParams { mode: Mode::On, level: 80 }));
    }

    #[test]
    fn a_load_of_an_undefined_value_is_a_configuration_fault() {
        let mut app = Application::<ModeParams>::new();
        load(&mut app, &[1, 80]);
        load(&mut app, &[7, 20]);

        assert_eq!(app.load_state(), LoadState::Err);
        assert_eq!(app.last_error_code(), LoadError::ConfigurationFault as u8);
        // The device is unconfigured, while the memory still shows what the
        // tool wrote.
        assert_eq!(app.params(), None);
        let mut image = [0; 2];
        app.read(0, &mut image);
        assert_eq!(image, [7, 20]);
    }

    #[test]
    fn an_image_being_loaded_is_no_parameters() {
        let mut app = Application::<ModeParams>::new();
        load(&mut app, &[1, 80]);
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write(1, &[90]);

        assert_eq!(app.params(), None);
    }

    #[test]
    fn a_write_outside_a_load_leaves_no_parameters_until_valid() {
        let mut app = Application::<ModeParams>::new();
        load(&mut app, &[1, 80]);

        app.write(1, &[90]);
        assert_eq!(app.params(), Some(&ModeParams { mode: Mode::On, level: 90 }));

        app.write(0, &[9]);
        assert_eq!(app.params(), None);

        app.write(0, &[0]);
        assert_eq!(app.params(), Some(&ModeParams { mode: Mode::Off, level: 90 }));
    }

    #[test]
    fn an_unconfigured_device_takes_whole_parameters_only() {
        let mut app = Application::<ModeParams>::new();
        load(&mut app, &[7, 20]);
        assert!(app.params_mut().is_none());

        app.set_params(ModeParams { mode: Mode::On, level: 5 });
        assert_eq!(app.params(), Some(&ModeParams { mode: Mode::On, level: 5 }));
    }

    #[test]
    fn changed_parameters_reach_the_image() {
        let mut app = Application::<ModeParams>::new();
        app.params_mut().expect("a new application holds its defaults").level = 33;

        let mut image = [0; 2];
        app.read(0, &mut image);
        assert_eq!(image, [0, 33]);
    }

    #[test]
    fn test_restart_when_not_loaded() {
        let mut app: Application<()> = Application::new();

        // RESTART when not loaded should stay HALTED
        app.write_rsm(&[RunEvent::Restart.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Halted);
    }

    /// STOP against an unloaded application leaves it HALTED.
    ///
    /// 03/05/01 §4.24.2.3.3 note c): the Stop event leads to Terminated, but
    /// "this shall only be possible if the corresponding Load State Machine is
    /// in the state Loaded". Vendor conformance case 2.2.4 tests this
    /// directly and expects HALTED back.
    #[test]
    fn test_stop_when_unloaded_stays_halted() {
        let mut app: Application<()> = Application::new();
        assert!(!app.is_loaded());

        app.write_rsm(&[RunEvent::Stop.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Halted);
    }

    #[test]
    fn test_stop_when_loaded_transitions_to_terminated() {
        let mut app: Application<()> = Application::new();
        load_and_start(&mut app);

        app.write_rsm(&[RunEvent::Stop.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Terminated);
    }

    /// Helper: load and start an application (simulates DeviceModel cascade).
    fn load_and_start(app: &mut Application<()>) {
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
        app.handle_run_event(RunEvent::Loaded, RunConditions::Fulfilled);
        app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
    }

    #[test]
    fn test_load_completes_to_running() {
        let mut app: Application<()> = Application::new();

        // Start loading
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        assert_eq!(app.read_lsm()[0], u8::from(LoadState::Loading));
        assert_eq!(app.run_state(), RunState::Halted);

        // Complete loading — LSM is now Loaded, RSM still Halted (no cascade)
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
        assert_eq!(app.read_lsm()[0], u8::from(LoadState::Loaded));
        assert_eq!(app.run_state(), RunState::Halted);

        // DeviceModel cascade: Loaded → Ready, ReadyToRun → Running
        app.handle_run_event(RunEvent::Loaded, RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Ready);
        app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Running);
    }

    /// RESTART with the executable part loaded ends in RUNNING, from any state.
    ///
    /// 03/05/01 §4.24.2.3.3 Table 97 spells the transition
    /// `I:Halted → I:Ready → M:Running`; only the last is mandatory, and
    /// §4.24.2.4 notes the intermediates may never appear. Vendor conformance
    /// case 2.5.2 pins the write response to RUNNING with no wildcard.
    #[test]
    fn test_restart_when_loaded_goes_to_running() {
        let mut app: Application<()> = Application::new();
        load_and_start(&mut app);
        assert_eq!(app.run_state(), RunState::Running);

        app.write_rsm(&[RunEvent::Restart.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Running);
    }

    /// The other of the two ways out of TERMINATED (03/05/01 Table 95): the
    /// vendor conformance 2.5.2 shape.
    #[test]
    fn test_restart_from_terminated_when_loaded() {
        let mut app: Application<()> = Application::new();
        load_and_start(&mut app);

        app.write_rsm(&[RunEvent::Stop.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Terminated);

        app.write_rsm(&[RunEvent::Restart.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Running);
    }

    #[test]
    fn test_unload_resets_run_state() {
        let mut app: Application<()> = Application::new();
        load_and_start(&mut app);
        assert_eq!(app.run_state(), RunState::Running);

        // DeviceModel signals Unloaded on LSM unload → RSM goes to HALTED
        app.handle_run_event(RunEvent::Unloaded, RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Halted);

        // LSM unload separately
        app.write_lsm(&[LoadEvent::Unload.into()], None);
        assert_eq!(app.read_lsm()[0], u8::from(LoadState::Unloaded));
    }

    #[test]
    fn test_ready_preserves_state() {
        let mut app: Application<()> = Application::new();

        // Ready event should preserve HALTED
        app.write_rsm(&[RunEvent::Ready.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Halted);

        // Load and start running
        load_and_start(&mut app);
        assert_eq!(app.run_state(), RunState::Running);

        // Ready event should preserve RUNNING
        app.write_rsm(&[RunEvent::Ready.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Running);
    }

    #[test]
    fn test_unknown_event_preserves_state() {
        let mut app: Application<()> = Application::new();

        // Unknown event (0xFF) should preserve state
        app.write_rsm(&[0xFF], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Halted);
    }

    #[test]
    fn test_restart_from_terminated_when_not_loaded() {
        let mut app: Application<()> = Application::new();

        // TERMINATED is only reachable while loaded (note c), so get there
        // first and then take the load state away underneath it. `write_lsm`
        // does not cascade, so the run state survives the unload here.
        load_and_start(&mut app);
        app.write_rsm(&[RunEvent::Stop.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Terminated);

        app.write_lsm(&[LoadEvent::Unload.into()], None);
        assert!(!app.is_loaded());
        assert_eq!(app.run_state(), RunState::Terminated);

        // RESTART from TERMINATED when not loaded should go to HALTED
        app.write_rsm(&[RunEvent::Restart.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Halted);
    }

    /// The internal run events share a byte space with the three writable
    /// ones (03/05/01 §4.24.2.3.2 Table 96 defines only 00h–02h), so a write
    /// of 03h/04h/05h to PID_RUN_STATE_CONTROL must be treated as an unknown
    /// event and ignored — not decoded as Loaded / Unloaded / ReadyToRun.
    #[test]
    fn test_internal_run_events_are_not_writable_from_the_bus() {
        let mut app: Application<()> = Application::new();
        load_and_start(&mut app);
        assert_eq!(app.run_state(), RunState::Running);

        // Would be `Unloaded` if the wire byte reached `RunEvent::from`,
        // which would drop a running application to HALTED.
        assert_eq!(app.write_rsm(&[0x04], RunConditions::Fulfilled), None);
        assert_eq!(app.run_state(), RunState::Running);

        for byte in [0x03u8, 0x05, 0x06, 0x7F, 0xFF] {
            assert_eq!(app.write_rsm(&[byte], RunConditions::Fulfilled), None, "0x{byte:02X} should be ignored");
            assert_eq!(app.run_state(), RunState::Running);
        }
    }

    // The matching assertion that the run state does not survive
    // serialization lives in `tests/run_state_volatility.rs`: naming a serde
    // format inside the lib test target makes `impl PartialEq<Value> for u8`
    // visible and breaks `.into()` inference across the other table tests.

    // ====================================================================
    // RunAction production tests
    // ====================================================================

    use crate::objects::tables::{LoadAction, RunAction};

    #[test]
    fn test_write_lsm_returns_load_action() {
        let mut app: Application<()> = Application::new();

        assert_eq!(app.write_lsm(&[LoadEvent::StartLoading.into()], None), LoadAction::LoadStart);
        assert_eq!(app.write_lsm(&[LoadEvent::LoadCompleted.into()], None), LoadAction::LoadEnd);
    }

    #[test]
    fn test_write_lsm_does_not_cascade_to_rsm() {
        let mut app: Application<()> = Application::new();

        // write_lsm no longer cascades into the RSM. After loading, the
        // RSM stays in Halted — the DeviceModel must orchestrate the cascade.
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
        assert!(app.is_loaded());
        assert_eq!(app.run_state(), RunState::Halted); // Not Running!
    }

    #[test]
    fn test_handle_run_event_loaded_then_ready_to_run() {
        let mut app: Application<()> = Application::new();

        // Load the app (LSM side only)
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
        assert!(app.is_loaded());
        assert_eq!(app.run_state(), RunState::Halted);

        // DeviceModel orchestrates the cascade:
        let ev = app.handle_run_event(RunEvent::Loaded, RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Ready);
        assert_eq!(ev, None); // Not running yet

        let ev = app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Running);
        assert_eq!(ev, Some(RunAction::Started));
    }

    #[test]
    fn test_handle_run_event_unloaded() {
        let mut app: Application<()> = Application::new();

        // Load and start running (manual cascade)
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
        app.handle_run_event(RunEvent::Loaded, RunConditions::Fulfilled);
        app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
        assert!(app.is_running());

        // Unload — RSM transitions Running → Halted
        let ev = app.handle_run_event(RunEvent::Unloaded, RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Halted);
        assert_eq!(ev, Some(RunAction::Stopped));
    }

    #[test]
    fn test_write_rsm_stop_produces_stopped() {
        let mut app: Application<()> = Application::new();

        // Load and start running (manual cascade)
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
        app.handle_run_event(RunEvent::Loaded, RunConditions::Fulfilled);
        app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
        assert!(app.is_running());

        // Stop via PID 6 write
        let ev = app.write_rsm(&[RunEvent::Stop.into()], RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Terminated);
        assert_eq!(ev, Some(RunAction::Stopped));
    }

    /// A restart of an already-running application crosses no observable
    /// boundary, but Table 97 routes it through the intermediate Halted and
    /// Ready states — it really did stop and start again. The device model
    /// needs to hear about it to reset the communication objects and re-arm
    /// read-on-init, which is how an ETS download ends.
    #[test]
    fn test_restart_of_running_app_still_produces_started() {
        let mut app: Application<()> = Application::new();
        load_and_start(&mut app);
        assert!(app.is_running());

        assert_eq!(app.write_rsm(&[RunEvent::Restart.into()], RunConditions::Fulfilled), Some(RunAction::Started));
        assert_eq!(app.run_state(), RunState::Running);
    }

    #[test]
    fn test_noop_transitions_produce_no_action() {
        let mut app: Application<()> = Application::new();

        // Unloaded throughout, so none of these reach RUNNING.
        assert_eq!(app.write_rsm(&[RunEvent::Ready.into()], RunConditions::Fulfilled), None);
        assert_eq!(app.write_rsm(&[RunEvent::Restart.into()], RunConditions::Fulfilled), None);
        assert_eq!(app.write_rsm(&[0xFF], RunConditions::Fulfilled), None);
    }

    #[test]
    fn test_startup_cascade_on_preloaded_app() {
        let mut app: Application<()> = Application::new();

        // Load app, start it, then stop (simulating a previous session)
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);
        app.handle_run_event(RunEvent::Loaded, RunConditions::Fulfilled);
        app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
        app.write_rsm(&[RunEvent::Stop.into()], RunConditions::Fulfilled);
        assert!(!app.is_running());
        assert!(app.is_loaded());

        // Simulate restart from persistent storage
        let mut app2 = RunnableApplication::from_table(app.inner().clone());
        assert!(!app2.is_running());
        assert!(app2.is_loaded());

        // DeviceModel startup cascade: Loaded → Ready → ReadyToRun → Running
        app2.handle_run_event(RunEvent::Loaded, RunConditions::Fulfilled);
        let ev = app2.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
        assert!(app2.is_running());
        assert_eq!(ev, Some(RunAction::Started));
    }

    // ------------------------------------------------------------------------
    // Run conditions (03/05/01 §4.24.2.3.3 Figure 65 note f, 03/06/02 §2)
    // ------------------------------------------------------------------------

    #[test]
    fn test_required_pei_other_than_none_fails_the_run_conditions() {
        assert_eq!(RunConditions::for_required_pei(0), RunConditions::Fulfilled);
        // Type 1 is the software type reserved for keeping the application
        // stopped (03/06/02 §2).
        assert_eq!(RunConditions::for_required_pei(1), RunConditions::Unfulfilled);
        assert_eq!(RunConditions::for_required_pei(17), RunConditions::Unfulfilled);
    }

    /// An unfulfilled condition parks the application in Ready, never
    /// Halted: note e) keeps Halted for start-up and an unloaded part.
    #[test]
    fn test_startup_cascade_with_unfulfilled_conditions_stays_ready() {
        let mut app: Application<()> = Application::new();
        app.write_lsm(&[LoadEvent::StartLoading.into()], None);
        app.write_lsm(&[LoadEvent::LoadCompleted.into()], None);

        app.handle_run_event(RunEvent::Loaded, RunConditions::Unfulfilled);
        let ev = app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Unfulfilled);

        assert_eq!(app.run_state(), RunState::Ready);
        assert_eq!(ev, None);
    }

    #[test]
    fn test_restart_with_unfulfilled_conditions_goes_to_ready() {
        let mut app: Application<()> = Application::new();
        load_and_start(&mut app);

        let ev = app.write_rsm(&[RunEvent::Restart.into()], RunConditions::Unfulfilled);

        assert_eq!(app.run_state(), RunState::Ready);
        assert_eq!(ev, Some(RunAction::Stopped));
    }

    #[test]
    fn test_reevaluating_conditions_moves_between_ready_and_running() {
        let mut app: Application<()> = Application::new();
        load_and_start(&mut app);

        // Figure 65's "run conditions not fulfilled" arrow.
        let ev = app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Unfulfilled);
        assert_eq!(app.run_state(), RunState::Ready);
        assert_eq!(ev, Some(RunAction::Stopped));

        // And back, automatically, once they hold again (note f).
        let ev = app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled);
        assert_eq!(app.run_state(), RunState::Running);
        assert_eq!(ev, Some(RunAction::Started));
    }

    /// Terminated and Halted are not Ready: re-evaluating the conditions
    /// must neither restart a stopped application nor start an unloaded one.
    #[test]
    fn test_reevaluating_conditions_leaves_terminated_and_halted_alone() {
        let mut app: Application<()> = Application::new();
        assert_eq!(app.handle_run_event(RunEvent::ReadyToRun, RunConditions::Fulfilled), None);
        assert_eq!(app.run_state(), RunState::Halted);

        load_and_start(&mut app);
        app.write_rsm(&[RunEvent::Stop.into()], RunConditions::Fulfilled);
        for conditions in [RunConditions::Unfulfilled, RunConditions::Fulfilled] {
            assert_eq!(app.handle_run_event(RunEvent::ReadyToRun, conditions), None);
            assert_eq!(app.run_state(), RunState::Terminated);
        }
    }
}
