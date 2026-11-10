//! Conformance DUT child process — the Data Secure KNX-RF light switch.
//!
//! Identical structure to [`dut_systemb_rf.rs`](conformance-dut-systemb-rf);
//! the variations are the secure profile ([`IpcRfSecureLightSwitch`]), its
//! FDSK-carrying identity, and the sequence store in the tail of the
//! shared-memory region.
//!
//! Usage: `conformance-dut-systemb-rf-secure --shm-fd <N> --socket-fd <M>`

use embassy_executor::Spawner;
use embassy_time::{Duration, Timer};
use static_cell::StaticCell;

use zweidraehte_conformance::dut::common as dut_common;
use zweidraehte_conformance::dut::common::{
    CommandChannel, DutRestartHook, DutSystemControl, ShmCell, open_dut_config,
};
use zweidraehte_conformance::dut::fixture_common::{
    DutSecureStorage, SECURE_FDSK, create_seq_storage, set_seq_shm_ptr,
};
use zweidraehte_conformance::dut::link::{IpcLinkLayerBuilder, set_primary_socket_fd};
use zweidraehte_conformance::dut::rf_light_switch_stack::{IpcRfSecureLightSwitch, SECURE_SERIAL_NUMBER};
use zweidraehte_conformance::ipc::shm::SharedMemory;

use zweidraehte_device::bcus::system_b::SystemBStateInit;
use zweidraehte_device::buffers::{BufferManager, DynBufferManager};
use zweidraehte_device::security::SecureResources;
use zweidraehte_device::storage::{NoSaveGuard, StaticSecureIdentity};
use zweidraehte_device::{Runner, Stack, StackDefinition, StackResources};

const BUFFER_SIZE: usize = <IpcRfSecureLightSwitch as StackDefinition>::BUFFER_SIZE;

static STACK_RESOURCES: StaticCell<StackResources<IpcRfSecureLightSwitch>> = StaticCell::new();
static INJECTION_BUFFERS: StaticCell<[[u8; BUFFER_SIZE]; 16]> = StaticCell::new();
static INJECTION_BUFFER_MANAGER: StaticCell<BufferManager<16>> = StaticCell::new();
static COMMAND_CHANNEL: StaticCell<CommandChannel> = StaticCell::new();
static SHM: StaticCell<ShmCell> = StaticCell::new();
static STORAGE: StaticCell<DutSecureStorage> = StaticCell::new();

zweidraehte_device::storage_task! {
    device: IpcRfSecureLightSwitch,
    system: DutSystemControl,
    guard: NoSaveGuard,
    restart_hook: DutRestartHook,
}

#[embassy_executor::task]
async fn run_stack(runner: Runner<'static, IpcRfSecureLightSwitch>) {
    runner.run().await;
}

#[embassy_executor::task]
async fn handle_commands(stack: Stack<'static, IpcRfSecureLightSwitch>, commands: &'static CommandChannel) {
    loop {
        let cmd = commands.receive().await;
        dut_common::handle_ipc_command::<IpcRfSecureLightSwitch>(stack, cmd).await;
    }
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let (shm_fd, socket_fd) = dut_common::parse_args("conformance-dut-systemb-rf-secure");

    set_primary_socket_fd(socket_fd);
    dut_common::init_ipc_logger(dut_common::log_level_from_env());

    // SAFETY: parent passed us a valid SHM fd.
    let shm = unsafe { SharedMemory::from_raw_fd(shm_fd) }.expect("map shared memory");

    // SAFETY: the region is owned by this process for the duration of the
    // program; `seq_region_ptr` stays valid until `shm` is dropped (at
    // `process::exit`).
    set_seq_shm_ptr(shm.seq_region_ptr());

    let shm = SHM.init(ShmCell::new(shm));
    let storage = &*STORAGE.init(DutSecureStorage::new(open_dut_config(shm), create_seq_storage()));

    let buffers = INJECTION_BUFFERS.init([[0u8; BUFFER_SIZE]; 16]);
    let buffer_manager = INJECTION_BUFFER_MANAGER.init(unsafe { BufferManager::new(buffers) });
    let dyn_buffer_manager = buffer_manager.dyn_buffer_manager();

    // SAFETY: buffer manager lives in a StaticCell ('static).
    let dyn_buffer_manager: DynBufferManager<'static> = unsafe { core::mem::transmute(dyn_buffer_manager) };

    let command_channel: &'static CommandChannel = COMMAND_CHANNEL.init(CommandChannel::new());
    let command_tx = command_channel.dyn_sender();

    let link_layer_builder =
        IpcLinkLayerBuilder::rf(socket_fd, dyn_buffer_manager, command_tx).expect("build IPC link layer");

    let resources = STACK_RESOURCES.init(StackResources::new());
    let state_init = SystemBStateInit {
        identity: StaticSecureIdentity::new(SECURE_SERIAL_NUMBER, SECURE_FDSK),
        resources: SecureResources::simple(SECURE_FDSK),
    };

    let (stack, runner) = zweidraehte_device::new(
        resources,
        link_layer_builder,
        state_init,
        (),
        IpcRfSecureLightSwitch::memory_map(),
        storage,
    )
    .expect("the DUT's section layout fits the shared memory");

    // Spawn the lifecycle → IPC bridge BEFORE the stack runner so its
    // subscriber is registered before the AL's first `poll()` publishes
    // `ReadOnInitComplete`.
    let lifecycle_sub = stack.lifecycle_events();

    // SAFETY: `stack` lives for the duration of the process via
    // `STACK_RESOURCES: StaticCell<...>`, so the subscriber borrows from a
    // `'static` channel.
    let lifecycle_sub: embassy_sync::pubsub::DynSubscriber<'static, zweidraehte_device::lifecycle::LifecycleEvent> =
        unsafe { core::mem::transmute(lifecycle_sub) };
    spawner.spawn(dut_common::bridge_lifecycle_to_ipc(lifecycle_sub)).expect("spawn lifecycle bridge");

    spawner.spawn(run_stack(runner)).expect("spawn stack runner");
    spawner.spawn(handle_commands(stack, command_channel)).expect("spawn command handler");
    spawner.spawn(storage_task(stack)).expect("storage_task spawnable once");

    loop {
        Timer::after(Duration::from_secs(3600)).await;
    }
}
