//! Conformance DUT child process — the plain KNX-RF light switch.
//!
//! The System B RF profile ([`IpcRfLightSwitch`]) on the IPC link layer in
//! its RF form: the runner exchanges CRC-stripped KNX-RF telegrams with it,
//! and the device's own RF framing decides what it accepts. Otherwise the
//! structure follows [`dut_systemb.rs`](conformance-dut-systemb). The DUT
//! boots factory-fresh from a blank region and installs no conformance
//! setup: the configuration runner commissions it from zero.
//!
//! Usage: `conformance-dut-systemb-rf --shm-fd <N> --socket-fd <M>`

use embassy_executor::Spawner;
use embassy_time::{Duration, Timer};
use static_cell::StaticCell;

use zweidraehte_conformance::dut::common as dut_common;
use zweidraehte_conformance::dut::common::{
    CommandChannel, DutRestartHook, DutStorage, DutSystemControl, ShmCell, open_dut_config,
};
use zweidraehte_conformance::dut::link::{IpcLinkLayerBuilder, set_primary_socket_fd};
use zweidraehte_conformance::dut::rf_light_switch_stack::{IpcRfLightSwitch, SERIAL_NUMBER};
use zweidraehte_conformance::ipc::shm::SharedMemory;

use zweidraehte_device::bcus::system_b::SystemBStateInit;
use zweidraehte_device::buffers::{BufferManager, DynBufferManager};
use zweidraehte_device::storage::{NoSaveGuard, StaticIdentity};
use zweidraehte_device::{Runner, Stack, StackDefinition, StackResources};

const BUFFER_SIZE: usize = <IpcRfLightSwitch as StackDefinition>::BUFFER_SIZE;

static STACK_RESOURCES: StaticCell<StackResources<IpcRfLightSwitch>> = StaticCell::new();
static INJECTION_BUFFERS: StaticCell<[[u8; BUFFER_SIZE]; 16]> = StaticCell::new();
static INJECTION_BUFFER_MANAGER: StaticCell<BufferManager<16>> = StaticCell::new();
static COMMAND_CHANNEL: StaticCell<CommandChannel> = StaticCell::new();
static SHM: StaticCell<ShmCell> = StaticCell::new();
static STORAGE: StaticCell<DutStorage> = StaticCell::new();

zweidraehte_device::storage_task! {
    device: IpcRfLightSwitch,
    system: DutSystemControl,
    guard: NoSaveGuard,
    restart_hook: DutRestartHook,
}

#[embassy_executor::task]
async fn run_stack(runner: Runner<'static, IpcRfLightSwitch>) {
    runner.run().await;
}

#[embassy_executor::task]
async fn handle_commands(stack: Stack<'static, IpcRfLightSwitch>, commands: &'static CommandChannel) {
    loop {
        let cmd = commands.receive().await;
        dut_common::handle_ipc_command::<IpcRfLightSwitch>(stack, cmd).await;
    }
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let (shm_fd, socket_fd) = dut_common::parse_args("conformance-dut-systemb-rf");

    set_primary_socket_fd(socket_fd);
    dut_common::init_ipc_logger(dut_common::log_level_from_env());

    // SAFETY: parent passed us a valid SHM fd.
    let shm = unsafe { SharedMemory::from_raw_fd(shm_fd) }.expect("map shared memory");
    let shm = SHM.init(ShmCell::new(shm));
    let storage = &*STORAGE.init(DutStorage::new(open_dut_config(shm)));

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
    let state_init = SystemBStateInit { identity: StaticIdentity::new(SERIAL_NUMBER), resources: () };

    // `new` restores what the cases wrote; a blank region boots the factory
    // state, which is what the configuration runner commissions.
    let (stack, runner) =
        zweidraehte_device::new(resources, link_layer_builder, state_init, (), IpcRfLightSwitch::memory_map(), storage)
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
