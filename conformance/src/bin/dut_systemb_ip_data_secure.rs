//! Conformance DUT child process — the Data Secure KNX/IP light switch.
//!
//! The System B secure KNX/IP profile ([`IpcIpSecureLightSwitch`]), with
//! plain routing, and the device
//! stack's own KNXnet/IP link layer, whose UDP sockets are the IPC channel
//! ([`IpcIpTransport`](zweidraehte_conformance::dut::ip_transport::IpcIpTransport)):
//! the runner exchanges datagrams with it, and an [`IpcEndpoint`] serves the
//! step protocol in its own task, since the link layer is not the IPC one.
//! Otherwise the structure follows `dut_systemb_rf_secure.rs`. The DUT boots
//! factory-fresh from a blank region; the configuration runner commissions
//! it from zero.
//!
//! Usage: `conformance-dut-systemb-ip-data-secure --shm-fd <N> --socket-fd <M>`

use core::net::SocketAddrV4;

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
use zweidraehte_conformance::dut::ip_light_switch_stack::{
    INTERFACE_ADDRESS, IpcIpPlatform, IpcIpSecureLightSwitch, SERIAL_NUMBER,
};
use zweidraehte_conformance::dut::ip_transport::{DatagramPort, set_interface_address};
use zweidraehte_conformance::dut::link::{IpcEndpoint, open_ipc_socket, set_primary_socket_fd};
use zweidraehte_conformance::ipc::shm::SharedMemory;

use zweidraehte_device::KNX_PORT;
use zweidraehte_device::bcus::system_b::{IpSecureResources, SystemBStateInit};
use zweidraehte_device::layers::linklayers::knxip::KnxNetIpBuilder;
use zweidraehte_device::security::SecureResources;
use zweidraehte_device::storage::{NoSaveGuard, StaticSecureIdentity};
use zweidraehte_device::{Runner, Stack, StackResources};

static STACK_RESOURCES: StaticCell<StackResources<IpcIpSecureLightSwitch>> = StaticCell::new();
static COMMAND_CHANNEL: StaticCell<CommandChannel> = StaticCell::new();
static SHM: StaticCell<ShmCell> = StaticCell::new();
static STORAGE: StaticCell<DutSecureStorage> = StaticCell::new();

zweidraehte_device::storage_task! {
    device: IpcIpSecureLightSwitch,
    system: DutSystemControl,
    guard: NoSaveGuard,
    restart_hook: DutRestartHook,
}

#[embassy_executor::task]
async fn run_stack(runner: Runner<'static, IpcIpSecureLightSwitch>) {
    runner.run().await;
}

#[embassy_executor::task]
async fn serve_ipc(endpoint: IpcEndpoint<'static, DatagramPort>) {
    endpoint.run().await
}

#[embassy_executor::task]
async fn handle_commands(stack: Stack<'static, IpcIpSecureLightSwitch>, commands: &'static CommandChannel) {
    loop {
        let cmd = commands.receive().await;
        dut_common::handle_ipc_command::<IpcIpSecureLightSwitch>(stack, cmd).await;
    }
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let (shm_fd, socket_fd) = dut_common::parse_args("conformance-dut-systemb-ip-data-secure");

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

    let command_channel: &'static CommandChannel = COMMAND_CHANNEL.init(CommandChannel::new());

    let socket = open_ipc_socket(socket_fd).expect("open the IPC socket");
    let endpoint = IpcEndpoint::new(socket, command_channel.dyn_sender(), DatagramPort);

    // The link layer binds its sockets when the stack starts; they send
    // from the interface address.
    set_interface_address(INTERFACE_ADDRESS);

    let link_layer_builder = KnxNetIpBuilder::<IpcIpSecureLightSwitch>::new(
        "ipc",
        INTERFACE_ADDRESS,
        SocketAddrV4::new(INTERFACE_ADDRESS, KNX_PORT),
        (),
    );

    let resources = STACK_RESOURCES.init(StackResources::new());

    // The IP Secure extension takes the FDSK too; with routing plain it
    // only matters once a tool switches IP Secure on, which no scenario does.
    let state_init = SystemBStateInit {
        identity: StaticSecureIdentity::new(SERIAL_NUMBER, SECURE_FDSK),
        resources: SecureResources { inner: IpSecureResources { fdsk: SECURE_FDSK }, fdsk: SECURE_FDSK },
    };

    // `new` restores what the cases wrote; a blank region boots the factory
    // state, which is what the configuration runner commissions.
    let (stack, runner) = zweidraehte_device::new(
        resources,
        link_layer_builder,
        state_init,
        IpcIpPlatform,
        IpcIpSecureLightSwitch::memory_map(),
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

    spawner.spawn(serve_ipc(endpoint)).expect("spawn IPC endpoint");
    spawner.spawn(run_stack(runner)).expect("spawn stack runner");
    spawner.spawn(handle_commands(stack, command_channel)).expect("spawn command handler");
    spawner.spawn(storage_task(stack)).expect("storage_task spawnable once");

    loop {
        Timer::after(Duration::from_secs(3600)).await;
    }
}
