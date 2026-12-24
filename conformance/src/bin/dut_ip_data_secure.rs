//! Conformance DUT child process — a Data Secure KNX/IP device on loopback.
//!
//! Like `dut_ip_secure.rs`, it runs on real sockets without an IPC channel,
//! spawned per test and killed afterwards. That DUT has no KNX Data Secure;
//! this one is the secure light switch ([`LoopbackLightSwitch`]) in its
//! factory state, whose Tool Key is the FDSK. The one thing provisioned is the
//! password of the management user, without which no session opens.
//!
//! Environment: `KNX_IPS_PORT` and `KNX_IPS_MCAST`, as for `dut_ip_secure.rs`.
//!
//! Usage: `conformance-dut-ip-data-secure`

use embassy_executor::Spawner;
use static_cell::StaticCell;

use zweidraehte_conformance::dut::common::{ShmCell, open_dut_config};
use zweidraehte_conformance::dut::fixture_common::{create_seq_storage, set_seq_shm_ptr};
use zweidraehte_conformance::dut::ip_light_switch_stack::{LoopbackLightSwitch, LoopbackStorage};
use zweidraehte_conformance::dut::ip_secure_stack::{
    DutMcTimer, LoopbackIpPlatform, dut_control_endpoint, dut_multicast_group,
};
use zweidraehte_conformance::ipc::ip_secure::{DUT_DEVICE_AUTH_CODE, DUT_USER1_PASSWORD_HASH, IP_SECURE_SERIAL_NUMBER};
use zweidraehte_conformance::ipc::shm::SharedMemory;
use zweidraehte_device::bcus::system_b::{IpSecureResources, SystemBStateInit};
use zweidraehte_device::layers::linklayers::knxip::KnxNetIpBuilder;
use zweidraehte_device::security::SecureResources;
use zweidraehte_device::storage::StaticSecureIdentity;
use zweidraehte_device::{Runner, StackResources};

static STACK_RESOURCES: StaticCell<StackResources<LoopbackLightSwitch>> = StaticCell::new();
static SHM: StaticCell<ShmCell> = StaticCell::new();
static STORAGE: StaticCell<LoopbackStorage> = StaticCell::new();

#[embassy_executor::task]
async fn run_stack(runner: Runner<'static, LoopbackLightSwitch>) {
    runner.run().await;
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let control_endpoint = dut_control_endpoint();

    // The stores want a shared-memory region. Nobody shares this one: it is
    // blank at every start, so each test gets the factory state. There is no
    // storage task either, since nothing has to outlive the process.
    let shm = SharedMemory::create().expect("create the memory of the stores");
    set_seq_shm_ptr(shm.seq_region_ptr());

    let shm = SHM.init(ShmCell::new(shm));
    let storage =
        &*STORAGE.init(LoopbackStorage::new(open_dut_config(shm), create_seq_storage(), DutMcTimer::default()));

    let link_layer_builder =
        KnxNetIpBuilder::<LoopbackLightSwitch>::new("lo", *control_endpoint.ip(), control_endpoint, ())
            .routing_multicast_addr(dut_multicast_group());

    let state_init = SystemBStateInit {
        identity: StaticSecureIdentity::new(IP_SECURE_SERIAL_NUMBER, DUT_DEVICE_AUTH_CODE),
        resources: SecureResources {
            inner: IpSecureResources { fdsk: DUT_DEVICE_AUTH_CODE },
            fdsk: DUT_DEVICE_AUTH_CODE,
        },
    };

    let (stack, runner) = zweidraehte_device::new(
        STACK_RESOURCES.init(StackResources::new()),
        link_layer_builder,
        state_init,
        LoopbackIpPlatform,
        LoopbackLightSwitch::memory_map(),
        storage,
    )
    .expect("the DUT's section layout fits the shared memory");

    let passwords = stack.state().extension_state().inner.ip_secure.password_hashes();
    let _ = passwords.borrow_mut().write_entries(0, &DUT_USER1_PASSWORD_HASH);

    spawner.spawn(run_stack(runner)).expect("spawn stack runner");

    core::future::pending::<()>().await;
    unreachable!("pending() never resolves");
}
