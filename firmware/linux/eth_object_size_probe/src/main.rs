//! Linux-hosted KNX/IP object size probe.
//!
//! Runs [`devices::object_size_probe`] on the host over KNX/IP and prints
//! the group object table whenever a download changes it: for every object
//! the raw type code the tool wrote, the size that code means, and the
//! size the firmware stores. Objects of 15 to 49 octets show whether the
//! tool writes the value field type of 03/05/01 Table 88 or type 0.
//!
//! Run with: `cargo run` in this directory. Keys: `p` toggles programming
//! mode, `q` quits.

use embassy_executor::Spawner;
use embassy_sync::pubsub::WaitResult;
use embassy_time::Duration;
use env_logger::Env;
use static_cell::StaticCell;
use std::net::SocketAddrV4;
use zweidraehte_device::bcus::system_b::SystemBStateInit;
use zweidraehte_device::layers::linklayers::knxip::KnxNetIpBuilder;
use zweidraehte_device::objects::tables::CommunicationObjectTable;
use zweidraehte_device::prelude::*;
use zweidraehte_device::storage::{ConfigStorage, Loaded, NoSaveGuard};
use zweidraehte_platform::LinuxSystem;

use devices::object_size_probe::{ObjectSizeProbeDevice, SERIAL_NUMBER};
use support::storage::{FileIdentity, open_config_nv};
use support::util::{keyboard, resolve_knx_interface};

mod stack;
use stack::{LinuxEthObjectSizeProbe, ProbeStorage};

// Restart handling runs through the framework's generic storage task, as on
// the light switch; KNX/IP saves never stall a link layer.
zweidraehte_device::storage_task! {
    device: LinuxEthObjectSizeProbe,
    system: LinuxSystem,
    guard: NoSaveGuard,
}

/// Device configuration file: the persistent sections of the device state.
const CONFIG_FILE_PATH: &str = "object_size_probe_config.bin";

/// Device identity file, provisioned with [`SERIAL_NUMBER`] on first run.
const IDENTITY_FILE_PATH: &str = "device_identity.json";

#[embassy_executor::task]
async fn run_stack(runner: Runner<'static, LinuxEthObjectSizeProbe>) {
    runner.run().await;
}

// ============================================================================
// Object table report
// ============================================================================

/// One row per table entry: (object number, raw type code, coded size in
/// octets and whether it is a short value, stored size in octets).
type TableRows = Vec<(u16, u8, (usize, bool), Option<usize>)>;

/// Read the group object table as the download left it.
///
/// The table holds the coded type only; the stored size comes from the
/// firmware's own object, so the two can be compared side by side.
fn table_rows(stack: &Stack<'static, LinuxEthObjectSizeProbe>) -> TableRows {
    let table = stack.communication_object_table().borrow();
    let objects = stack.objects().borrow();
    (1..=table.entry_count())
        .filter_map(|number| {
            let entry = table.object(number)?;
            let code: u8 = entry.object_type.into();

            Some((number, code, entry.object_type.size_in_bytes(), objects.value(number).map(<[u8]>::len)))
        })
        .collect()
}

fn print_table(rows: &TableRows) {
    println!("\n--- Group object table ({} entries) ---", rows.len());
    println!("  object  code  coded size        stored size");

    for (number, code, (coded, short), stored) in rows {
        let coded = if *short { "short (<= 6 bit)".to_string() } else { format!("{coded} octets") };

        let stored = stored.map_or("none".to_string(), |len| format!("{len} octets"));
        println!("  {number:>6}  {code:>4}  {coded:<16}  {stored}");
    }

    println!("--------------------------------------\n");
}

// ============================================================================
// Main Entry Point
// ============================================================================

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();

    println!("=== KNX/IP Object Size Probe (Linux) ===\n");

    let identity =
        FileIdentity::load_or_provision(IDENTITY_FILE_PATH, SERIAL_NUMBER).expect("load or provision device identity");
    let serial = *identity.serial_number();

    println!("  Mask Version:    57B0 (System B KNX/IP)");
    println!("  Serial Number:   {serial:02X?}");
    println!("  Manufacturer ID: {:04X}", ObjectSizeProbeDevice::MANUFACTURER_ID);
    println!(
        "  Application:     {:04X} v{:02X}\n",
        ObjectSizeProbeDevice::APPLICATION_ID,
        ObjectSizeProbeDevice::APPLICATION_VERSION
    );

    static STORAGE: StaticCell<ProbeStorage> = StaticCell::new();

    let config = open_config_nv(CONFIG_FILE_PATH).expect("open the config file");
    let storage = &*STORAGE.init(ConfigStorage::new(config));

    let state_init = SystemBStateInit::new(StaticIdentity::new(serial));

    // The interface is a property of the host: `--interface` / the
    // `KNX_INTERFACE` environment variable, else auto-detected.
    let (interface_name, interface_addr) = resolve_knx_interface();

    let platform = zweidraehte_platform::LinuxIpPlatform::new(interface_name);
    let control_endpoint = SocketAddrV4::new(interface_addr, 3671);
    let link_layer_builder =
        KnxNetIpBuilder::<LinuxEthObjectSizeProbe>::new(interface_name, interface_addr, control_endpoint, ());

    static RESOURCES: StaticCell<StackResources<LinuxEthObjectSizeProbe>> = StaticCell::new();

    let (stack, runner) = zweidraehte_device::new(
        RESOURCES.init(StackResources::new()),
        link_layer_builder,
        state_init,
        platform,
        LinuxEthObjectSizeProbe::memory_map(),
        storage,
    )
    .unwrap_or_else(|error| panic!("cannot use the config file {CONFIG_FILE_PATH}: {error:?}"));

    match stack.loaded_at_boot() {
        Loaded::Restored => println!("Loaded device config from {CONFIG_FILE_PATH}"),
        Loaded::Fresh => println!("No stored config found, starting fresh"),
    }

    spawner.spawn(run_stack(runner)).expect("run_stack spawnable once");
    spawner.spawn(storage_task(stack)).expect("storage_task spawnable once");

    println!("=== Stack Running ===");
    println!("Press 'p' to toggle programming mode, 'q' to quit\n");

    // The table is printed at start and whenever a download changes it,
    // so the report follows each load without repeating itself.
    let mut events = stack.events();
    let mut last_rows = table_rows(&stack);
    print_table(&last_rows);

    loop {
        if let Some(key) = keyboard::poll_key() {
            match key {
                'p' | 'P' => {
                    let interface_objects = stack.interface_objects();
                    interface_objects.set_programming_mode_enabled(!interface_objects.is_programming_mode());
                    println!(
                        "*** Programming mode: {} (address {}) ***",
                        if interface_objects.is_programming_mode() { "ENABLED" } else { "DISABLED" },
                        stack.state().individual_address()
                    );
                }
                'q' | 'Q' => {
                    if stack.flush_config().is_err() {
                        log::error!("configuration flush failed; shutdown cancelled");

                        continue;
                    }

                    // The std executor never returns; end the process here.
                    std::process::exit(0);
                }
                _ => {}
            }
        }

        let rows = table_rows(&stack);

        if rows != last_rows {
            print_table(&rows);
            last_rows = rows;
        }

        match embassy_time::with_timeout(Duration::from_millis(100), events.next_message()).await {
            Ok(WaitResult::Message((index, event))) => {
                let value = stack.objects().borrow().value(index.index()).map(<[u8]>::to_vec);
                println!("Event: {event:?} on object {}: {value:02X?}", index.index());
            }
            Ok(WaitResult::Lagged(count)) => println!("Warning: missed {count} events"),
            Err(_) => {}
        }
    }
}
