//! Example: switch a device's programming mode on or off, addressed
//! by its serial number — the software equivalent of walking over and
//! pressing the button.
//!
//! Usage:
//!     cargo run -p zweidraehte-client --features cli --example prog_mode -- \
//!         --server 192.168.1.100:3671 --serial 00C50011AABB on
//!
//! The serial (12 hex chars; `line_scan`/`device_scan` print it)
//! resolves to the device's individual address via
//! `NM_IndividualAddress_SerialNumber_Read`, which every device
//! answers whether or not it is in programming mode.
//!
//! The example handles System B devices only, which keep the mode in
//! PID_PROGMODE (54) of the device object. Other masks keep it where
//! their Master Data's `ProgrammingMode` resource says: a bit of a memory
//! octet shared with other data (with a parity bit), or a property. A
//! guess would rewrite memory that holds something else, so the example
//! refuses them. `knx-loader prog-mode DEVICE on|off` switches a project
//! device of any mask, where its Master Data says.

mod common;

use clap::Parser;
use common::{ProjectKeysArgs, TargetArgs, format_serial, parse_hex_array};
use zweidraehte_client::{AddressTarget, PropertyAddress};
use zweidraehte_client::{BusError, MaskFamily, MaskVersion, pid};

/// Switch a device's programming mode by serial number.
#[derive(Parser)]
struct Args {
    #[command(flatten)]
    target: TargetArgs,

    #[command(flatten)]
    keys: ProjectKeysArgs,

    /// The device's 6-byte serial number, 12 hex chars (see line_scan)
    #[arg(long, value_parser = parse_hex_array::<6>)]
    serial: [u8; 6],

    /// The mode to set
    #[arg(value_enum)]
    mode: Mode,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Mode {
    On,
    Off,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let args = Args::parse();
    let bus = common::connect(&args.target, &args.keys).await?;
    let nm = bus.network_management();

    println!("Looking up serial {}…", format_serial(&args.serial));

    let addr =
        nm.read_individual_address(AddressTarget::Serial(args.serial), std::time::Duration::from_secs(3)).await?;
    println!("Device answers as {addr}.");

    // Only a System B device is known, without Master Data, to keep the
    // mode in the device object's PID_PROGMODE.
    let descriptor = nm.device_descriptor_read(addr, 0).await?;
    let mask = MaskVersion::from(u16::from_be_bytes([descriptor[0], descriptor[1]]));
    if mask.family() != Some(MaskFamily::SystemB) {
        return Err(format!("{addr} reports mask {mask:?}; this example switches System B devices only").into());
    }

    let mut connection = bus.connect_device(addr).await?;
    let result = async {
        connection
            .property_write(PropertyAddress::indexed(0, pid::device::PROGMODE)?, 1, 1, &[u8::from(
                args.mode == Mode::On,
            )])
            .await?;
        let read_back = connection.property_read(PropertyAddress::indexed(0, pid::device::PROGMODE)?, 1, 1).await?;

        Ok::<_, BusError>(read_back.first().is_some_and(|b| b & 0x01 != 0))
    }
    .await;
    let _ = connection.close().await;
    let now_active = result?;

    if now_active == (args.mode == Mode::On) {
        println!("Programming mode on {addr} ({:?}) is now {}.", mask, if now_active { "ON" } else { "OFF" });
    } else {
        return Err(format!(
            "the device reports programming mode {} after the write",
            if now_active { "ON" } else { "OFF" }
        )
        .into());
    }

    bus.disconnect().await?;

    Ok(())
}
