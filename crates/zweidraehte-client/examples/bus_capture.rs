//! Example: listen to an interface and print every cEMI message as it comes.
//!
//! It sends nothing to the bus. In bus monitor mode the interface may be of no
//! other use meanwhile, and it can change the acknowledgements on the bus.
//!
//! Usage:
//!     cargo run -p zweidraehte-client --features cli --example bus_capture -- \
//!         192.168.1.100:3671 --bus-monitor --seconds 30
//!
//! A server that takes only secure tunnels needs a user and the password from
//! the environment, where they are not seen in the list of processes:
//! `KNX_USER` (1 without it), `KNX_PASSWORD` and `KNX_AUTHENTICATION_CODE`.
//!
//! `RUST_LOG=zweidraehte_client=trace` also shows what is discarded.

use std::net::SocketAddrV4;
use std::time::Duration;

use clap::Parser;
use zweidraehte_client::{BusTarget, CaptureConnection, CaptureMode, Captured, SecureCredentials, SecureTunnelTarget};
use zweidraehte_ets_files::keyring::{derive_ip_device_authentication_code, derive_ip_user_password_hash};

/// Listen to a KNXnet/IP interface.
#[derive(Parser)]
struct Args {
    server: SocketAddrV4,

    /// Every frame on the medium with its acknowledgements
    #[arg(long)]
    bus_monitor: bool,

    /// How long to listen
    #[arg(long, default_value_t = 30)]
    seconds: u64,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let args = Args::parse();
    let mode = if args.bus_monitor { CaptureMode::BusMonitor } else { CaptureMode::Telegrams };
    let target = match std::env::var("KNX_PASSWORD") {
        Ok(password) => BusTarget::IpSecureTunnel(SecureTunnelTarget::new(args.server, SecureCredentials {
            user_id: std::env::var("KNX_USER").map_or(Ok(1), |user| user.parse())?,
            password_hash: derive_ip_user_password_hash(&password),
            device_authentication_code: std::env::var("KNX_AUTHENTICATION_CODE")
                .ok()
                .map(|code| derive_ip_device_authentication_code(&code)),
        })),
        Err(_) => BusTarget::Ip(args.server),
    };

    let mut capture = CaptureConnection::open(&target, mode).await?;
    println!("Listening, medium {:?}, nanoseconds per tick {:?}", capture.medium(), capture.time_base());

    let end = tokio::time::Instant::now() + Duration::from_secs(args.seconds);
    let mut result = Ok(());
    while let Ok(captured) = tokio::time::timeout_at(end, capture.recv()).await {
        match captured {
            Ok(Captured::Frame(frame)) => println!("{frame:02X?}"),
            Ok(other) => println!("{other:?}"),
            Err(error) => {
                result = Err(error);
                break;
            }
        }
    }

    // The interface is to be given back whatever happened.
    capture.close().await?;

    Ok(result?)
}
