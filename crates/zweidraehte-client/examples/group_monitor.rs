//! Example: subscribe to group telegrams and print them.
//!
//! Usage:
//!     cargo run -p zweidraehte-client --features cli --example group_monitor -- \
//!         --server 192.168.1.100:3671
//!     cargo run -p zweidraehte-client --features cli --example group_monitor -- --usb
//!
//! With an ETS keyring export, secured group addresses are decrypted
//! (and plaintext on them is dropped as a downgrade attempt); such
//! telegrams print with a `secure` tag:
//!
//!     cargo run -p zweidraehte-client --features cli --example group_monitor -- \
//!         --server 192.168.1.100:3671 \
//!         --keyring project.knxkeys --keyring-password secret
//!
//! The same keyring opens a KNX IP Secure tunnel on tunnelling address
//! 1.1.250 of the interface:
//!
//!     cargo run -p zweidraehte-client --features cli --example group_monitor -- \
//!         --secure-tunnel=1.1.250@192.168.1.100 \
//!         --keyring project.knxkeys --keyring-password secret
//!
//! A zweidraehte project's keys serve in place of the keyring:
//!
//!     cargo run -p zweidraehte-client --features cli --example group_monitor -- \
//!         --secure-tunnel=1.1.250@192.168.1.100 --project project/project.knx

mod common;

use clap::Parser;
use common::{ProjectKeysArgs, TargetArgs};
use zweidraehte_client::security::Keyring;
use zweidraehte_client::{GroupService, KnxBus, SecurityStore};

/// Monitor group telegrams on the bus.
#[derive(Parser)]
struct Args {
    #[command(flatten)]
    target: TargetArgs,

    #[command(flatten)]
    keys: ProjectKeysArgs,

    /// ETS keyring export (.knxkeys) with the group keys
    #[arg(long, requires = "keyring_password", conflicts_with = "project")]
    keyring: Option<String>,

    /// Password the keyring was exported with
    #[arg(long, requires = "keyring")]
    keyring_password: Option<String>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let args = Args::parse();

    let mut security = SecurityStore::new();

    let keyring = match args.keyring.as_deref().zip(args.keyring_password.as_deref()) {
        Some((path, password)) => Some(Keyring::load(path, password)?),
        None => args.keys.load_keyring()?,
    };

    if let Some(keyring) = &keyring {
        security.import_keyring(keyring)?;
        println!("Keyring '{}' loaded.", keyring.project);
    }

    let target = args.target.to_target(keyring.as_ref())?;
    let bus = KnxBus::builder().with_security(security).connect(&target).await?;
    println!("Connected as {}. Monitoring group traffic (Ctrl-C to stop).", bus.assigned_address());

    let mut events = bus.group_events();

    loop {
        tokio::select! {
            event = events.recv() => {
                match event {
                    Ok(telegram) => {
                        let service = match telegram.service {
                            GroupService::Read => "Read    ",
                            GroupService::Write => "Write   ",
                            GroupService::Response => "Response",
                        };

                        let tag = if telegram.secured { " secure" } else { "" };

                        let data =
                            telegram.data.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
                        println!("{} → {}  {}{} [{}]", telegram.source, telegram.group, service, tag, data);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        eprintln!("(lagged, {} telegrams dropped)", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }

    bus.disconnect().await?;

    Ok(())
}
