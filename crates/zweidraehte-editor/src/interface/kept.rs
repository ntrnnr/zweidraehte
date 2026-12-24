//! What the operator said about the interfaces of a project: which ones belong
//! to it, though the project does not have them, and which one to use. It is
//! kept beside the project and not in it, as it says how this machine gets to
//! the bus.
//!
//! Only interfaces with a serial number are confirmed for good. An address may
//! be that of another interface tomorrow, in another building.
//!
//! Nothing here is secret. What was entered to get into an interface is
//! forgotten with the session, and only that something was entered is kept.

use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zweidraehte_client::IndividualAddress;
use zweidraehte_project::{format_serial, parse_serial};

use super::{InterfaceSelection, PinnedAccess, PinnedInterface, RoutingKey, RoutingSelection};

#[derive(Default, Serialize, Deserialize)]
struct Document {
    /// Serial numbers, as in `00FA:12345678`.
    #[serde(default)]
    confirmed: Vec<String>,
    /// None is the automatic choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chosen: Option<Chosen>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Chosen {
    Server {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        serial: Option<String>,
        endpoint: SocketAddrV4,
    },
    Usb {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        serial: Option<String>,
        vendor_id: u16,
        product_id: u16,
    },
    Routing {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network: Option<String>,
        group: Ipv4Addr,
        address: String,
        key: Key,
    },
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Key {
    None,
    Project,
    Entered,
}

/// What is kept for one project.
#[derive(Debug, Default)]
pub struct Kept {
    /// The serial numbers of the confirmed interfaces.
    pub confirmed: Vec<[u8; 6]>,
    pub selection: InterfaceSelection,
}

fn file_of(project: &Path) -> PathBuf {
    project.with_file_name(".zweidraehte").join("interfaces.toml")
}

fn read(file: &Path) -> Result<Document, String> {
    match fs::read_to_string(file) {
        Ok(text) => toml::from_str(&text).map_err(|error| format!("reading {}: {error}", file.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Document::default()),
        Err(error) => Err(format!("reading {}: {error}", file.display())),
    }
}

/// Change what is kept for `project`. A file that cannot be read stays as it
/// is.
fn change(project: &Path, change: impl FnOnce(&mut Document)) -> Result<(), String> {
    let file = file_of(project);
    let mut document = read(&file)?;
    change(&mut document);

    let failed = |error: std::io::Error| format!("writing {}: {error}", file.display());
    let text = toml::to_string(&document).map_err(|error| format!("writing {}: {error}", file.display()))?;

    fs::create_dir_all(file.parent().expect("the file is in a directory of its own")).map_err(failed)?;
    fs::write(&file, text).map_err(failed)
}

/// What is kept for `project`.
pub fn load(project: &Path) -> Result<Kept, String> {
    let file = file_of(project);
    let document = read(&file)?;
    let serial_of = |text: &String| parse_serial(text).map_err(|error| format!("reading {}: {error}", file.display()));

    let selection = match document.chosen {
        None => InterfaceSelection::Automatic,
        Some(Chosen::Server { name, serial, endpoint }) => InterfaceSelection::Pinned(PinnedInterface {
            name,
            serial: serial.as_ref().map(serial_of).transpose()?,
            access: PinnedAccess::Server(endpoint),
        }),
        Some(Chosen::Usb { name, serial, vendor_id, product_id }) => InterfaceSelection::Pinned(PinnedInterface {
            name,
            serial: serial.as_ref().map(serial_of).transpose()?,
            access: PinnedAccess::Usb { vendor_id, product_id, path: None },
        }),
        Some(Chosen::Routing { network, group, address, key }) => InterfaceSelection::Routing(RoutingSelection {
            network,
            group,
            address: address
                .parse::<IndividualAddress>()
                .map_err(|_| format!("reading {}: `{address}` is no individual address", file.display()))?,
            key: match key {
                Key::None => RoutingKey::None,
                Key::Project => RoutingKey::Project,
                Key::Entered => RoutingKey::Forgotten,
            },
        }),
    };

    Ok(Kept { confirmed: document.confirmed.iter().map(serial_of).collect::<Result<_, _>>()?, selection })
}

/// Confirm the interface with `serial` for good.
pub fn confirm(project: &Path, serial: [u8; 6]) -> Result<(), String> {
    let serial = format_serial(&serial);

    change(project, |document| {
        if !document.confirmed.contains(&serial) {
            document.confirmed.push(serial);
        }
    })
}

/// Use `selection` the next time as well. One that was given to the program
/// when it started is good for that time only, and changes nothing here.
pub fn choose(project: &Path, selection: &InterfaceSelection) -> Result<(), String> {
    let chosen = match selection {
        InterfaceSelection::Fixed(_) => return Ok(()),
        // Automatic is what a project starts with, and needs no file.
        InterfaceSelection::Automatic if !file_of(project).exists() => return Ok(()),
        InterfaceSelection::Automatic => None,
        InterfaceSelection::Pinned(pinned) => {
            let (name, serial) = (pinned.name.clone(), pinned.serial.as_ref().map(format_serial));

            Some(match &pinned.access {
                PinnedAccess::Server(endpoint) => Chosen::Server { name, serial, endpoint: *endpoint },
                PinnedAccess::Usb { vendor_id, product_id, .. } => {
                    Chosen::Usb { name, serial, vendor_id: *vendor_id, product_id: *product_id }
                }
            })
        }
        InterfaceSelection::Routing(routing) => Some(Chosen::Routing {
            network: routing.network.clone(),
            group: routing.group,
            address: routing.address.to_string(),
            key: match routing.key {
                RoutingKey::None => Key::None,
                RoutingKey::Project => Key::Project,
                RoutingKey::Entered(_) | RoutingKey::Forgotten => Key::Entered,
            },
        }),
    };

    change(project, |document| document.chosen = chosen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_interfaces_are_kept_beside_the_project() {
        let directory = tempfile::tempdir().expect("a directory for the test");
        let project = directory.path().join("house.knx");
        assert!(load(&project).expect("nothing is no error").confirmed.is_empty());

        let (one, other) = ([0x00, 0xC5, 0, 0, 0, 9], [0x00, 0xFA, 1, 2, 3, 4]);
        for serial in [one, other, one] {
            confirm(&project, serial).expect("the file can be written");
        }
        assert_eq!(load(&project).expect("the file can be read").confirmed, [one, other]);

        // A file that cannot be read is not overwritten.
        fs::write(file_of(&project), "confirmed = 3").expect("the file can be written");
        confirm(&project, one).expect_err("the file is not understood");
        assert_eq!(fs::read_to_string(file_of(&project)).expect("it is still there"), "confirmed = 3");
    }

    #[test]
    fn the_choice_is_kept_without_its_key() {
        let directory = tempfile::tempdir().expect("a directory for the test");
        let project = directory.path().join("house.knx");
        choose(&project, &InterfaceSelection::Automatic).expect("there is nothing to write");
        assert!(!file_of(&project).exists());

        let serial = [0x00, 0xC5, 0, 0, 0, 9];
        confirm(&project, serial).expect("the file can be written");

        let server = PinnedInterface {
            name: "Router \"North\"".into(),
            serial: Some(serial),
            access: PinnedAccess::Server(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 3671)),
        };
        let stick = PinnedInterface {
            name: String::new(),
            serial: None,
            access: PinnedAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: None },
        };
        for pinned in [server, stick] {
            choose(&project, &InterfaceSelection::Pinned(pinned.clone())).expect("the file can be written");
            let kept = load(&project).expect("the file can be read");
            assert!(matches!(kept.selection, InterfaceSelection::Pinned(kept) if kept == pinned));
            assert_eq!(kept.confirmed, [serial]);
        }

        let mut routing = RoutingSelection {
            network: Some("eth0".into()),
            group: Ipv4Addr::new(239, 0, 0, 1),
            address: IndividualAddress::new(1, 0, 250),
            key: RoutingKey::Entered([0xAB; 16]),
        };
        choose(&project, &InterfaceSelection::Routing(routing.clone())).expect("the file can be written");
        let text = fs::read_to_string(file_of(&project)).expect("the file is there");
        assert!(!text.to_lowercase().contains("abab") && !text.contains("171"), "{text}");
        let kept = load(&project).expect("the file can be read").selection;
        routing.key = RoutingKey::Forgotten;
        assert!(matches!(kept, InterfaceSelection::Routing(kept) if kept == routing));

        choose(&project, &InterfaceSelection::Automatic).expect("the file can be written");
        assert!(matches!(load(&project).expect("reads").selection, InterfaceSelection::Automatic));
    }
}
