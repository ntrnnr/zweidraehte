//! The interfaces the operator said belong to a project, though the project
//! does not have them. They are kept beside the project and not in it: they
//! say how this machine gets to the bus.
//!
//! Only interfaces with a serial number are kept. An address may be that of
//! another interface tomorrow, in another building.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zweidraehte_project::{format_serial, parse_serial};

#[derive(Default, Serialize, Deserialize)]
struct Document {
    /// Serial numbers, as in `00FA:12345678`.
    #[serde(default)]
    confirmed: Vec<String>,
}

fn file_of(project: &Path) -> PathBuf {
    project.with_file_name(".zweidraehte").join("interfaces.toml")
}

/// The serial numbers of the confirmed interfaces of `project`.
pub fn load(project: &Path) -> Result<Vec<[u8; 6]>, String> {
    let file = file_of(project);
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("reading {}: {error}", file.display())),
    };
    let document: Document = toml::from_str(&text).map_err(|error| format!("reading {}: {error}", file.display()))?;

    document
        .confirmed
        .iter()
        .map(|serial| parse_serial(serial).map_err(|error| format!("reading {}: {error}", file.display())))
        .collect()
}

/// Add `serial` to them.
pub fn add(project: &Path, serial: [u8; 6]) -> Result<(), String> {
    let mut serials = load(project)?;
    if serials.contains(&serial) {
        return Ok(());
    }
    serials.push(serial);

    let file = file_of(project);
    let failed = |error: std::io::Error| format!("writing {}: {error}", file.display());
    let document = Document { confirmed: serials.iter().map(format_serial).collect() };
    let text = toml::to_string(&document).map_err(|error| format!("writing {}: {error}", file.display()))?;

    fs::create_dir_all(file.parent().expect("the file is in a directory of its own")).map_err(failed)?;
    fs::write(&file, text).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_interfaces_are_kept_beside_the_project() {
        let directory = tempfile::tempdir().expect("a directory for the test");
        let project = directory.path().join("house.knx");
        assert_eq!(load(&project), Ok(Vec::new()));

        let (one, other) = ([0x00, 0xC5, 0, 0, 0, 9], [0x00, 0xFA, 1, 2, 3, 4]);
        for serial in [one, other, one] {
            add(&project, serial).expect("the file can be written");
        }
        assert_eq!(load(&project), Ok(vec![one, other]));

        // A file that cannot be read is not overwritten.
        fs::write(file_of(&project), "confirmed = 3").expect("the file can be written");
        add(&project, one).expect_err("the file is not understood");
        assert_eq!(fs::read_to_string(file_of(&project)).expect("it is still there"), "confirmed = 3");
    }
}
