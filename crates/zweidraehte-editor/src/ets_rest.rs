//! What a `.knxproj` has that only ETS has a use for, kept beside the project.
//!
//! The directory `ets` holds the log of the project, the data of plug-ins and
//! apps, and the files that a user attached. Nothing here is needed to edit or
//! to program the project: an import puts it there, and an export takes it
//! from there again. So a project that came from ETS goes back as the same
//! one, and not as a stranger with the same devices.
//!
//! ```text
//! ets/project.toml   what the documents of the project say
//! ets/files/         the other files of the project directory
//! ```
//!
//! The interfaces that ETS reached the segments through are of no use to anybody
//! else, but can have passwords in them. They are in [`CONNECTIONS`], which only
//! its owner may read.
//!
//! The memory that ETS last wrote to a device can have keys in it. It is with
//! the private images of the project's own downloads, as [`CHECKSUMS`] and
//! [`IMAGE`], and the next one of those replaces it.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::{fs, io};

use serde::{Deserialize, Serialize};
use zweidraehte_ets_files::installation::{EtsConnection, new_guid};
use zweidraehte_project::{AuthoredProject, ObjectMembership, ProductReference, ProjectDeviceId, semantic_fingerprint};

use crate::keyring::write_private;
use crate::{Error, Result};

const DIRECTORY: &str = "ets";
const DOCUMENT: &str = "project.toml";
const FILES: &str = "files";
const CONNECTIONS: &str = ".zweidraehte/ets-connections.toml";

/// The names of what ETS keeps of its last download, as its file spells it.
pub(crate) const CHECKSUMS: &str = "ets-checksums";
pub(crate) const IMAGE: &str = "ets-image";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EtsRemains {
    /// The number in the identifier of the project. Files refer to devices by
    /// identifiers that start with it.
    pub number: u16,
    pub guid: String,
    /// The part of the information that nobody read, as XML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub information: Option<String>,
    /// The highest number that a device and a group address were given. One
    /// that is gone does not leave its number to another: the data of an app
    /// may still refer to it.
    #[serde(default)]
    pub last_device: u32,
    #[serde(default)]
    pub last_net: u32,
    /// By the identifiers of the devices in the project.
    #[serde(default)]
    pub devices: BTreeMap<String, DeviceRemains>,
    /// The identifiers of the group addresses in ETS, such as `GA-12`, by those
    /// of the nets in the project.
    #[serde(default)]
    pub nets: BTreeMap<String, String>,
    /// By the segments in the project, such as `1.1/0`.
    #[serde(skip)]
    pub connections: BTreeMap<String, EtsConnection>,
    /// The other files of the project, by their paths in its directory.
    #[serde(skip)]
    pub files: BTreeMap<String, Vec<u8>>,
}

/// An [`EtsConnection`] in its file.
#[derive(Serialize, Deserialize)]
struct ConnectionEntry {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edi: Option<String>,
    parameter: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeviceRemains {
    /// Its identifier in ETS, such as `DI-155`.
    pub id: String,
    /// ETS loaded the device with the tool key that the project has. The state
    /// of the project only knows of its own loads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_tool_key_loaded: bool,
    /// The same for its KNX/IP passwords, which a device can have without a tool
    /// key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub are_passwords_loaded: bool,
    /// The longest telegram that the device takes, and that it passes on as a
    /// coupler. ETS has asked the device for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_apdu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_routing_apdu: Option<u16>,
    /// ETS loaded the device, and there is no build here to compare it with
    /// later. This is its [`description`] at the import instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unbuilt: Option<String>,
    /// The data of its plug-in, as XML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest: Option<String>,
}

/// The hash of what `project` says about the device `id` that can reach the
/// device. It has nothing of the other devices, which a build would know.
///
/// It is made of the `Debug` text of the model. A version of this program that
/// spells it otherwise takes the device for a changed one, which costs a
/// download that was not needed and nothing else.
pub(crate) fn description(project: &AuthoredProject, id: &ProjectDeviceId) -> Option<String> {
    let device = project.devices.get(id)?;
    let ProductReference::Package { catalog_item, .. } = &device.product;
    let links = |memberships: &[ObjectMembership]| -> Vec<_> {
        let nets = memberships.iter().filter_map(|membership| project.nets.get(&membership.net));
        nets.map(|net| (net.address, net.security)).collect()
    };

    let parameters: Vec<_> = device.parameters.iter().map(|parameter| (&parameter.id, &parameter.value)).collect();
    let hidden: Vec<_> = device.inactive_parameters.iter().map(|parameter| (&parameter.id, &parameter.value)).collect();
    let objects: Vec<_> =
        device.objects.iter().map(|(number, object)| (number, &object.flags, links(&object.memberships))).collect();
    let described = (
        (catalog_item, device.address, device.serial, device.medium, &device.ip, device.routing),
        (device.data_secure, device.max_apdu, device.rf.retransmitter, device.rf.slow_resender, &device.rf.ack_slots),
        (parameters, hidden, objects),
    );
    let hash = semantic_fingerprint("ets-device", id.as_str(), format!("{described:?}").as_bytes());

    Some(hash.iter().map(|octet| format!("{octet:02x}")).collect())
}

impl EtsRemains {
    /// For a project that never was in ETS.
    ///
    /// `number` is the one its KNX/IP devices know the project by, if it has
    /// any.
    pub fn new(number: Option<u16>) -> Self {
        let guid = new_guid();
        // Two projects with the same number get in the way of each other on
        // one KNX/IP network, so it is as random as the identifier. A device
        // has 12 bits for it.
        let random = guid.get(..3).and_then(|digits| u16::from_str_radix(digits, 16).ok()).unwrap_or(0);

        Self { number: number.filter(|number| *number != 0).unwrap_or(random.max(1)), guid, ..Self::default() }
    }

    /// Where it is for the project `project`.
    pub fn directory(project: &Path) -> PathBuf {
        project.with_file_name(DIRECTORY)
    }

    /// `None` where the project never was in ETS.
    pub fn load(project: &Path) -> Result<Option<Self>> {
        let Some(mut remains) = Self::load_document(project)? else { return Ok(None) };
        read_files(&Self::directory(project).join(FILES), "", &mut remains.files)?;
        remains.connections = load_connections(project)?;

        Ok(Some(remains))
    }

    /// What the documents say, without the files and the connections.
    fn load_document(project: &Path) -> Result<Option<Self>> {
        let path = Self::directory(project).join(DOCUMENT);
        let source = match fs::read_to_string(&path) {
            Ok(source) => source,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(Error::Read { path, source }),
        };

        toml::from_str(&source).map(Some).map_err(|error| Error::Read { path, source: io::Error::other(error) })
    }

    /// Give every device and group address of `project` an identifier that has
    /// none yet, and forget those that are gone.
    pub fn follow(&mut self, project: &AuthoredProject) {
        self.retain(project);

        for id in project.devices.keys().map(|id| id.as_str()) {
            if !self.devices.contains_key(id) {
                self.last_device += 1;
                let device = DeviceRemains { id: format!("DI-{}", self.last_device), ..DeviceRemains::default() };
                self.devices.insert(id.to_owned(), device);
            }
        }

        // The file has the addresses in their order.
        let mut nets: Vec<_> = project.nets.values().collect();
        nets.sort_by_key(|net| net.address.0);
        for id in nets.into_iter().map(|net| net.id.as_str()) {
            if !self.nets.contains_key(id) {
                self.last_net += 1;
                self.nets.insert(id.to_owned(), format!("GA-{}", self.last_net));
            }
        }
    }

    /// Learn the highest numbers from the identifiers that are there.
    pub fn count(&mut self) {
        let devices = self.devices.values().map(|device| device.id.as_str());
        self.last_device = highest(devices, "DI-").max(self.last_device);
        self.last_net = highest(self.nets.values().map(String::as_str), "GA-").max(self.last_net);
    }

    fn retain(&mut self, project: &AuthoredProject) {
        self.count();
        self.devices.retain(|id, _| project.devices.contains_key(id.as_str()));
        self.nets.retain(|id, _| project.nets.contains_key(id.as_str()));
    }

    /// Forget the devices and group addresses that `project`, which is saved at
    /// `path`, has no more. Another one that gets the name of one of them later
    /// is not taken for it, with the data of a plug-in that is not its own.
    pub fn forget_deleted(path: &Path, project: &AuthoredProject) -> Result<()> {
        let Some(known) = Self::load_document(path)? else { return Ok(()) };
        let mut next = known.clone();
        next.retain(project);

        if next == known { Ok(()) } else { next.write_document(path) }
    }

    /// Write what the documents say, and every file.
    ///
    /// A path that leads out of the directory is refused: the names come from
    /// an archive that anybody can have made.
    pub fn save(&self, project: &Path) -> Result<()> {
        let directory = Self::directory(project).join(FILES);
        for (name, bytes) in &self.files {
            let path = directory.join(name);
            if !is_inside(name) {
                return Err(Error::Write { path, source: io::ErrorKind::InvalidFilename.into() });
            }
            write(&path, bytes)?;
        }

        self.save_document(project)
    }

    /// Write what the documents say, without the files.
    pub fn save_document(&self, project: &Path) -> Result<()> {
        self.write_document(project)?;
        save_connections(project, &self.connections)
    }

    fn write_document(&self, project: &Path) -> Result<()> {
        let document = toml::to_string(self).expect("texts and numbers with names can be written");

        write(&Self::directory(project).join(DOCUMENT), document.as_bytes())
    }
}

/// The highest number behind `prefix` in `ids`.
fn highest<'a>(ids: impl Iterator<Item = &'a str>, prefix: &str) -> u32 {
    ids.filter_map(|id| id.strip_prefix(prefix)?.parse().ok()).max().unwrap_or(0)
}

/// The interfaces that ETS reached the segments of `project` through.
pub(crate) fn load_connections(project: &Path) -> Result<BTreeMap<String, EtsConnection>> {
    let path = project.with_file_name(CONNECTIONS);
    let source = match fs::read_to_string(&path) {
        Ok(source) => source,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => return Err(Error::Read { path, source }),
    };
    let entries: BTreeMap<String, ConnectionEntry> = toml::from_str(&source).map_err(|error| {
        // The message of the error would quote the line, with a password in it.
        let place = error.span().map_or(0, |span| span.start);
        Error::Read { path, source: io::Error::other(format!("not understood at octet {place}")) }
    })?;

    Ok(entries
        .into_iter()
        .map(|(segment, entry)| (segment, EtsConnection::new(entry.name, entry.edi, entry.parameter)))
        .collect())
}

fn save_connections(project: &Path, connections: &BTreeMap<String, EtsConnection>) -> Result<()> {
    let path = project.with_file_name(CONNECTIONS);
    if connections.is_empty() && !path.exists() {
        return Ok(());
    }

    let entry = |connection: &EtsConnection| ConnectionEntry {
        name: connection.name.clone(),
        edi: connection.edi.clone(),
        parameter: connection.parameter.expose().to_owned(),
    };
    let entries: BTreeMap<_, _> = connections.iter().map(|(segment, known)| (segment, entry(known))).collect();
    let document = toml::to_string(&entries).expect("texts with names can be written");

    fs::create_dir_all(path.parent().expect("the file is in a directory of its own"))
        .and_then(|()| write_private(&path, document.as_bytes()))
        .map_err(|source| Error::Write { path, source })
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let directory = path.parent().unwrap_or(path);

    fs::create_dir_all(directory)
        .and_then(|()| fs::write(path, bytes))
        .map_err(|source| Error::Write { path: path.to_owned(), source })
}

fn is_inside(name: &str) -> bool {
    // On Windows a backslash leads into another directory as well.
    !name.is_empty()
        && !name.contains('\\')
        && Path::new(name).components().all(|part| matches!(part, Component::Normal(_)))
}

/// Read what is in `directory` into `files`. `prefix` is the path to it from
/// the first one.
fn read_files(directory: &Path, prefix: &str, files: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    let failed = |source| Error::Read { path: directory.to_owned(), source };
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failed(error)),
    };

    for entry in entries {
        let entry = entry.map_err(failed)?;
        let name = format!("{prefix}{}", entry.file_name().to_string_lossy());

        // A link is no file of the project, whatever it leads to.
        let kind = entry.file_type().map_err(failed)?;
        if kind.is_dir() {
            read_files(&entry.path(), &format!("{name}/"), files)?;
        } else if kind.is_file() {
            files.insert(name, fs::read(entry.path()).map_err(failed)?);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_kept_comes_back() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let project = directory.path().join("house.knx");
        assert_eq!(EtsRemains::load(&project).expect("nothing is no error"), None);

        let mut remains = EtsRemains::new(Some(0x193));
        let device = DeviceRemains {
            id: "DI-7".into(),
            is_tool_key_loaded: true,
            are_passwords_loaded: true,
            max_apdu: Some(55),
            max_routing_apdu: Some(254),
            unbuilt: Some("00ff".into()),
            rest: Some("<A B=\"1\" />".into()),
        };
        remains.devices.insert("lamp".into(), device);
        remains.nets.insert("kitchen".into(), "GA-12".into());
        (remains.last_device, remains.last_net) = (9, 12);
        let connection = EtsConnection::new("Router; \"North\"", Some("0a1b".into()), "Type=IpTunneling;Password=x\"y");
        remains.connections.insert("1.1".into(), connection);
        remains.files.insert("UserFiles/Plan 1.pdf".into(), vec![1, 2, 255]);
        remains.save(&project).expect("saves");

        assert_eq!(EtsRemains::load(&project).expect("loads"), Some(remains));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let file = fs::metadata(project.with_file_name(CONNECTIONS)).expect("the file is there");
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
        }
        let document = fs::read_to_string(EtsRemains::directory(&project).join(DOCUMENT)).expect("it is there");
        assert!(!document.contains("Password"), "{document}");
    }

    #[test]
    fn what_is_new_gets_an_identifier_that_nothing_ever_had() {
        let parse = |nets: &[&str]| {
            let nets = nets.iter().enumerate();
            let source: String = nets
                .map(|(index, net)| format!("ga {net} = 1/0/{index}\nnet {net} : 1.001 {{ security plain }}\n"))
                .collect();
            AuthoredProject::parse(source).expect("project parses")
        };
        let nets = |remains: &EtsRemains| -> Vec<_> {
            remains.nets.iter().map(|(net, id)| (net.clone(), id.clone())).collect()
        };
        let named = |ids: &[(&str, &str)]| -> Vec<_> {
            ids.iter().map(|(net, id)| ((*net).to_owned(), (*id).to_owned())).collect()
        };

        let mut remains = EtsRemains::new(None);
        remains.nets = named(&[("hall", "GA-3"), ("kitchen", "GA-7")]).into_iter().collect();
        remains.follow(&parse(&["attic", "hall", "kitchen"]));
        assert_eq!(nets(&remains), named(&[("attic", "GA-8"), ("hall", "GA-3"), ("kitchen", "GA-7")]));

        // The attic goes, and later there is another one.
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("house.knx");
        remains.save(&path).expect("saves");
        EtsRemains::forget_deleted(&path, &parse(&["hall"])).expect("it can be written");
        let mut remains = EtsRemains::load(&path).expect("loads").expect("it is there");
        assert_eq!(nets(&remains), named(&[("hall", "GA-3")]));

        remains.follow(&parse(&["attic", "hall"]));
        assert_eq!(nets(&remains), named(&[("attic", "GA-9"), ("hall", "GA-3")]));
    }

    #[test]
    fn a_file_cannot_leave_the_directory() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let project = directory.path().join("house.knx");

        for name in ["../keys.toml", "/etc/passwd", "a/../../b", "..\\b", ""] {
            let mut remains = EtsRemains::new(None);
            remains.files.insert(name.into(), Vec::new());

            assert!(remains.save(&project).is_err(), "{name:?} is written");
            assert!(!directory.path().join("keys.toml").exists());
        }
    }
}
